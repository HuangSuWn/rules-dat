import os
import copy
import ipaddress
from collections import defaultdict
import json
import logging
import subprocess
import time
import yaml
import concurrent.futures
from utils import *
from config import config
import tempfile
import shutil



class RuleParser:
    def parse_adguard_file(self, yaml_file_path, output_directory):
        """Download all required AdGuard sources and compile them to SRS."""
        try:
            with open(yaml_file_path, "r", encoding="utf-8") as file:
                data = yaml.safe_load(file)
            if not isinstance(data, dict):
                raise ValueError(f"Invalid AdGuard source config: {yaml_file_path}")

            rule_set_name = os.path.basename(yaml_file_path).split(".")[0]
            adg_links = data.get("adguard", [])
            if not isinstance(adg_links, list) or not adg_links:
                raise ValueError(f"No AdGuard URLs configured in {yaml_file_path}")

            unique_lines = set()
            for link in sorted(set(adg_links)):
                response = requests.get(link, timeout=(10, 60))
                response.raise_for_status()
                unique_lines.update(
                    line.strip() for line in response.text.splitlines() if line.strip()
                )
            if not unique_lines:
                raise ValueError(f"All AdGuard sources were empty: {yaml_file_path}")

            with tempfile.TemporaryDirectory(prefix="adguard-") as tmp_dir:
                input_path = os.path.join(tmp_dir, "adguard_combined.txt")
                with open(input_path, "w", encoding="utf-8") as file:
                    file.write("\n".join(sorted(unique_lines)))

                srs_path = os.path.join(output_directory, f"{rule_set_name}.srs")
                command = [
                    "sing-box", "rule-set", "convert", "--type", "adguard",
                    "--output", srs_path, input_path,
                ]
                result = subprocess.run(command, capture_output=True, text=True, check=False)
                if result.returncode != 0:
                    raise RuntimeError(
                        f"AdGuard conversion failed for {yaml_file_path}: {result.stderr.strip()}"
                    )
                if not os.path.isfile(srs_path) or os.path.getsize(srs_path) == 0:
                    raise RuntimeError(f"AdGuard conversion produced no valid SRS: {srs_path}")
            return True
        except Exception as exc:
            raise RuntimeError(f"AdGuard source build failed: {yaml_file_path}: {exc}") from exc

    def parse_littlesnitch_file(self, link, retries=3, delay=5):
        """
        处理 Little Snitch 链接并返回解析后的 JSON 数据。
        """
        try:
            logging.debug(f"正在处理 Little Snitch 链接: {link}")

            for attempt in range(retries):
                try:
                    response = requests.get(link, timeout=(10, 60))
                    response.raise_for_status()  # 如果请求失败，抛出异常
                    break  # 请求成功，退出循环
                except requests.exceptions.RequestException as e:
                    logging.error(f"请求失败: {e}")
                    if attempt < retries - 1:  # 如果不是最后一次尝试
                        # logging.info(f"等待 {delay} 秒后重试...")
                        time.sleep(delay)  # 等待一段时间再重试
                    else:
                        logging.error(f"已达到最大重试次数 ({retries})，停止请求。")
                        return None

            raw_data = response.text
            logging.debug(f"获取到的原始数据: {raw_data[:500]}")  # 打印前 500 个字符

            # 清理数据
            cleaned_raw_data = clean_json_data(raw_data)
            logging.debug(f"清理后的数据: {cleaned_raw_data[:500]}")

            # 解析 JSON 数据
            data = json.loads(cleaned_raw_data)
            logging.debug(f"解析后的 JSON 数据: {data}")

            # 获取被拒绝的域名
            denied_domains = data.get("denied-remote-domains", [])
            cleaned_denied_domains = clean_denied_domains(denied_domains)

            # 检查是否找到了有效的拒绝域名数据
            if not (cleaned_denied_domains["domain"] or cleaned_denied_domains["domain_suffix"]):
                logging.warning(f"从 {link} 未找到 'denied-remote-domains' 数据")
                return None

            # 准备输出数据
            output_data = {
                "rules": [
                    {
                        "domain": cleaned_denied_domains["domain"],
                        "domain_suffix": cleaned_denied_domains["domain_suffix"]
                    }
                ],
                "version": 4
            }

            logging.debug(f"成功解析链接 {link}，生成 JSON 数据")
            return output_data

        except json.JSONDecodeError:
            logging.error(f"解析 JSON 时出错，从链接 {link} 读取的内容可能不是有效的 JSON。")
            return None
        except Exception as e:
            logging.error(f"处理链接 {link} 时发生未知错误：{e}")
            return None

    def parse_yaml_file(self, yaml_file, output_directory):
        """
        解析 YAML 文件中的链接，并根据类别生成相应的 JSON 文件。
        """
        with open(yaml_file, 'r') as file:
            data = yaml.safe_load(file)
            logging.debug(f"解析的 YAML 数据: {data}")

        # 按类别存储链接
        geosite_links = data.get('geosite', [])
        geoip_links = data.get('geoip', [])
        process_links = data.get('process', [])
        geositeip_links = data.get('geositeip', [])

        # 定义生成文件的路径
        rule_set_name = os.path.basename(yaml_file).split('.')[0]

        geosite_file = os.path.join(output_directory, f"geosite-{rule_set_name}.json")
        geoip_file = os.path.join(output_directory, f"geoip-{rule_set_name}.json")
        process_file = os.path.join(output_directory, f"process-{rule_set_name}.json")
        geositeip_file = os.path.join(output_directory, f"geositeip-{rule_set_name}.json")

        # 初始化结果存储
        final_results = []

        # 处理 geosite
        if geosite_links:
            geosite_result = self.generate_json_file(geosite_links, geosite_file, rule_set_name)
            final_results.append(("geosite", geosite_result))

        # 处理 geoip
        if geoip_links:
            geoip_result = self.generate_json_file(geoip_links, geoip_file, rule_set_name)
            final_results.append(("geoip", geoip_result))

        # 处理 process
        if process_links:
            process_result = self.generate_json_file(process_links, process_file, rule_set_name)
            final_results.append(("process", process_result))

        # 处理 geositeip
        if geositeip_links:
            geositeip_result = self.generate_json_file(geositeip_links, geositeip_file, rule_set_name)
            final_results.append(("geositeip", geositeip_result))

        # 输出最终处理结果
        logging.info(f"{rule_set_name} 规则整理完成:")
        for result_type, result_data in final_results:
            logging.info(
                f"类型: {result_type}\n"
                f"domain 被过滤掉的条目数量: {result_data['filtered_count']}\n"
                f"剩余规则总数: {result_data['total_rules']}\n"
                f"规则分析:\n"
                f"  domain 条目数: {result_data['domain_count']}\n"
                f"  domain_suffix 条目数: {result_data['domain_suffix_count']}\n"
                f"  ip_cidr 条目数: {result_data['ip_cidr_count']}\n"
                f"  process_name 条目数: {result_data['process_name_count']}\n"
                f"  domain_regex 条目数: {result_data['domain_regex_count']}\n"
                f"{'-' * 50}"
            )

    def download_srs_file(self, url):
        """
        下载 .srs 文件到临时目录。
        """
        try:
            # 创建临时目录
            tmp_dir = tempfile.mkdtemp()
            srs_file_path = os.path.join(tmp_dir, os.path.basename(url))

            # 下载文件
            response = requests.get(url, timeout=(10, 60))
            response.raise_for_status()  # 确保请求成功
            with open(srs_file_path, 'wb') as file:
                file.write(response.content)

            # logging.info(f"成功下载 {url} 到 {srs_file_path}")
            return srs_file_path

        except Exception as e:
            logging.error(f"下载 {url} 时出错: {e}")
            return None

    def download_and_parse_json(self, json_file_url):
        """
        下载远程 JSON 文件到临时目录，并解析为 JSON 数据。
        """
        try:
            # logging.info(f"正在下载远程 JSON 文件: {json_file_url}")

            # 创建临时文件用于存储下载的 JSON 文件
            with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tmp_file:
                response = requests.get(json_file_url, stream=True, timeout=(10, 60))
                response.raise_for_status()  # 检查请求是否成功
                for chunk in response.iter_content(chunk_size=8192):
                    tmp_file.write(chunk)
                tmp_file_path = tmp_file.name  # 获取临时文件路径

    
            # 读取临时 JSON 文件
            with open(tmp_file_path, 'r', encoding='utf-8') as file:
                json_data = json.load(file)

            # 清理临时文件
            os.remove(tmp_file_path)
            # logging.info(f"已清理临时文件: {tmp_file_path}")

            return json_data

        except requests.exceptions.RequestException as e:
            logging.error(f"下载 JSON 文件失败: {json_file_url}, 错误: {e}")
        except json.JSONDecodeError as e:
            logging.error(f"解析 JSON 文件失败: {json_file_url}, 错误: {e}")
        except Exception as e:
            logging.error(f"处理 JSON 文件时出现未知错误: {e}")

        return None

    def generate_json_file(self, links, output_file, rule_set_name):
        """
        生成合并后的 JSON 文件并返回处理统计信息。
        """
        # 去重链接
        unique_links = sorted(set(links))

        # Fetch independent upstream inputs concurrently; executor.map preserves
        # the sorted source order so merged output remains deterministic.
        if unique_links:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(4, len(unique_links))
            ) as executor:
                parsed_sources = list(executor.map(self.parse_link_file_to_json, unique_links))
        else:
            parsed_sources = []

        json_file_list = []
        for link, json_file in zip(unique_links, parsed_sources):
            if not isinstance(json_file, dict) or not isinstance(json_file.get("rules"), list):
                raise RuntimeError(f"规则源解析失败或结构无效：{link}")
            json_file_list.append(json_file)

        if not json_file_list:
            raise RuntimeError(f"{rule_set_name}: 没有成功读取任何规则源")
        # 如果只有一个 JSON 文件，直接保存，不调用 merge_json
        if len(json_file_list) == 1 and config.trust_upstream:
            single_file_stats = json_file_list[0]
            final_rules = single_file_stats

            # 检查是否为 geoip 文件，如果是则移除所有 domain 字段
            if "geoip" in output_file:
                if "rules" in final_rules:
                    # 过滤掉包含 domain 字段的规则
                    final_rules["rules"] = [
                        rule for rule in final_rules["rules"] 
                        if "domain" not in rule
                    ]
                # 同时检查顶层是否有 domain 字段
                if "domain" in final_rules:
                    del final_rules["domain"]

            # 统计信息
            domain_count = len(single_file_stats.get("domain", []))
            domain_suffix_count = len(single_file_stats.get("domain_suffix", []))
            ip_cidr_count = len(single_file_stats.get("ip_cidr", []))
            process_name_count = len(single_file_stats.get("process_name", []))
            domain_regex_count = len(single_file_stats.get("domain_regex", []))

            # 顶层信息
            statistics = {
                "filtered_count": 0,
                "total_rules": len(final_rules.get("rules", [])),
                "domain_count": domain_count,
                "domain_suffix_count": domain_suffix_count,
                "ip_cidr_count": ip_cidr_count,
                "process_name_count": process_name_count,
                "domain_regex_count": domain_regex_count
            }

            try:
                with open(output_file, 'w', encoding='utf-8') as file:
                    json.dump(final_rules, file, ensure_ascii=False, indent=4)
            except Exception as e:
                raise RuntimeError(f"保存 JSON 文件失败：{output_file}: {e}") from e

            # 返回统计信息
            return statistics
        # 否则调用 merge_json
        else:
            return self.merge_json(json_file_list, output_file, rule_set_name=rule_set_name)

    def merge_json(self, json_file_list, output_file, rule_set_name):
        """Merge compatible single-field rules, while preserving compound/logic semantics."""
        simple_fields = set(config.map_dict.values()) | {"domain_keyword"}
        domain_fields = {"domain", "domain_suffix", "domain_keyword", "domain_regex"}
        string_fields = simple_fields - {"port", "source_port"}
        merged_values = defaultdict(list)
        structured_rules = []
        structured_seen = set()
        geoip_output = "geoip" in str(output_file)
        original_domain_count = 0

        def canonical(value):
            return json.dumps(
                value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
            )

        def validate_values(field, value, source):
            if isinstance(value, list):
                values = value
            elif isinstance(value, (str, int, float)) and not isinstance(value, bool):
                values = [value]
            else:
                raise RuntimeError(
                    f"{rule_set_name}: unsupported value for {field} in {source}: "
                    f"{type(value).__name__}"
                )

            if field in string_fields and any(not isinstance(item, str) for item in values):
                raise RuntimeError(
                    f"{rule_set_name}: {field} must contain strings in {source}"
                )
            if field in {"ip_cidr", "source_ip_cidr"}:
                for item in values:
                    try:
                        ipaddress.ip_network(item, strict=False)
                    except ValueError as exc:
                        raise RuntimeError(
                            f"{rule_set_name}: invalid {field} value {item!r} in {source}"
                        ) from exc
            if field in {"port", "source_port"} and any(
                not isinstance(item, (str, int)) or isinstance(item, bool)
                for item in values
            ):
                raise RuntimeError(
                    f"{rule_set_name}: {field} must contain strings or integers in {source}"
                )
            return values

        def validate_rule(rule, source, depth=0):
            if depth > 32:
                raise RuntimeError(f"{rule_set_name}: logical rule nesting exceeds 32 in {source}")
            if not isinstance(rule, dict) or not rule:
                raise RuntimeError(f"{rule_set_name}: invalid empty/non-object rule in {source}")

            if "type" in rule:
                if rule.get("type") != "logical":
                    raise RuntimeError(
                        f"{rule_set_name}: unsupported rule type {rule.get('type')!r} in {source}"
                    )
                unexpected = set(rule) - {"type", "mode", "rules", "invert"}
                if unexpected:
                    raise RuntimeError(
                        f"{rule_set_name}: unsupported logical fields {sorted(unexpected)} in {source}"
                    )
                if rule.get("mode") not in {"and", "or"}:
                    raise RuntimeError(f"{rule_set_name}: invalid logical mode in {source}")
                if "invert" in rule and not isinstance(rule["invert"], bool):
                    raise RuntimeError(f"{rule_set_name}: logical invert must be boolean in {source}")
                children = rule.get("rules")
                if not isinstance(children, list) or not children:
                    raise RuntimeError(f"{rule_set_name}: logical rule has no child rules in {source}")
                fields = set()
                for child in children:
                    fields.update(validate_rule(child, source, depth + 1))
                return fields

            unexpected = set(rule) - simple_fields - {"invert"}
            if unexpected:
                raise RuntimeError(
                    f"{rule_set_name}: unsupported rule fields {sorted(unexpected)} in {source}"
                )
            if "invert" in rule and not isinstance(rule["invert"], bool):
                raise RuntimeError(f"{rule_set_name}: rule invert must be boolean in {source}")
            fields = set(rule) - {"invert"}
            if not fields:
                raise RuntimeError(f"{rule_set_name}: rule has no match fields in {source}")
            for field in fields:
                validate_values(field, rule[field], source)
            return fields

        # Validate every upstream rule before merging. Simple one-field rules can
        # be safely deduplicated; multi-field and logical rules retain their AND/OR
        # structure instead of being flattened into unrelated OR rules.
        for source_index, json_file in enumerate(json_file_list):
            if not isinstance(json_file, dict) or not isinstance(json_file.get("rules"), list):
                raise RuntimeError(f"{rule_set_name}: upstream JSON structure is invalid")
            for rule_index, rule in enumerate(json_file["rules"]):
                source = f"source #{source_index + 1}, rule #{rule_index + 1}"
                fields = validate_rule(rule, source)
                if geoip_output and fields & domain_fields:
                    if "type" in rule or len(fields) > 1:
                        raise RuntimeError(
                            f"{rule_set_name}: domain conditions cannot be removed from a "
                            f"compound GeoIP rule in {source}"
                        )
                    # Preserve the historical behavior for standalone domain
                    # rules accidentally included in a GeoIP input.
                    continue

                if "type" not in rule and len(fields) == 1 and "invert" not in rule:
                    field = next(iter(fields))
                    values = validate_values(field, rule[field], source)
                    merged_values[field].extend(values)
                else:
                    key = canonical(rule)
                    if key not in structured_seen:
                        structured_seen.add(key)
                        structured_rules.append(copy.deepcopy(rule))

        original_domain_count = len(set(merged_values.get("domain", [])))
        string_rules = [
            {field: values}
            for field, values in merged_values.items()
            if values and all(isinstance(value, str) for value in values)
        ]
        # Retain the shared engine's domain suffix, regex exclusion and CIDR
        # aggregation behavior for string-valued fields.
        cleaned_string_rules = deduplicate_json(string_rules)
        cleaned_values = {
            field: values
            for item in cleaned_string_rules
            for field, values in item.items()
        }

        # Numeric port selectors cannot pass through the string-only shared
        # engine. Keep their original JSON types and perform stable exact dedup.
        for field, values in merged_values.items():
            if values and not all(isinstance(value, str) for value in values):
                unique = {canonical(value): value for value in values}
                cleaned_values[field] = [unique[key] for key in sorted(unique)]

        if geoip_output:
            cleaned_values.pop("domain", None)
            cleaned_values.pop("domain_suffix", None)
            cleaned_values.pop("domain_keyword", None)
            cleaned_values.pop("domain_regex", None)

        final_rules = [
            {field: values}
            for field, values in sorted(cleaned_values.items())
            if values
        ]
        final_rules.extend(structured_rules)

        try:
            with open(output_file, "w", encoding="utf-8") as file:
                json.dump(
                    {"version": 4, "rules": final_rules},
                    file,
                    ensure_ascii=False,
                    indent=4,
                )
        except Exception as exc:
            raise RuntimeError(f"保存 JSON 文件失败：{output_file}: {exc}") from exc

        domain_values = cleaned_values.get("domain", [])
        return {
            "filtered_count": max(0, original_domain_count - len(domain_values)),
            "total_rules": sum(
                len(values) for values in cleaned_values.values()
            ) + len(structured_rules),
            "domain_count": len(domain_values),
            "domain_suffix_count": len(cleaned_values.get("domain_suffix", [])),
            "ip_cidr_count": len(cleaned_values.get("ip_cidr", [])),
            "process_name_count": len(cleaned_values.get("process_name", [])),
            "domain_regex_count": len(cleaned_values.get("domain_regex", [])),
        }

    def decompile_srs_to_json(self, srs_file_url):
        """
        处理远程 .srs 文件，下载并使用 sing-box 的 decompile 命令转换为 JSON 文件。
        """
        try:
            # 下载 .srs 文件到临时目录
            srs_file = self.download_srs_file(srs_file_url)
            if not srs_file:
                logging.error(f"下载 .srs 文件失败: {srs_file_url}")
                return None

            # 解编译 SRS 文件为 JSON
            output_json_path = srs_file.replace(".srs", ".json")
            result = subprocess.run(
                ["sing-box", "rule-set", "decompile", "--output", output_json_path, srs_file],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                raise RuntimeError(f"SRS 反编译失败：{srs_file}: {result.stderr.strip()}")
            # logging.info(f"成功将 SRS 文件 {srs_file} 解编译为 JSON 文件 {output_json_path}")

            # 读取解编译后的 JSON 文件并返回
            with open(output_json_path, 'r', encoding='utf-8') as file:
                json_data = json.load(file)

            # 清理临时文件
            os.remove(srs_file)
            os.remove(output_json_path)

            return json_data

        except Exception as e:
            logging.error(f"处理 SRS 文件 {srs_file_url} 时出错: {e}")
            return None

    def parse_link_file_to_json(self, link):
        """
        解析给定的链接并返回处理后的 JSON 数据。
        """
        try:
            # logging.info(f"正在解析链接: {link}")

            if link.endswith('.json'):
                logging.debug(f"检测到 JSON 文件 {link}，直接返回内容")
                return self.download_and_parse_json(link)

            if link.endswith('.srs'):
                logging.debug(f"检测到 SRS 文件 {link}，正在进行解编译处理")
                json_file = self.decompile_srs_to_json(link)
                return json_file

            if any(keyword in link for keyword in config.ls_keyword):
                json_file = self.parse_littlesnitch_file(link)
                return json_file

            df, parsed_rules = parse_and_convert_to_dataframe(link)
            rules_list = [parsed_rules]
            logging.debug(f"生成的 DataFrame: {df.head()}")
            df = df[~df['pattern'].str.contains('IP-CIDR6')].reset_index(drop=True)
            df = df[~df['pattern'].str.contains('#')].reset_index(drop=True)
            df = df[df['pattern'].isin(config.map_dict.keys())].reset_index(drop=True)
            df = df.drop_duplicates().reset_index(drop=True)
            df['pattern'] = df['pattern'].replace(config.map_dict)

            result_rules = {"version": 4, "rules": []}
            # Preserve parsed logical AND rules; previously this list was built
            # by read_list_from_url but never added to the final rule set.
            result_rules["rules"].extend(
                rule for source_rules in rules_list for rule in source_rules
            )
            domain_entries = []
            for pattern, addresses in df.groupby('pattern')['address'].apply(list).to_dict().items():
                if pattern == 'domain_suffix':
                    rule_entry = {pattern: [address.strip() for address in addresses]}
                    result_rules["rules"].append(rule_entry)
                elif pattern == 'domain':
                    domain_entries.extend([address.strip() for address in addresses])
                else:
                    rule_entry = {pattern: [address.strip() for address in addresses]}
                    result_rules["rules"].append(rule_entry)

            domain_entries = sorted(set(domain_entries))
            if domain_entries:
                result_rules["rules"].insert(0, {'domain': domain_entries})

            logging.debug(f"生成的 JSON 数据: {result_rules}")
            return result_rules

        except Exception as e:
            logging.error(f"解析链接 {link} 出现错误: {e}")
            return None

    def process_cn_geolocation_overlap(self, directory):
        """Keep geosite:cn as the priority category and subtract its overlap from geolocation-!cn."""
        cn_path = os.path.join(directory, "geosite-cn.json")
        non_cn_path = os.path.join(directory, "geosite-geolocation-!cn.json")
        missing = [path for path in (cn_path, non_cn_path) if not os.path.isfile(path)]
        if missing:
            raise RuntimeError(
                "CN/geolocation-!cn overlap check requires both rule files: "
                + ", ".join(missing)
            )

        cn_data = load_json(cn_path)
        non_cn_data = load_json(non_cn_path)
        if not isinstance(cn_data, dict) or not isinstance(cn_data.get("rules"), list):
            raise RuntimeError(f"Invalid geosite:cn rule file: {cn_path}")
        if not isinstance(non_cn_data, dict) or not isinstance(non_cn_data.get("rules"), list):
            raise RuntimeError(f"Invalid geosite:geolocation-!cn rule file: {non_cn_path}")

        remaining, removed = subtract_domain_overlaps(
            cn_data["rules"], non_cn_data["rules"]
        )
        non_cn_data["rules"] = remaining
        with open(non_cn_path, "w", encoding="utf-8") as file:
            json.dump(non_cn_data, file, ensure_ascii=False, indent=4)

        logging.info(
            "跨分类去重完成：以 geosite:cn 为优先，从 geosite:geolocation-!cn "
            f"移除 {removed} 项重叠规则"
        )
        return removed

    def process_category_files(self, directory):
        # 找到包含 category 的文件并按类别分组
        category_files = sorted(f for f in os.listdir(directory) if "category" in f and f.endswith('.json'))
        grouped_files = defaultdict(list)

        # 按类别分组文件，例如 geoip-category-communitaion.json -> geoip-category-communitaion
        for file in category_files:
            base_name = file.split("@")[0].replace(".json", "")
            grouped_files[base_name].append(file)

        # 分别处理每一组文件
        for category, files in sorted(grouped_files.items()):
            logging.info(f"处理类别：{category}")
            self.process_single_category(directory, category, sorted(files))

    def process_single_category(self, directory, category, files):
        # 分组文件
        general_files = sorted(f for f in files if "@" not in f)
        non_cn_files = sorted(f for f in files if "@!cn" in f)
        cn_files = sorted(f for f in files if "@cn" in f)

        # 如果没有全体文件，跳过
        if not general_files:
            logging.info(f"跳过处理 {category}，因为没有全体文件")
            return

        # 加载全体文件
        general_file_path = os.path.join(directory, general_files[0])
        general_data = load_json(general_file_path).get("rules",[])

        # 如果同时有 @cn 和 @!cn 文件
        if cn_files and non_cn_files:
            # 优先处理非 cn 文件
            cn_path = os.path.join(directory, cn_files[0])
            non_cn_path = os.path.join(directory, non_cn_files[0])

            cn_data = load_json(cn_path).get("rules",[])

            # 从全体文件中剔除 cn 文件的规则，剩余部分保存到 非cn 文件
            updated_non_cn_data = subtract_rules(general_data, cn_data)

            # @!cn 文件已存在，增量更新.
            non_cn_data = load_json(non_cn_path).get("rules",[])
            updated_non_cn_data = merge_rules(non_cn_data, updated_non_cn_data)

            # !cn 增量更新，cn不变
            final_non_cn_data = updated_non_cn_data
            final_cn_data = cn_data

            final_non_cn_data, semantic_removed = subtract_domain_overlaps(
                final_cn_data, final_non_cn_data
            )
            final_non_cn_data = deduplicate_json(final_non_cn_data)
            final_non_cn_data = convert_sets_to_lists(final_non_cn_data)
            if semantic_removed:
                logging.info(
                    f"{category}: CN 优先清理既有 @!cn 重叠规则 {semantic_removed} 项"
                )

            # 保存去重后的非cn文件
            save_json(final_non_cn_data, non_cn_path)
            save_json(final_cn_data, cn_path)

        # 只有 @cn 文件
        elif cn_files and not non_cn_files:
            cn_path = os.path.join(directory, cn_files[0])
            cn_data = load_json(cn_path).get("rules",[])

            # 从全体文件中剔除 cn 文件的规则，剩余部分保存到 非cn 文件
            non_cn_data = subtract_rules(general_data, cn_data)
            non_cn_path = os.path.join(directory, f"{category}@!cn.json")

            final_non_cn_data = non_cn_data
            final_cn_data = cn_data

            final_non_cn_data, semantic_removed = subtract_domain_overlaps(
                final_cn_data, final_non_cn_data
            )
            final_non_cn_data = deduplicate_json(final_non_cn_data)
            if semantic_removed:
                logging.info(
                    f"{category}: CN 优先清理生成的 @!cn 重叠规则 {semantic_removed} 项"
                )

            save_json(final_non_cn_data, non_cn_path)
            save_json(final_cn_data, cn_path)

        # 只有 @!cn 文件
        elif non_cn_files and not cn_files:
            non_cn_path = os.path.join(directory, non_cn_files[0])
            non_cn_data = load_json(non_cn_path).get("rules",[])

            # 从全体文件中剔除 非cn 文件的规则，更新 cn 文件
            cn_data = subtract_rules(general_data, non_cn_data)
            cn_path = os.path.join(directory, f"{category}@cn.json")

            final_non_cn_data = non_cn_data
            final_cn_data, semantic_removed = subtract_domain_overlaps(
                final_non_cn_data, cn_data
            )
            final_cn_data = deduplicate_json(final_cn_data)
            if semantic_removed:
                logging.info(
                    f"{category}: 根据既有 @!cn 清理生成的 @cn 重叠规则 {semantic_removed} 项"
                )

            save_json(final_non_cn_data, non_cn_path)
            save_json(final_cn_data, cn_path)

        else:
            logging.info(f"跳过处理 {category}，因为没有 @cn 或 @!cn 文件")
            return

        try:
            os.remove(general_file_path)
        except OSError as e:
            logging.error(f"删除全体文件 {general_files[0]} 失败: {e}")


    def main(self):
        source_directory = config.source_dir
        output_directory = config.singbox_output_directory

        # 清空 output_directory
        if os.path.exists(output_directory):
            shutil.rmtree(output_directory)
        os.makedirs(output_directory)

        yaml_files = sorted(f for f in os.listdir(source_directory) if f.endswith('.yaml'))
        for yaml_file in yaml_files:
            print('正在处理{}'.format(yaml_file))
            yaml_file_path = os.path.join(source_directory, yaml_file)
            # 检查 adg文件
            if any(keyword in yaml_file for keyword in config.adg_keyword):
                if not self.parse_adguard_file(yaml_file_path, output_directory):
                    raise RuntimeError(f"AdGuard parsing failed: {yaml_file_path}")
            else:
                self.parse_yaml_file(yaml_file_path, output_directory)

        # 生成 SRS 文件
        self.process_category_files(output_directory) # 拆分!cn规则 与 cn规则
        self.process_cn_geolocation_overlap(output_directory)
        json_files = sorted(f for f in os.listdir(output_directory) if f.endswith('.json'))

        def compile_srs_file(json_file):
            json_file_path = os.path.join(output_directory, json_file)
            srs_path = json_file_path.replace(".json", ".srs")
            result = subprocess.run(
                ["sing-box", "rule-set", "compile", "--output", srs_path, json_file_path],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                raise RuntimeError(f"SRS 编译失败：{json_file_path}: {result.stderr.strip()}")
            if not os.path.isfile(srs_path) or os.path.getsize(srs_path) == 0:
                raise RuntimeError(f"SRS 编译未生成有效文件：{srs_path}")
            logging.debug(f"成功生成 SRS 文件 {srs_path}")

        if json_files:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(4, len(json_files))
            ) as executor:
                list(executor.map(compile_srs_file, json_files))


if __name__ == "__main__":
    # 使用类的实例
    rule_parser = RuleParser()
    rule_parser.main()
