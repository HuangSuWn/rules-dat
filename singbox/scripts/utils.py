# utils.py

import requests
import json
import io
import re
import ipaddress
import pandas as pd
import yaml
import logging

from config import config

import sys
from pathlib import Path
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
from shared.rule_engine import SuffixTrie, deduplicate_rule_mapping, normalize_domain



def merge_rules(existing_data, new_data):
    """
    合并两个规则集，不进行去重。
    如果传入的数据是列表，则直接合并。
    如果传入的数据是字典，按字段进行合并。
    """
    # 如果输入数据是列表，直接合并
    if isinstance(existing_data, list) and isinstance(new_data, list):
        return existing_data + new_data

    # 否则，按字段进行合并
    merged_data = {
        "process_name": (existing_data.get("process_name", []) if isinstance(existing_data, dict) else [])
                        + (new_data.get("process_name", []) if isinstance(new_data, dict) else []),
        "domain": (existing_data.get("domain", []) if isinstance(existing_data, dict) else [])
                  + (new_data.get("domain", []) if isinstance(new_data, dict) else []),
        "domain_suffix": (existing_data.get("domain_suffix", []) if isinstance(existing_data, dict) else [])
                         + (new_data.get("domain_suffix", []) if isinstance(new_data, dict) else []),
        "ip_cidr": (existing_data.get("ip_cidr", []) if isinstance(existing_data, dict) else [])
                   + (new_data.get("ip_cidr", []) if isinstance(new_data, dict) else []),
        "domain_regex": (existing_data.get("domain_regex", []) if isinstance(existing_data, dict) else [])
                        + (new_data.get("domain_regex", []) if isinstance(new_data, dict) else [])
    }
    return merged_data


def read_yaml_from_url(url):
    response = requests.get(url, timeout=(10, 60))
    response.raise_for_status()
    return yaml.safe_load(response.text)


def read_list_from_url(url):
    try:
        response = requests.get(url, timeout=(10, 60))
        response.raise_for_status()
        df = pd.read_csv(
            io.StringIO(response.text),
            header=None,
            names=['pattern', 'address', 'other', 'other2', 'other3'],
        )
    except Exception as e:
        raise RuntimeError(f"读取规则源失败：{url}: {e}") from e

    filtered_rows = []
    rules = []

    if 'AND' in df['pattern'].values:
        and_rows = df[df['pattern'].str.contains('AND', na=False)]
        for _, row in and_rows.iterrows():
            rule = {"type": "logical", "mode": "and", "rules": []}
            pattern = ",".join(row.values.astype(str))
            components = re.findall(r'\((.*?)\)', pattern)
            for component in components:
                for keyword in config.map_dict.keys():
                    if keyword in component:
                        match = re.search(f'{keyword},(.*)', component)
                        if match:
                            value = match.group(1)
                            rule["rules"].append({config.map_dict[keyword]: value})
            rules.append(rule)
    for index, row in df.iterrows():
        if 'AND' not in row['pattern']:
            filtered_rows.append(row)
    df_filtered = pd.DataFrame(filtered_rows, columns=['pattern', 'address', 'other', 'other2', 'other3'])
    return df_filtered, rules


def is_ipv4_or_ipv6(address):
    try:
        ipaddress.IPv4Network(address)
        return 'ipv4'
    except ValueError:
        try:
            ipaddress.IPv6Network(address)
            return 'ipv6'
        except ValueError:
            return None


def clean_json_data(data):
    """清洗 JSON 数据，移除末尾多余的逗号。"""
    cleaned_data = re.sub(r',\s*]', ']', data)  # 处理数组末尾的逗号
    cleaned_data = re.sub(r',\s*}', '}', cleaned_data)  # 处理对象末尾的逗号
    return cleaned_data


def clean_denied_domains(domains):
    """清洗 denied-remote-domains 列表中的域名并分类。"""
    cleaned_domains = {
        "domain": [],
        "domain_suffix": []
    }

    for domain in domains:
        domain = domain.strip()  # 去除前后空格
        if domain:  # 确保域名不为空
            parts = domain.split('.')
            # 判断是否为没有子域名的域名
            if len(parts) == 2:  # 例如 "0512s.com"
                cleaned_domains["domain"].append(domain)
                cleaned_domains["domain_suffix"].append("." + domain)  # 将带点的形式添加到 domain_suffix
            elif len(parts) > 2:  # 例如 "counter.packa2.cz"
                cleaned_domains["domain"].append(domain)

    return cleaned_domains


def parse_and_convert_to_dataframe(link):
    rules = []
    try:
        if link.endswith('.yaml') or link.endswith('.txt'):
            yaml_data = read_yaml_from_url(link)
            rows = []
            if not isinstance(yaml_data, str):
                items = yaml_data.get('payload', [])
            else:
                lines = yaml_data.splitlines()
                line_content = lines[0]
                items = line_content.split()
            for item in items:
                address = item.strip("'")
                if ',' not in item:
                    if is_ipv4_or_ipv6(item):
                        pattern = 'IP-CIDR'
                    else:
                        if address.startswith('+') or address.startswith('.'):
                            pattern = 'DOMAIN-SUFFIX'
                            address = address[1:]
                            if address.startswith('.'):
                                address = address[1:]
                        else:
                            pattern = 'DOMAIN'
                else:
                    pattern, address = item.split(',', 1)
                if pattern == "IP-CIDR" and "no-resolve" in address:
                    address = address.split(',', 1)[0]
                rows.append({'pattern': pattern.strip(), 'address': address.strip(), 'other': None})
            df = pd.DataFrame(rows, columns=['pattern', 'address', 'other'])
        else:
            df, rules = read_list_from_url(link)
    except Exception as e:
        raise RuntimeError(f"解析规则源失败：{link}: {e}") from e

    # logging.info(f"成功解析链接 {link}")
    return df, rules


def _simple_string_rule(rule):
    """Return true only for one-field rules that can be safely flattened."""
    if not isinstance(rule, dict) or len(rule) != 1:
        return False
    values = next(iter(rule.values()))
    if isinstance(values, str):
        return True
    return isinstance(values, (list, tuple, set)) and all(
        isinstance(value, str) for value in values
    )


def _canonical_rule_value(value, field=None):
    """Canonicalize set-like selector values without changing rule semantics."""
    if isinstance(value, dict):
        return {
            key: _canonical_rule_value(value[key], key)
            for key in sorted(value)
        }
    if isinstance(value, (list, tuple, set)):
        items = [_canonical_rule_value(item, field) for item in value]
        # sing-box selector arrays are OR sets; logical child rules are
        # commutative for both AND and OR. Sorting/deduplication is safe here.
        encoded = {
            json.dumps(item, ensure_ascii=False, sort_keys=True, separators=(",", ":")): item
            for item in items
        }
        return [encoded[key] for key in sorted(encoded)]
    if isinstance(value, str):
        if field in ("domain", "domain_suffix"):
            normalized = normalize_domain(value)
            return normalized if normalized is not None else value.strip()
        if field in ("ip_cidr", "source_ip_cidr", "destination_ip_cidr"):
            try:
                return str(ipaddress.ip_network(value.strip(), strict=False))
            except ValueError:
                return value.strip()
        if field in (
            "domain_keyword", "domain_regex", "process_name", "process_path",
            "package_name", "user", "network", "protocol", "source",
            "rule_set", "outbound", "action",
        ):
            return value.strip()
    return value


def _canonical_rule(rule):
    canonical = _canonical_rule_value(rule)
    return json.dumps(
        canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def subtract_rules(base_data, subtract_data):
    """Subtract simple selectors by value and compound selectors only by exact rule."""
    saved_data = {}
    structured_subtract = set()

    for rule in subtract_data:
        if _simple_string_rule(rule):
            category, values = next(iter(rule.items()))
            values = [values] if isinstance(values, str) else list(values)
            saved_data.setdefault(category, set()).update(values)
        elif isinstance(rule, dict):
            # Subtracting one part of a compound/logic expression would change
            # its meaning, so only remove an exactly identical structured rule.
            structured_subtract.add(_canonical_rule(rule))

    merged_data = merge_rules(base_data, subtract_data)
    deduplicated_data = deduplicate_json(merged_data)

    result = [
        item for item in deduplicated_data
        if not (
            isinstance(item, dict)
            and not _simple_string_rule(item)
            and _canonical_rule(item) in structured_subtract
        )
    ]

    for item in result:
        if not _simple_string_rule(item):
            continue
        category, values = next(iter(item.items()))
        excluded = saved_data.get(category)
        if excluded:
            kept = [value for value in values if value not in excluded]
            if kept:
                item[category] = kept
            else:
                item.clear()

    return [item for item in result if item]


def subtract_domain_overlaps(primary_rules, secondary_rules):
    """Remove secondary domain selectors already fully covered by primary selectors.

    Exact domains and suffixes are normalized before comparison. A primary
    suffix also covers nested secondary domains/suffixes; primary keywords
    cover narrower keywords and matching domain selectors; primary regexes
    are applied only to secondary exact-domain entries. Structured rules are
    removed only when the complete canonical rule is identical.
    """
    if not isinstance(primary_rules, list) or not isinstance(secondary_rules, list):
        raise ValueError("domain overlap inputs must be rule lists")

    primary_domains = set()
    primary_suffixes = set()
    suffix_trie = SuffixTrie()
    primary_keywords = set()
    primary_regex_values = set()
    primary_regexes = []
    primary_structured = set()

    for rule in primary_rules:
        if not _simple_string_rule(rule):
            if isinstance(rule, dict):
                primary_structured.add(_canonical_rule(rule))
            continue

        field, raw_values = next(iter(rule.items()))
        if field not in {"domain", "domain_suffix", "domain_keyword", "domain_regex"}:
            continue
        values = [raw_values] if isinstance(raw_values, str) else list(raw_values)
        for raw_value in values:
            value = raw_value.strip()
            if field == "domain":
                primary_domains.add(normalize_domain(value) or value.lower().rstrip("."))
            elif field == "domain_suffix":
                normalized = normalize_domain(value)
                fallback = normalized or value.lower().lstrip(".").rstrip(".")
                primary_suffixes.add(fallback)
                if normalized:
                    suffix_trie.insert(normalized)
            elif field == "domain_keyword":
                if value:
                    primary_keywords.add(value.lower())
            elif field == "domain_regex":
                if not value:
                    continue
                primary_regex_values.add(value)
                try:
                    primary_regexes.append(re.compile(value))
                except re.error:
                    pass

    def is_covered(field, raw_value):
        value = raw_value.strip()
        if field == "domain":
            candidate = normalize_domain(value) or value.lower().rstrip(".")
            if candidate in primary_domains or suffix_trie.covered_by(candidate):
                return True
            if any(keyword in candidate for keyword in primary_keywords):
                return True
            return any(pattern.search(candidate) for pattern in primary_regexes)

        if field == "domain_suffix":
            normalized = normalize_domain(value)
            candidate = normalized or value.lower().lstrip(".").rstrip(".")
            if candidate in primary_suffixes:
                return True
            if normalized and suffix_trie.covered_by(normalized):
                return True
            return any(keyword in candidate for keyword in primary_keywords)

        if field == "domain_keyword":
            candidate = value.lower()
            return candidate in primary_keywords or any(
                keyword in candidate for keyword in primary_keywords
            )

        if field == "domain_regex":
            return value in primary_regex_values

        return False

    remaining = []
    removed = 0
    for rule in secondary_rules:
        if _simple_string_rule(rule):
            field, raw_values = next(iter(rule.items()))
            if field not in {"domain", "domain_suffix", "domain_keyword", "domain_regex"}:
                remaining.append(rule)
                continue
            values = [raw_values] if isinstance(raw_values, str) else list(raw_values)
            kept = []
            for value in values:
                if is_covered(field, value):
                    removed += 1
                else:
                    kept.append(value)
            if kept:
                remaining.append({field: kept})
            continue

        if isinstance(rule, dict) and _canonical_rule(rule) in primary_structured:
            removed += 1
        else:
            remaining.append(rule)

    return remaining, removed


def load_json(filepath):
    """加载 JSON 文件"""
    with open(filepath, "r", encoding="utf-8") as f:
        return json.load(f)


def save_json(data, filepath):
    """保存 JSON 文件"""
    try:
        # 假设 data 已经是一个包含规则的列表，如：{"domain": [...]}, {"ip_cidr": [...]}, ...
        result = {
            "version": 4,
            "rules": data
        }
        with open(filepath, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=4)
    except Exception as e:
        raise RuntimeError(f"保存规则 JSON 失败：{filepath}: {e}") from e


def deduplicate_json(data):
    """Deduplicate simple selectors while preserving compound and logical rules."""
    regexes = set()
    for rule in data:
        if _simple_string_rule(rule):
            category, values = next(iter(rule.items()))
            if category == "domain_regex":
                values = [values] if isinstance(values, str) else values
                regexes.update(values)

    simple_rules = []
    structured_rules = []
    structured_seen = set()

    for rule in data:
        if not isinstance(rule, dict):
            continue
        if not _simple_string_rule(rule):
            key = _canonical_rule(rule)
            if key not in structured_seen:
                structured_seen.add(key)
                structured_rules.append(rule)
            continue

        category, raw_values = next(iter(rule.items()))
        values = [raw_values] if isinstance(raw_values, str) else list(raw_values)
        if category == "domain" and regexes:
            values = [
                value for value in values
                if not any(match_domain_regex(value, regex) for regex in regexes)
            ]
        elif category == "domain_suffix" and regexes:
            values = [
                value for value in values
                if not any(match_domain_suffix_regex(value, regex) for regex in regexes)
            ]
        simple_rules.append({category: values})

    cleaned = deduplicate_rule_mapping(simple_rules)
    result = [{category: values} for category, values in cleaned.items()]
    result.extend(structured_rules)
    return result


def convert_sets_to_lists(data):
    """递归地将字典中的所有 set 转换为 list"""
    if isinstance(data, dict):
        return {key: convert_sets_to_lists(value) for key, value in data.items()}
    elif isinstance(data, list):
        return [convert_sets_to_lists(item) for item in data]
    elif isinstance(data, set):
        return sorted(data)
    else:
        return data


def match_domain_regex(domain, regex):
    """
    根据 domain 和 domain_regex 判断是否匹配
    假设这里是简单的正则匹配，你可以根据实际情况调整
    """
    return bool(re.search(regex, domain))


def match_domain_suffix_regex(suffix, regex):
    """
    用于匹配 domain_suffix 的正则表达式，确保是匹配后缀
    """
    return bool(re.match(f"^{regex}$", suffix))
