# honk-rules-dat

为 `honk`（桌面端 & Android 端）自动融合并深度去重构建的 `geosite.dat` / `geoip.dat` 云端仓库。

## 融合上游源（7 源）

1. [MetaCubeX/meta-rules-dat](https://github.com/MetaCubeX/meta-rules-dat)（基础 `geosite.dat` / `geoip.dat`，亦为 Surfing 全部 `.mrs` 的上游）
2. [blackmatrix7/ios_rule_script](https://github.com/blackmatrix7/ios_rule_script)（完整 `*_Classical.yaml` / `*_Domain.yaml` + `*_IP.yaml`）
3. [GitMetaio/Surfing](https://github.com/GitMetaio/Surfing)（`AWAvenue-Ads-Rule` 去广告库、`自定义规则.list` IMS/VoWiFi 放行、`WebRTC.list`）
4. [Hackl0us/GeoIP2-CN](https://github.com/Hackl0us/GeoIP2-CN)（`CN-ip-cidr.txt` IPv4）
5. [ispip.clang.cn/all_cn_ipv6.txt](https://ispip.clang.cn/all_cn_ipv6.txt)（大陆运营商 IPv6）
6. [X-Shelby/geoip](https://github.com/X-Shelby/geoip)（`cn_v4.txt` + `cn_v6.txt`）
7. [IPinfo Lite](https://ipinfo.io/lite) 免费国家数据库（`ipinfo_lite.csv.gz`，通过 Actions Secret `IPINFO_TOKEN` 拉取，仅按国家码 `country_code == CN` 提取中国 IPv4 + IPv6 参与超网聚合与去重）

## Honk 数据源模式

修改 `honk/config.json` 中的 `source_mode` 即可切换输入来源：

```json
{
  "source_mode": "native",
  "exclude_categories": ["fakeip-filter"],
  "native_geosite_categories": ["bilibili"],
  "native_geoip_categories": ["cn"]
}
```

- `native`：沿用 Honk 原有 7 个上游源，执行融合与分类；GeoSite 按 `private > lan > cn > 其他` 优先级去重，GeoIP 保留核心海外服务与大陆 CN 的冲突扣减。
- `sing-box`：使用同一次工作流构建出的 `singbox/dist/*.json` 规则集。所有 `geosite-*.json` 转换为 Honk `geosite.dat` 并应用相同的 GeoSite 分类优先级；所有 `geoip-*.json` 转换为 Honk `geoip.dat`。域名类型映射为 Honk 的 Full、Domain、Keyword、Regex，IP CIDR 按 IPv4/IPv6 分别聚合。
- `hybrid`（当前默认）：以 `sing-box` 转换结果为基础，再从完整 native 构建结果中按名单选取分类补入并去重。通过 `native_geosite_categories` 指定要补入的 Geosite 分类，通过 `native_geoip_categories` 指定要补入的 GeoIP 分类；两份名单互相独立，空数组表示不从该类型补入任何 native 分类。只合并指定分类，不会把 native 的全部分类带入。两份名单仅在 `hybrid` 模式生效。
- `native_geosite_rename` / `native_geoip_rename`：仅 `hybrid` 生效，使用 JSON 对象配置 `原分类: 新分类`。映射中的 native 分类会自动选入并改名，再与 sing-box 同名分类融合去重；例如 `{"overseas":"proxy"}`。未映射分类仍按原名合并，原有 `native_*_categories` 名单继续有效。
- `exclude_categories`：仅联动模式生效，填写最终分类名（小写，不带 `geosite-` / `geoip-` 文件前缀）；命中的分类不会转换进 Honk `.dat`。默认 `[]`，不排除任何分类；例如 `["fakeip-filter"]`。`native` 模式忽略此项。

三种模式均执行 `private > lan > cn > 其他` 的 GeoSite 分类优先级。只有被高优先级规则完整覆盖的低优先级条目才会删除；部分重叠的父级后缀会保留，不同属性组也会分别匹配。三种模式的最终 `.dat` 分类代码统一移除 `merged-` 前缀；`geoip.dat` 另外移除 `-ip` 后缀。所有分类代码统一使用小写。例如 `merged-bilibili` 输出为 `bilibili`，`merged-telegram-ip` 输出为 `telegram`，`CN` 输出为 `cn`。重命名后若与上游已有分类重名，会合并规则而不是覆盖。

## 自定义 Geosite 分类

将自定义规则放入 `honk/geosite/`，每个 `.txt` 文件对应一个分类，文件名就是最终分类名（小写）。构建时自动读取目录下全部分类文件并融合去重，无需在 `config.json` 中登记。

例如 `honk/geosite/video.txt`：

```text
suffix:example.com
suffix:example.net
```

每行填写一条 `suffix:` 域名规则，空行和 `#` 注释会忽略。新增 `app.txt`、`social.txt` 等文件即可自动生成对应分类。该目录中的分类在 `native` 和 `hybrid` 模式都会参与构建；`hybrid` 会自动将这些自定义分类与 sing-box 同名分类融合去重。

## 自定义 GeoIP 分类

将自定义 IPv4/IPv6 网段放入 `honk/geoip/`，每个 `.txt` 文件对应一个分类，文件名就是最终分类名（小写）。每行填写一个 CIDR，支持空行和 `#` 注释；构建时会校验网段，并与同名 GeoIP 分类融合、聚合去重，无需在 `config.json` 中登记。

例如 `honk/geoip/private.txt`：

```text
100.64.0.0/10
224.0.0.0/4
255.255.255.255/32
```

自定义 GeoIP 分类在 `native` 模式直接写入结果；在 `hybrid` 模式直接并入 sing-box 最终结果，并与基础分类及改名后的 native 分类一起聚合，不要求 native 数据源本身存在该分类。两种自定义目录都不参与纯 `sing-box` 模式。

`sing-box` 模式不会重新下载 Honk 原来的 7 个上游源；`hybrid` 模式会额外构建 native 数据作为分类补充源。两种模式都不会修改 sing-box 的 JSON/SRS 产物。缺少规则文件、名单中的 native 分类不存在、出现不支持的 GeoIP country-code 选择器或转换/校验失败时会直接失败，不会静默切换数据源。

## 融合去重与诊断报告

- 域名统一转为小写 ASCII/Punycode，校验 DNS 标签长度与边界；保留 `_sip._tcp` 等服务发现标签。
- Regex 按原始大小写保留，不会套用普通域名的小写规范化；不支持的正则语法仍按原有兼容性规则过滤。
- 同分类内执行精确去重与 DNS 后缀覆盖消除；GeoSite 属性不同的条目不会互相覆盖。
- GeoIP 按 IPv4 / IPv6 分开进行 CIDR 聚合；海外核心服务与大陆 CN 的冲突扣减继续保留。
- sing-box 复合规则和逻辑 AND/OR 规则按规范化结构识别等价项，保留原有字段、数值类型和逻辑结构，不拆散条件。
- 构建产物的 `BUILD.txt` 保留来源贡献统计，用于查看 MetaCubeX、Blackmatrix7、Surfing、AWAvenue 及 CN GeoIP 输入的来源数据情况。
- Hybrid 模式的原生来源贡献按来源汇总数量；构建报告仅保留合并统计、分类数量与来源信息。

## 自动发布计划

- **GitHub Actions**：每天北京时间 **`00:00`**（UTC `0 16 * * *`，与 sing-box 共用同一工作流；`native` 模式下 Honk 与 sing-box 并行构建，`sing-box` 模式下 Honk 等待本次 sing-box 产物，`hybrid` 模式下先并行构建 sing-box 与 native 数据，再合并指定 native 分类）构建、校验并发布到直链通道。`native` 模式拉取 7 个上游源，并执行原有 Trie 域名覆盖去重、CIDR 超网聚合、跨桶冲突扣减和完整性校验：
  1. **直链通道（`release` 分支的 `honk/` 子目录，HTTP 200 无重定向，供 `honk` 直接拉取）**：
     - `geosite.dat`: `https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geosite.dat`
     - `geoip.dat`: `https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geoip.dat`
     - jsDelivr CDN 镜像：`https://fastly.jsdelivr.net/gh/HuangSuWn/rules-dat@release/honk/{geosite,geoip}.dat`
     - 校验文件（`honk` 自动拉取验证）：同名 `.sha256sum`
- 也可在 Actions 页面运行 **Rules Build & Publish** 工作流手动触发；该工作流会按 `honk/config.json` 中的模式构建并校验规则库，全部必需任务通过后统一更新 `release` 分支；Actions 运行记录仅保留最新 **1 次**。

> 注：`honk` 的 `geodata` 下载器刻意不跟随 HTTP 302 重定向，因此 `assets.geodata` 必须配置 `raw.githubusercontent.com/.../release/honk/...`（或 `fastly.jsdelivr.net`）直链，不能填写会 302 跳转的 GitHub Releases 下载地址。
