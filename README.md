# Rules Data

**Rules Data** 用于自动获取、整理、融合、去重并发布网络规则数据，为 **sing-box** 和 **Honk** 提供各自原生格式的规则文件。

仓库以 `main` 保存源码、数据源配置和构建脚本；GitHub Actions 负责构建与校验；正式产物统一发布到 `release` 分支。使用者可以直接下载规则文件，不需要自行运行转换流程。

## 产物与下载

| 通道 | 格式 | 发布目录 | 说明 |
| --- | --- | --- | --- |
| sing-box | JSON、SRS | `release/sing-box/` | 按规则类别和来源配置生成 sing-box rule-set |
| Honk | `geosite.dat`、`geoip.dat` | `release/honk/` | Honk 使用的域名与 IP geodata |

### sing-box

文件直链格式：

```text
https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/sing-box/<文件名>
```

### Honk

- [geosite.dat](https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geosite.dat)
- [geoip.dat](https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geoip.dat)
- [geosite.dat.sha256sum](https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geosite.dat.sha256sum)
- [geoip.dat.sha256sum](https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geoip.dat.sha256sum)

也提供 jsDelivr 镜像：

```text
https://fastly.jsdelivr.net/gh/HuangSuWn/rules-dat@release/honk/geosite.dat
https://fastly.jsdelivr.net/gh/HuangSuWn/rules-dat@release/honk/geoip.dat
```

Honk 的 geodata 下载器不跟随 HTTP 302 重定向。请使用上面的 `raw.githubusercontent.com` 或 jsDelivr 直链，不要使用可能发生重定向的 GitHub Releases 页面或下载地址。下载后可使用对应的 `.sha256sum` 文件校验完整性。

> 本仓库提供规则数据文件，不提供客户端代理节点、策略组或完整路由配置。客户端需要自行配置规则引用和流量策略。

## 构建架构

两条通道共享规则处理基础能力，但保留各自的数据源、分类语义、输出格式和专属校验逻辑。

```text
                         main
                          |
                共享规则引擎回归测试
                          |
             +------------+-------------+
             |                          |
        sing-box 构建               Honk 构建模式
             |                          |
       JSON / SRS 输出          +---------+---------+
             |                 |                   |
             |              native             sing-box
             |                 |                   |
             |          Honk 原生上游源       本次 sing-box JSON
             |                 |                   |
             |                 +---------+---------+
             |                           |
             |                  geosite.dat / geoip.dat
             |                           |
             |                 Honk v1.0.13 parser 校验
             +---------------------------+
                          |
                    统一发布 release
                    /              \
             sing-box/              honk/
```

- **sing-box 通道**：读取 `singbox/source/*.yaml`，下载并解析上游规则，生成 JSON 和 SRS。
- **Honk 通道**：根据 `honk/config.json` 的 `source_mode` 选择原生上游构建，或导入同一次工作流生成的 sing-box JSON。
- **共享规则引擎**：提供通用域名去重、后缀覆盖处理和 CIDR 聚合能力；具体分类、冲突排除及文件序列化仍由各通道负责。
- **统一发布**：两个通道均构建成功并通过对应校验后，工作流将文件更新到 `release` 分支各自目录。更新一个目录不会主动清空另一个目录。

## 共享规则处理

公共实现位于 `shared/rule_engine.py`，由 sing-box 和 Honk 构建流程调用。

主要处理能力：

- 统一域名大小写和格式，清理无效条目并执行精确去重。
- 使用基于 DNS 标签边界的后缀 Trie 识别覆盖关系，避免把普通字符串尾部误判为域名后缀。
- 对被已有父级后缀覆盖的子后缀及完整域名进行清理。
- 分别聚合 IPv4、IPv6 CIDR，不跨地址族合并。
- 对结果进行确定性排序，减少相同输入产生无意义的文件差异。

共享引擎不负责决定哪些上游源属于哪个分类，也不替调用方制定跨分类冲突规则。Honk 和 sing-box 保留各自原有的分类语义、排除策略和输出格式。

回归测试覆盖共享引擎、sing-box 去重和 Honk sing-box 导入转换：

```bash
python -m unittest \
  shared.test_rule_engine \
  singbox.scripts.test_deduplicate \
  honk.scripts.test_build_from_singbox -v
```

## sing-box 规则通道

规则源配置位于 `singbox/source/`，每个 YAML 文件按规则主题组织上游链接。

当前配置支持以下规则类别：

- `geosite`：域名规则。
- `geoip`：IP 地址规则。
- `geositeip`：同时包含域名和 IP 的规则。
- `process`：进程规则。

构建流程会根据来源格式解析规则。现有解析逻辑涵盖 sing-box JSON/SRS、Quantumult X / Loon 规则、Little Snitch 和 AdGuard 等输入；具体来源字段与格式以构建脚本及 [singbox/README.md](singbox/README.md) 为准。

### 添加规则源

例如，在 `singbox/source/example.yaml` 中配置：

```yaml
geosite:
  - "https://example.com/geosite.srs"

geoip:
  - "https://example.com/geoip.srs"

geositeip:
  - "https://example.com/mixed-rules.json"
```

修改或新增 YAML 后，下一次手动或定时构建会读取配置。不要把生成的临时文件放入源码配置目录。

### 本地构建

在仓库根目录执行：

```bash
python -m pip install -r singbox/requirements.txt
python singbox/scripts/build.py
python singbox/scripts/verify.py --output-dir singbox/dist
```

构建结果写入 `singbox/dist/`。构建脚本需要可用的 `sing-box` 命令行程序来执行相关规则转换。

根目录的 `main.py` 保留为兼容入口：

```bash
python main.py
```

## Honk geodata 通道

Honk 产物遵循 Honk Android **v1.0.13** 的 geodata 解析格式。

- `geosite.dat`：按类别保存域名规则。
- `geoip.dat`：按类别保存 IPv4、IPv6 CIDR。

### 数据源模式

在 `honk/config.json` 中修改 `source_mode`：

```json
{
  "source_mode": "sing-box"
}
```

支持两种模式：

| 模式 | 输入来源 | 构建方式 |
| --- | --- | --- |
| `native` | Honk 通道自己的上游数据源 | 运行 Honk 原生融合、分类、冲突扣减和去重流程 |
| `sing-box` | 同一次 Actions 运行中生成的 `singbox/dist/*.json` | 将 sing-box JSON 规则集转换为 Honk geodata |

当前仓库配置为 **`sing-box`**。

**native 模式**

使用 Honk 原生数据源和原有处理流程。主要来源包括：

- MetaCubeX/meta-rules-dat
- blackmatrix7/ios_rule_script
- GitMetaio/Surfing
- AWAvenue-Ads-Rule
- Hackl0us/GeoIP2-CN
- ispip.clang.cn
- X-Shelby/geoip
- 可选的 IPinfo Lite 国家数据库

IPinfo Lite 需要在仓库 Secrets 中配置 `IPINFO_TOKEN`。未配置时会跳过该可选来源；其他来源仍按工作流配置处理。native 模式下，Honk 与 sing-box 可并行构建。

**sing-box 模式**

使用本次工作流构建出的 sing-box JSON 文件，不下载 Honk 原生上游数据，也不修改 sing-box 的 JSON/SRS 产物。Honk 转换任务依赖本次 sing-box 构建完成，避免引用旧构建文件。

转换规则：

- `geosite-*.json`：域名规则写入 `geosite.dat`。
- `geoip-*.json`：IP CIDR 写入 `geoip.dat`。
- `geositeip-*.json`：域名与 IP 分别写入对应文件。
- `domain` → Full；`domain_suffix` → Domain；`domain_keyword` → Keyword；`domain_regex` → Regex。
- IPv4 与 IPv6 CIDR 分别聚合；相同类别的多个输入文件先合并，再写入单个类别块。
- 文件名中的数据类型前缀会被规范化，不会重复写入类别代码。例如 `geosite-cn` 对应 `geosite:cn`，`geoip-cn` 对应 `geoip:cn`；GitHub、Pixiv 等类别名也会保留。

Honk 需要规范的 CN 类别：`geosite:cn` 和 `geoip:cn`。转换时会检查这两个类别是否存在且非空。sing-box 的 `geoip` 国家码选择器不能直接转换为 CIDR；如果输入包含此类选择器，转换会明确失败，不会静默丢弃或自动切换到 native 模式。

### Honk 构建校验

生成文件先经过仓库内的完整性检查，再使用固定版本的 [Wcoom/honk-android v1.0.13](https://github.com/Wcoom/honk-android/tree/v1.0.13) parser 实际解析：

- 检查 `geosite.dat`、`geoip.dat` 的类别结构和条目。
- 检查 CN、GitHub、Pixiv 等域名类别。
- 检查 CN IPv4 / IPv6 CIDR，并执行 GeoIP lookup 验证。
- 检查重复类别块和错误的重复类型前缀。

只有 parser 校验通过，Honk 产物才会进入统一发布阶段。

更多数据源和转换细节见 [honk/README.md](honk/README.md)。

## GitHub Actions：构建与发布

工作流文件：[`.github/workflows/singbox-rules.yml`](.github/workflows/singbox-rules.yml)

### 触发方式

- **定时构建**：每天北京时间 00:00（UTC 16:00）。
- **手动构建**：在 GitHub Actions 页面运行 **Rules Build & Publish**。
- 向 `main` 推送代码不会自动触发构建。
- 同一工作流使用并发控制；新运行启动时会取消仍在执行的旧运行。

### 任务流程

1. 运行共享规则引擎、sing-box 和 Honk 导入回归测试。
2. 读取 `honk/config.json`，确定 Honk 数据源模式。
3. 构建并校验 sing-box JSON / SRS。
4. 按所选模式构建 Honk geodata。
5. 使用 Honk Android v1.0.13 parser 验证两个 `.dat` 文件。
6. 将两个通道的产物统一更新到 `release` 分支。
7. 清理其他已完成的 GitHub Actions 运行记录，仅保留当前运行记录。

native 模式下，sing-box 和 Honk 原生数据构建并行执行；sing-box 模式下，Honk 转换等待本次 sing-box 产物。统一发布要求 sing-box 构建成功、Honk 构建成功且 Honk parser 校验通过；未满足发布条件时不会发布本次构建结果。

## 目录结构

```text
.
├── .github/
│   └── workflows/
│       └── singbox-rules.yml       # 定时/手动构建、校验和统一发布
├── shared/
│   ├── rule_engine.py              # 两条通道共用的规则处理引擎
│   └── test_rule_engine.py         # 共享引擎回归测试
├── singbox/
│   ├── source/                     # sing-box 上游规则 YAML
│   ├── scripts/
│   │   ├── build.py                # sing-box 构建入口
│   │   ├── config.py               # 构建配置
│   │   ├── utils.py                # 解析、转换和规则处理
│   │   ├── verify.py               # 产物校验
│   │   └── test_deduplicate.py     # 去重回归测试
│   ├── requirements.txt            # sing-box Python 依赖
│   └── README.md                   # sing-box 通道说明
├── honk/
│   ├── config.json                 # native / sing-box 模式配置
│   ├── scripts/
│   │   ├── build-geo.py            # Honk 原生 geodata 构建
│   │   ├── build-from-singbox.py   # sing-box JSON 转 Honk geodata
│   │   ├── pbmini.py               # Protobuf 数据处理
│   │   ├── verify-geo.py           # geodata 完整性校验
│   │   ├── verify-singbox-import.py # 导入模式校验
│   │   ├── verify-honk-v1.0.13.py  # 官方 parser 兼容性校验
│   │   └── test_build_from_singbox.py # 导入转换回归测试
│   └── README.md                   # Honk 数据源与构建说明
├── main.py                         # 旧版 sing-box 入口兼容脚本
├── requirements.txt                # 根目录兼容依赖清单
└── README.md
```

本地及 CI 临时产物分别写入 `singbox/dist/` 和 `honk/dist/`，不会作为源码提交到 `main`。正式发布文件位于独立的 `release` 分支。

## Fork 与权限设置

如需在自己的仓库维护规则：

1. Fork 本仓库。
2. 在 `singbox/source/*.yaml` 中维护 sing-box 数据源；在 `honk/config.json` 中选择 Honk 数据源模式。
3. 在仓库设置中开启 **Settings → Actions → General → Workflow permissions → Read and write permissions**，允许 Actions 更新 `release` 分支。
4. 如需使用 IPinfo Lite，在 **Settings → Secrets and variables → Actions** 中添加 `IPINFO_TOKEN`。

构建由每日定时任务或 Actions 手动触发；修改源码后如需立即更新发布文件，请手动运行工作流。
