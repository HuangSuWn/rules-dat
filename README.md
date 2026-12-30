# Rules Data

自动构建并发布 **sing-box** 与 **Honk** 规则数据。源码和配置位于 `main`，构建产物发布到 `release` 分支。

## 下载

**sing-box**：文件位于 `release/sing-box/`，直链格式：

```text
https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/sing-box/<文件名>
```

**Honk**：

- [geosite.dat](https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geosite.dat)
- [geoip.dat](https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/honk/geoip.dat)

Honk 下载建议使用上述 Raw 直链或 [jsDelivr](https://www.jsdelivr.com/)，避免使用可能返回 302 的下载地址。

## Honk 模式

编辑 `honk/config.json` 中的 `source_mode`：

- `native`：使用 Honk 原生上游数据源，执行融合、冲突扣减和去重。
- `sing-box`：使用同一次构建生成的 sing-box JSON 转换 GeoData。
- `hybrid`：以 sing-box 规则为基础，按配置补入指定 native 分类，并统一去重和保护 CN。

当前默认：`hybrid`。

## 构建

GitHub Actions 工作流：[Rules Build & Publish](.github/workflows/singbox-rules.yml)

- 每天北京时间 **00:00** 自动构建。
- 也可在 Actions 页面手动运行。
- 推送到 `main` 不会自动触发构建。
- 校验通过后统一发布到 `release` 分支的 `sing-box/` 和 `honk/` 目录。
- Actions 自动清理旧运行记录，仅保留最近 **10 次**。

## 说明

- 本仓库只提供规则数据，不包含代理节点或客户端路由配置。
- 每次构建自动解析最新稳定版 [Honk Android](https://github.com/Wcoom/honk-android/releases)，并使用对应版本解析器验证生成的 GeoData。
- 修改规则源见 [singbox/README.md](singbox/README.md)。
- Honk 数据源及转换说明见 [honk/README.md](honk/README.md)。
