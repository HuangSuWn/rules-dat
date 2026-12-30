# sing-box rules builder

本目录维护独立的 sing-box 规则构建通道。规则配置统一存放在 `singbox/source/*.yaml`，沿用原有规则解析、合并、去重、分类拆分及文件命名逻辑。

## 目录结构

- `scripts/build.py`：构建入口，承载原有规则处理逻辑。
- `scripts/config.py`：构建配置。
- `scripts/utils.py`：规则读取、转换、合并和去重工具。
- `scripts/verify.py`：构建产物校验。
- `requirements.txt`：独立 Python 依赖清单。
- `dist/`：本地/CI 临时构建产物，不提交到 `main`。

## 构建

从仓库根目录执行：

```bash
python -m pip install -r singbox/requirements.txt
python singbox/scripts/build.py
python singbox/scripts/verify.py --output-dir singbox/dist
```

根目录的 `python main.py` 仍作为兼容入口，转发至新的构建脚本。

## 发布

GitHub Actions 使用根目录的 `Rules Build & Publish` 工作流统一构建 sing-box 与 Honk。Honk 按 `honk/config.json` 中的 `source_mode` 选择 `native`、`sing-box` 或 `hybrid`；所有必需构建、回归测试和 GeoData 校验通过后，才会在一次 release 分支更新中同时发布 `sing-box/` 和 `honk/`。若 `release` 已存在，其余目录和文件会保留；若不存在，则创建专用发布分支。推送到 `main` 不会自动触发构建，工作流每天北京时间 00:00 定时运行，也可手动触发。Actions 历史记录仅保留最新 1 次。

规则下载直链：

```
https://raw.githubusercontent.com/HuangSuWn/rules-dat/release/sing-box/<文件名>
```

Honk 的 native / sing-box / hybrid 产物均由上述统一工作流按配置构建、校验并发布。
