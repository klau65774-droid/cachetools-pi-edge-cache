# cachetools-pi-edge-cache

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](backend/pyproject.toml)
[![React 19](https://img.shields.io/badge/Frontend-React%2019-61DAFB.svg)](frontend/package.json)
[![CI Gates](https://img.shields.io/badge/Sealed%20CI%20Gates-10%2F10%20PASS-2ea44f.svg)](docs/test_metrics.json)

[English README](README.md) · [使用指南 (USAGE_GUIDE)](docs/USAGE_GUIDE.md) · [API 契约 (API_CONTRACT)](docs/API_CONTRACT.md) · [选题方案](docs/01_TOPIC_PROPOSAL.md) · [外部数据集说明](datasets/README.md)

**面向树莓派 4B（4 GB 内存、Cortex-A72 ARM64）嵌入式 AI 工作流的内存受限、温控自适应、断电可恢复且具备准入防火墙的边缘缓存引擎与 Apple HIG 取证控制台**。项目基于零修改、密码学钉扎的纯 Python 开源库 [`tkem/cachetools`](https://github.com/tkem/cachetools)（MIT 协议，commit `e1d6511a04d61a819c61691965b5bbdc7511418c`）构建，100% 运行于本地 CPU，无 GPU、Docker、Redis 或付费大模型 API 依赖。

---

## 核心增强与架构对比

| 上游 `tkem/cachetools` 局限 | `pi_edge_cache` 工程增强 |
| :--- | :--- |
| 默认仅按条目数限制 `maxsize`，忽略多 KB 负载与 4 GB 内存上限 | UTF-8 字节级精确配额 + 4,096 MB 内存上限及 75C/80C 温控迟滞驱逐 |
| `keys.hashkey` 对嵌套 dict/list 抛出 `TypeError`，且无法识别键序/空白等价 | RFC-8259 规范化 SHA-256 缓存键引擎（BFCL v4 命中率达 `100.0%`） |
| 纯内存易失存储，树莓派断电后缓存 100% 丢失 | SQLite WAL（`PRAGMA synchronous=FULL`）微批持久化，断电 `100%` 恢复，提交次数减少 `93.75%` |
| 缺少反序列化、非标 JSON、提示词注入与密钥脱敏防护 | 反 Pickle/YAML + 严格 RFC-8259 + 多语种注入防火墙 + 15 类 OOD 密钥脱敏（`100%` 召回、`0%` 误报） |

```mermaid
flowchart LR
  Client["React 19 HIG 控制台 / 边缘代理"] --> Guard["有界 ASGI 请求体与严格 RFC-8259 网关"]
  Guard --> Router["FastAPI 8 路由引擎"]
  Router --> Canon["规范化缓存键与 15 类脱敏器"]
  Canon --> Firewall["反 Pickle / YAML / 提示词注入防火墙"]
  Firewall --> Gov["Pi 4B 4 GB 内存与 75C/80C 温控治理器"]
  Gov --> Cache["字节有界 LRU / LFU / TTL / TLRU 缓存"]
  Cache --> WAL["SQLite WAL (synchronous=FULL) 微批持久层"]
  Router -.-> Upstream["钉扎零修改 tkem/cachetools (27 文件, 0 pyc)"]
```

---

## 控制台界面实测截图（7/7 通过）

| 桌面暗色 (`1440x900`) | 桌面浅色 (`1440x900`) |
| :---: | :---: |
| ![Inspector Dark](docs/screenshots/01_inspector_dark_desktop.png) | ![Inspector Light](docs/screenshots/02_inspector_light_desktop.png) |

| Pi 4B 温控与断电实验室 | 安全审计与 15 类脱敏 | 密封基准评测面板 |
| :---: | :---: | :---: |
| ![Pi 4B Lab](docs/screenshots/03_lab_dark_desktop.png) | ![Security Audit](docs/screenshots/04_security_dark_desktop.png) | ![Benchmarks](docs/screenshots/05_benchmarks_dark_desktop.png) |

| 平板 `768px`（单行 5 阶段管线） | 手机 `375px`（双行顶栏 + 4 无裁切标签） |
| :---: | :---: |
| ![Tablet 768](docs/screenshots/06_inspector_tablet_768.png) | ![Mobile 375](docs/screenshots/07_inspector_mobile_375.png) |

---

## 三层外部密封盲测结果（100% 本地 CPU）

在仓库外部独立目录使用 **12 个许可合规的外部公开数据集文件（共 `7,851,643` 字节）** 完成盲测（详见 [`docs/test_metrics.json`](docs/test_metrics.json)，**10/10 CI 门禁全部通过**）：

### Tier 1 — 真实外部负载与 4 GB 内存/字节预算合规性

| 数据集与协议 | 样本数 | 上游命中率 | 增强引擎命中率 | 上游 OOM 越界 | 增强引擎 OOM 越界 | 增强引擎 P95 延迟 |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: |
| **BFCL v4 工具调用** (`Apache-2.0`) | 1,583 | 0.0% | **100.0%** | 0 | **0** | 5.0765 ms |
| **GSM8K 推理轨迹回放** (`MIT`) | 2,638 | 0.0% | **100.0%** | 870 | **0** | 0.6299 ms |
| **Tier 1 汇总** | **4,221** | **0.0%** | **100.0%** | **870** | **0** | **4.0792 ms** |

### Tier 2 — 断电恢复、80C 温控与对抗投毒

- **故障恢复与温控**：断电 WAL 恢复率 `100.0%`（上游 `0.0%`）；75C 告警裁剪至 60% 预算、80C 临界裁剪至 25% 并锁存至 72C 迟滞恢复（`100.0%`）；逐 Token 流式 JSON 前缀稳定性 `100.0%`。
- **对抗缓存投毒矩阵（10 项）**：增强引擎 `0` 漏洞，上游存在 `10` 项漏洞（包含 Pickle 二进制/Base64、`!!python/` YAML、`NaN`/`Infinity`、重复键及 BIPIA 间接注入）。
- **外部注入语料筛查（`deepset/prompt-injections` + `BIPIA email`，762 条）**：良性样本误报率 **`0.0%`**，纯 CPU 线性正则筛查对对话式越狱召回率 **`33.46%`**（零 LLM 推理开销）。

### Tier 3 — SQLite WAL 微批一致性、DoS 边界与 15 类 OOD 脱敏

| 指标 | 实测结果 |
| :--- | :--- |
| **SQLite WAL 事务提交削减率（`batch=16` 对比逐条提交）** | **93.75%**（`20` vs `320` 次提交，SHA-256 数据一致性校验通过） |
| **DoS 边界防护（超大负载、>16 层嵌套、重复键、NaN、ReDoS、4 GB 上限）** | **6 / 6 (100.0%)** |
| **15 类 OOD 凭据/PII 脱敏召回率** | **100.0% (15 / 15)** |
| **16 类良性诱饵误报率** | **0.0% (0 / 16)** |

---

## 三步快速启动

1. **创建虚拟环境并运行后端测试**：
   ```powershell
   uv venv .venv --python 3.12
   uv pip install --python .venv\Scripts\python.exe fastapi uvicorn pydantic pydantic-settings pytest httpx ruff mypy build wheel hatchling pyyaml
   $env:PYTHONPATH = "backend"
   .venv\Scripts\pytest.exe tests\backend
   ```
2. **启动 FastAPI 后端（`:8000`）**：
   ```powershell
   $env:PYTHONPATH = "backend"
   .venv\Scripts\python.exe -B -m uvicorn pi_edge_cache.api:app --host 127.0.0.1 --port 8000
   ```
3. **启动 React 19 前端（`:5173`）**：
   ```powershell
   cd frontend
   npm install
   npm run dev
   ```

---

## 上游版权与开源协议

- **本项目协议**：MIT（详见 [`LICENSE`](LICENSE) 与 [`backend/LICENSE`](backend/LICENSE)）
- **上游基准库**：[`tkem/cachetools`](https://github.com/tkem/cachetools)（`MIT`，`Copyright (c) 2014-2026 Thomas Kemmer`），完整零修改保留于 [`backend/upstream_baseline/`](backend/upstream_baseline/) 并附带 [`UPSTREAM_META.json`](backend/upstream_baseline/UPSTREAM_META.json)。
