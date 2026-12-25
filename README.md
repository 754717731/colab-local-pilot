# Colab Local Pilot（本机直连 Colab 控制台 · 算力监控 · 防封号蹲卡）

**Colab Local Pilot** 是一套面向 Windows 的 **零 `C:\` 写入、全目录隔离** Google Colab 本机控制台，基于 Google 官方开源 [`google-colab-cli`](https://github.com/googlecolab/google-colab-cli) 与社区可视化监管面板 [`colab-monitor`](https://github.com/hohieuai/colab-monitor) 封装而成。

它专为「**本机主力干活 + 主号在手机/另一台电脑**」的科研与工程场景设计：
- **绝不污染 C 盘**：独立 Python 3.12 环境、`uv`/pip/npm 缓存、临时文件、历史日志与 OAuth 凭证 100% 锁死在项目目录下的 `_runtime\` 中（且已全部加入 `.gitignore`）。
- **绝不串号 / 不弹本机默认浏览器**：授权采用 Google 官方跨设备复制链接与粘贴授权码流程（Remote OAuth2 Flow），你只需在自己的主号手机或主号电脑点一下链接即可绑定。
- **防封号温和蹲卡 + 防降级秒退 + 跑完自动退卡**：内置 `>= 180s` 硬性限速与随机抖动、`5 → 8 → 12 分钟` 容量不足指数退避、`403/DENYLISTED` 风控即刻熔断、`nvidia-smi` 真卡核验（分配到降级低配卡 2 秒内自动退卡止损），以及脚本跑完自动释放实例守卫。

---

## 一、首次体检（零账号即可运行）

打开终端进入项目目录，直接执行：

```bat
colab-pilot.cmd doctor
```

首次运行若尚未初始化 `_runtime\venv`，脚本会自动通过 `uv` 在 `_runtime\` 下安装独立 Python 3.12、`google-colab-cli` 与 `colab-monitor`（全程零 C 盘写入，且自动识别本机 `127.0.0.1:7897` 代理）。看到全部 `PASS` 即可开始使用。

---

## 二、首次绑定 Colab 主号（仅需操作一次，关机重启永久免重登）

```bat
colab-pilot login
```

按终端提示完成 4 步：
1. 终端会打印出一条 `https://accounts.google.com/...` 官方授权链接（**不会自动弹出本机浏览器**）。
2. 把这条链接发到你的**主号手机浏览器**或**主号电脑浏览器**里打开，用 Colab 主 Google 账号登录。
3. **★ 关键必看 ★**：在 Google 权限确认页面，**务必勾选【全选 (Select all)】**（确保 `Google Colaboratory` 与 `Cloud Platform` 复选框都被勾选），再点击「继续」；若漏勾复选框，Google 仅发基础邮箱权限，访问算力接口会报 `401 Unauthorized`。
4. 页面会显示一串授权码（Authorization Code），复制粘回本机终端按回车即可。

绑定完成后，凭证会通过自定义隔离后端 `IsolatedFileKeyring` 安全保存在 `_runtime\auth\oauth_keyring.json`（不写入 Windows 凭证管理器，也不落盘 `C:\`）。当 1 小时后 `access_token` 过期或重启电脑再次打开时，程序会自动使用 `refresh_token` 走本机代理（`127.0.0.1:7897`）静默刷新并原子回写凭证，**一次绑定、永久免重登**。如需检查绑定账号、强制补全权限或退出登录：

```bat
colab-pilot login --whoami
colab-pilot login --force
colab-pilot login --logout
```

---

## 三、日常高频命令速查

### 1. 一键查看当前显卡、活跃会话与算力点余额

```bat
colab-pilot.cmd status
```

如需给脚本或 Agent 读取结构化数据：

```bat
colab-pilot.cmd status --json
```

### 2. 点名开卡 / 防封号温和蹲 `A100`（带备选 `L4`、防降级秒退与跑完自动退卡）

**场景 A：只蹲 `A100`，抢到后自动核验真卡并保留会话供后续交互**

```bat
colab-pilot.cmd watch --gpu A100 --interval-sec 240 --max-attempts 30
```

**场景 B：优先蹲 `A100`，连续缺卡 3 次后允许切 `L4`，拿到真卡后自动跑 `train.py` 并在结束后自动退卡止损**

```bat
colab-pilot.cmd watch --gpu A100 --fallback L4 --interval-sec 240 --exec train.py --auto-stop
```

**场景 C：零联网干跑参数自检（不连云端，验证防封号限速配置）**

```bat
colab-pilot.cmd watch --gpu A100 --interval-sec 30 --dry-run
```

> **内置防封号与止损红线：**
> - 若传入 `--interval-sec` 小于 `180` 秒，程序会自动抬升至 `180` 秒并叠加 `15~45` 秒随机抖动；
> - 遇到容量不足（`503` / `Unavailable`）自动按 `5 → 8 → 12 分钟` 指数退避；
> - 遇到权限拒绝或风控信号（`403` / `DENYLISTED` / `CAPTCHA`）立刻熔断停机，保护主号安全；
> - 申请成功后第一时间通过 `nvidia-smi` 校验物理卡型，若被降级为非目标卡（如要 `A100` 却给 `T4`），立即调用 `colab stop` 秒退止损；
> - 全程实时状态脱敏写入 `_runtime\logs\watch_status.json`。

### 3. 一键启动全中文显卡与算力可视化监控面板（支持双击秒开 & 后台常驻）

- **最省心方式**：直接双击项目根目录的 **`启动中文监控面板.cmd`**，会自动在后台启动全中文监控服务并打开浏览器 `http://127.0.0.1:8765/`；
- **命令行方式**（已加入 Windows 用户级 `PATH`，任意终端随时调用）：

```bat
:: 后台常驻启动（推荐，关掉终端窗口不影响面板运行）
colab-pilot monitor --daemon --port 8765

:: 后台常驻启动并自动打开浏览器
colab-pilot monitor --daemon --open --port 8765

:: 停止后台运行的中文监控面板
colab-pilot monitor --stop --port 8765

:: 仅在终端打印一次中文算力摘要并退出
colab-pilot monitor --status
```

面板特性：
- **100% 全中文界面 + 大白话指标注解**：清晰展示剩余算力点（点卡余额，越高越充足）、每小时耗点速度（越低越省钱）、预计可用时长、在线显卡列表（A100/L4/T4）、本机防封号蹲卡状态以及训练任务 Loss 曲线；
- **静默续期与凭证热加载**：`access_token` 过期自动使用 `refresh_token` 静默续期并原子写回；若中途运行 `colab-pilot login` 更新授权，面板 10 秒内自动热加载，无需重启；
- **30 天历史曲线持久化**：采样数据自动持久保存在 `_runtime\home\.config\colab-monitor\usage.jsonl`，关机重启后历史曲线不丢失；
- **隐私脱敏**：邮箱默认打码展示（如 `yu***@gmail.com`），绝不展示任何 Token。

### 4. 一键紧急退卡止损

```bat
:: 释放单个指定会话
colab-pilot.cmd stop --session pilot-a100-xxxxxx

:: 一键清空全部活跃实例，防止忘关卡白烧算力点
colab-pilot.cmd stop --all
```

### 5. 透传调用官方 `google-colab-cli` 全部原生能力

```bat
colab-pilot.cmd colab -- ls /content
colab-pilot.cmd colab -- upload local_data.csv /content/data.csv
colab-pilot.cmd colab -- download /content/result.json D:\outputs\result.json
```

---

## 四、目录结构与安全隔离设计

```text
colab_pilot/
├── colab-pilot.cmd              # Windows 统一入口（已加入用户 PATH，自动锁定零 C 盘隔离环境变量）
├── 启动中文监控面板.cmd           # 双击一键后台启动全中文算力监控大屏并打开浏览器
├── scripts/
│   └── bootstrap_runtime.ps1    # 一键初始化 _runtime 隔离 Python 3.12 与上游组件
├── src/
│   ├── colab_pilot.py           # 主控 CLI（doctor / login / status / watch / monitor / stop / colab）
│   ├── colab_pilot_keyring.py   # 零 C 盘文件型 Keyring 后端与 refresh_token 静默续期原子持久化
│   ├── colab_pilot_monitor.py   # 全中文监控服务封装（支持凭证热加载、自动续期与蹲卡状态聚合）
│   └── monitor_ui/              # 版本受控的全中文可视化前端资源（index.html / app.js / app.css）
├── tests/
│   └── test_colab_pilot.py      # 自动化单测与真实 Web/CLI/守护进程/静默续期集成测试
├── .gitignore                   # 严格忽略 _runtime/、*.env、*token*、*secret*、大体积权重
└── _runtime/                    # [gitignored] 全部运行态隔离目录（venv / 缓存 / 凭证 / 日志）
```

### 运行本地自动化测试

```bat
_runtime\venv\Scripts\python.exe -m pytest -v tests\test_colab_pilot.py
```

---

## 五、开源致谢与合规声明

- 基于 Google 官方 [`google-colab-cli`](https://github.com/googlecolab/google-colab-cli) 与社区 [`colab-monitor`](https://github.com/hohieuai/colab-monitor) 构建；
- 严格遵守 Google Colab 服务条款，**不使用**任何无头浏览器自动化点击或 CAPTCHA 绕过机制，仅通过官方认证接口提供温和限速、防降级与自动退卡安全护栏。
