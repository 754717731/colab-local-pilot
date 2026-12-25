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

## 二、首次绑定 Colab 主号（仅需操作一次，不碰本机浏览器）

```bat
colab-pilot.cmd login
```

按终端提示完成 3 步：
1. 终端会打印出一条 `https://accounts.google.com/...` 官方授权链接（**不会自动弹出本机浏览器**）。
2. 把这条链接发到你的**主号手机浏览器**或**主号电脑浏览器**里打开，用 Colab 主 Google 账号登录并同意授权。
3. 页面会显示一串授权码（Authorization Code），复制粘回本机终端按回车即可。

绑定完成后，凭证会通过自定义隔离后端 `IsolatedFileKeyring` 安全保存在 `_runtime\auth\oauth_keyring.json`（不写入 Windows 凭证管理器，也不落盘 `C:\`），支持自动续期。如需检查绑定账号或退出登录：

```bat
colab-pilot.cmd login --whoami
colab-pilot.cmd login --logout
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

### 3. 一键启动本地显卡与算力可视化监控面板

```bat
colab-pilot.cmd monitor --port 8765
```

启动后在浏览器访问 `http://127.0.0.1:8765/` 即可查看算力余额曲线、活跃机器列表、单机估算耗点速率以及实时训练日志曲线（`--exec` 产生的日志会自动落入 `_runtime\logs\` 被面板自动发现）。

- 尚未绑定主号时，面板会自动以 `--no-api` 本地只读模式启动，零报错可用；
- 若只想在终端快速打印一眼摘要，可加 `--status`：`colab-pilot.cmd monitor --status`。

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
├── colab-pilot.cmd              # Windows 统一入口（自动锁定全部隔离环境变量）
├── scripts/
│   └── bootstrap_runtime.ps1    # 一键初始化 _runtime 隔离 Python 3.12 与上游组件
├── src/
│   ├── colab_pilot.py           # 主控 CLI（doctor / login / status / watch / monitor / stop / colab）
│   └── colab_pilot_keyring.py   # 零 C 盘文件型 Keyring 后端（锁定 _runtime/auth/oauth_keyring.json）
├── tests/
│   └── test_colab_pilot.py      # 零账号自动化单测与真实 Web/CLI 集成测试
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
