# Colab Local Pilot（V4.8.0 · AI 全自动抢卡→挂盘→脱机训练→退卡一条龙 · 无黑框常驻 · 防封号）

**Colab Local Pilot (V4.8.0)** 是一套面向 Windows 的 **零 `C:\` 写入、全目录隔离、无黑框后台常驻** Google Colab 本机控制与算力操作台，基于 Google 官方开源 [`google-colab-cli`](https://github.com/googlecolab/google-colab-cli) 与社区可视化监管面板 [`colab-monitor`](https://github.com/hohieuai/colab-monitor) 深度增强封装而成。

> **V4.8.0 核心新能力**：任意工作窗口 AI 调用 `colab-pilot job submit`（省略 `-s`）或 `colab-pilot acquire --gpu A100 --fallback L4 --json`，默认走 `--channel auto`（自动唤醒 `:8765` 并即时刷新主机状态根治 Lazy Sleep 假离线，主机真 Chrome 在线时自动走零风控 `host_chrome` 通道 + 备选降级 + 高内存防呆 + 跨窗口 PID 自愈排队锁防撞车）→ 衔接 V4.7.1 页内自动挂云盘 → 脱机守护训练 → 跑完自动退卡一条龙！

它专为「**本机主力干活 + 主号在手机/另一台电脑 + 家庭组子号共享云盘零本地占用**」的科研与工程场景设计：
- **绝不污染 C 盘**：独立 Python 3.12 环境、`uv`/pip/npm 缓存、临时文件、历史日志、队列锁与 OAuth 凭证 100% 锁死在项目目录下的 `_runtime\` 中（且已全部加入 `.gitignore`）。
- **彻底告别黑框 + 闲时零流量休眠**：支持 `pythonw.exe` 无窗口后台常驻与免 UAC Windows 开机自启（`HKCU\...\Run`）；关闭 `:8765` 网页超过 180 秒且无蹲卡/自动断电巡逻/脱机任务时自动进入**零流量休眠待命**，打开网页瞬间毫秒唤醒。
- **本机代码直传 + 云端脱机守护 + 双分流存储（本地 0 占用）**：自动打包排除 `.git`/缓存/密钥/大权重，云端脱离会话后台独立运行（**本机断网或直接关机也不中断训练**）；重权重/结果包原子同步至子号可见的**共享 Google Drive**（本地 0 占用），轻指标/日志（`<=5 MB`）可选通过零明文落盘的临时 GitHub `extraheader` 推送，跑完双刷盘并自动云端退卡。
- **`:8765` 全中文全能操作台 + 防空烧保护**：按需探测真实显存/GPU 利用率/温度、浏览云端 `/content` 文件并一键转存共享 Google Drive、红框二次确认安全退卡、多 Agent 文件锁借卡排队器、低余额桌面提醒与 GPU 连续 0% 空转保护（默认开启「仅告警 + 孤儿机保护」，绝不误杀通宵实验）。
- **绝不串号 + 防封号温和蹲卡 + H100/L4/G4 规格智能防呆**：跨设备复制链接授权（不弹本机默认浏览器）、`refresh_token` 静默自动续期、每轮严格在 `2～3 分钟（120～180 秒）` 内重新随机抽取等待时间（常规 `503` 缺卡不拉长，仅明确 `HTTP 429` 限流启用 `240～300 秒` 退避）、`COLAB_CLI_ASSIGN_RETRIES=0` 禁隐藏连发、`403/DENYLISTED` 即刻熔断、`nvidia-smi` 物理真卡核验与降级卡 2 秒秒退；全链路识别 `HIGH_MEM_SUPPORTED_GPUS={"T4","A100"}`，对自带固定大内存的 `H100`/`L4`/`G4`（含 `A100 -> L4` 备选降级切换轮次）自动剥离 `--high-mem` 并在 `:8765` 弹窗联动置灰，彻底杜绝 Google `/tun/m/assign` HTTP 400 误报为无权限。

---

## 一、首次体检（零账号即可运行）

```bat
colab-pilot.cmd doctor
```

首次运行会自动通过 `uv` 在 `_runtime\` 下安装独立 Python 3.12、`google-colab-cli` 与 `colab-monitor`（零 C 盘写入，自动识别本机 `127.0.0.1:7897` 代理）。

---

## 二、首次绑定 Colab 主号（一次绑定，重启电脑永久免重登）

```bat
colab-pilot login
```

1. 终端打印 `https://accounts.google.com/...` 官方授权链接（**不会弹出本机默认浏览器**）；
2. 在你的**主号手机/电脑浏览器**打开并登录主号；
3. **★ 关键必看 ★**：在 Google 权限页务必勾选【**全选 (Select all)**】后再点「继续」；
4. 将授权码粘贴回终端回车即可。凭证隔离保存于 `_runtime\auth\oauth_keyring.json`，过期自动使用 `refresh_token` 静默续期并原子回写。

---

## 三、V3 核心能力与高频命令速查

### 1. 无黑框开机静默自启 & 无窗口后台面板（`pythonw.exe`）

```bat
:: 启用 Windows 开机无黑框静默自启（写 HKCU Run，免管理员 UAC，零 C 盘文件）
colab-pilot autostart --enable --port 8765

:: 查看当前自启状态
colab-pilot autostart --status

:: 关闭开机自启
colab-pilot autostart --disable

:: 手动以无窗口 pythonw.exe 后台常驻启动面板并打开浏览器
colab-pilot monitor --daemon --open --port 8765

:: 停止后台面板
colab-pilot monitor --stop --port 8765
```

> 也可直接双击项目根目录的 **`启动中文监控面板.cmd`** 一键启动并打开 `http://127.0.0.1:8765/`。关闭页面 3 分钟后自动进入「智能休眠省流模式」（0 联网、0% CPU），再次打开页面毫秒唤醒。

### 2. 本机代码直传 + 云端脱机训练 + 双分流存储（本机关机照跑、本地 0 占用）

```bat
:: 干跑预检（不连云端，验证打包过滤、排除密钥与大文件、生成守护脚本）
colab-pilot job submit --gpu A100 --code-dir D:\Projects\my_exp --entry train.py --drive-dir "Colab_Shared/my_exp" --auto-stop --dry-run

:: 正式投递云端脱机运行（支持复用已有会话 --session，可选轻结果同步 GitHub）
colab-pilot job submit --gpu A100 --fallback L4 --code-dir D:\Projects\my_exp --entry train.py --drive-dir "Colab_Shared/my_exp" --gh-repo "754717731/my-exp-sync" --gh-token-env PILOT_GH_TOKEN --auto-stop

:: 查看脱机作业状态与远端实时日志
colab-pilot job status
colab-pilot job logs --tail 200
```

> **子号共享 Google Drive 零占用秘籍**：只需在主号 Google Drive 里把 `Colab_Shared` 文件夹右键共享给你的家庭组子号一次，以后所有大体积模型权重（`.pt`/`.safetensors`/`.ckpt`）和全量 `results_<job_id>.zip` 都会在云端原子同步到该共享目录，子号直接打开自己的云盘即可下载，**本机硬盘 0 大文件落盘**！

### 3. 本地多 Agent 排队借卡队列（防多工作区抢卡冲突）

```bat
:: 工作区 AI 登记借卡申请（基于 _runtime\queue\ 文件锁，按优先级+先来后到排序）
colab-pilot queue add --agent worker-neon --gpu A100 --project my_paper --priority 8 --note "跑主实验"

:: 查看当前借卡排队队列
colab-pilot queue list

:: 取消排队项
colab-pilot queue cancel --id q-xxxxxxxx
```

### 4. 防封号温和蹲卡 + 防降级秒退

```bat
:: 优先蹲 A100，连续缺卡 3 次后切 L4，拿到真卡执行脚本并跑完自动退卡
colab-pilot watch --gpu A100 --fallback L4 --interval-sec 240 --exec train.py --auto-stop

:: 零联网干跑参数自检
colab-pilot watch --gpu A100 --interval-sec 30 --dry-run
```

### 5. `:8765` 全能中文操作台能力一览

- **顶部状态栏**：实时显示主号脱敏邮箱（`yu***@gmail.com`）、自动续期状态与 `⚡ 智能休眠省流已启用（关页零流量）`；
- **云端显卡列表**：每行提供 **「🔍 测显存/利用率」**（渲染显存进度条、GPU 利用率 %、温度与大白话状态）、**「📂 云端文件 & 转存云盘」**（浏览 `/content` 并一键转存到子号共享 Google Drive）、**「🛑 安全退卡」**（醒目红框二次确认后释放单张卡）；
- **脱机训练投递弹窗**：网页表单直接干跑预检或一键提交云端脱机训练任务；
- **防空烧断电保护卡片**：在「设置与状态」页可调算力点低余额桌面预警阈值（默认 `200 点`）、GPU 连续 0% 空转保护阈值（默认 `20 分钟`），默认采用「仅弹窗警告 + 保护未托管孤儿机」安全档，100% 保护正在通宵运行的现有实例；
- **安全护栏**：仅绑定 `127.0.0.1:8765`，全部写操作（`POST /api/...`）强制校验 `X-Colab-Pilot-Request: 1` 及本地 `Origin`/`Host`，拒绝跨站预检。

---

## 四、V4.4 脱机长跑防 45 分钟误踢双层心跳 + Drive FUSE 硬门禁增量存盘 + WMI/OTA 闭环

- **双层防 45 分钟闲置回收内核心跳（训练一停立即停心跳绝不空烧）**：
  - **第一层（云端 VM 容器内 8 分钟自保活，本机关机断网照扛 24 小时）**：`pilot_daemon.py` 仅在训练子进程存活期间（`child_proc.poll() is None`）每 8 分钟（480s）向容器本机回环 Jupyter Server 发起轻量 `1+1` WebSocket `execute_request`（或 HTTP `/api/kernels` 保活，受限自动静默降级）；训练一结束或异常退出**立刻停心跳，绝不空烧算力点**。
  - **第二层（本机 `:8765` 常驻守护 10 分钟外部隧道心跳 + 僵尸态自动对账）**：存在 `running / starting` 活跃脱机作业时 `Lazy Sleep Mode` 自动保持清醒（`stay_awake_active=True`），每 10 分钟自动续鲜 `runtimeProxyInfo` 并执行 1 秒 `colab exec` 内核探针清零 Google 45 分钟闲置倒计时、同步 `job_state.json`（远端完成后立即切换 `succeeded / failed` 并停心跳）；连续 2 次云端 `list_assignments()` 未检测到关联会话时自动将僵尸 `running` 对账为 `reclaimed`。
- **开跑前自动挂载 Google Drive FUSE 硬门禁 + 每 5 分钟增量原子镜像**：
  - `job submit`（除非显式 `--no-drive`）在上传代码包后、启动守护前自动检验 `os.path.ismount('/content/drive')`，未挂载时自动清理空本地目录并执行 `colab drivemount`（60s 超时 + 非阻塞 stdin），二次核验真 FUSE 挂载并原子写入 `_mount_verified.json`；若仍未真挂载直接硬门禁中止并提示授权，绝不静默裸跑或误写假本地 `/content/drive`！
  - 训练中途每 5 分钟（`--sync-interval-sec 300`）按相对路径增量原子镜像（`.tmp` + `fsync` + `os.replace` + `os.sync()`）所有新增/变更权重与指标到 `/content/drive/MyDrive/<drive_dir>/`，断线最多损失 5 分钟。
- **分词器零误杀打包器**：精确拦截 `.env`、`oauth_keyring*.json`、`*secret*.json/env/txt`、`*credentials*.json`、`*.pem/*.key`、`id_rsa*` 与敏感 Token 内容，彻底移除宽泛 `*token*` 通配符，永不误排 `tokenizer*.py`、`tokenizer*.json`、`token_*.py` 等 LLM 核心分词源码与词表。
- **WMI Job-Object 彻底脱离常驻（Windows）**：`colab-pilot monitor --daemon` 优先通过 `Invoke-CimMethod -ClassName Win32_Process -MethodName Create` 由系统 `WmiPrvSE.exe` 独立拉起无窗口 `pythonw.exe`（失败回退 `DETACHED_PROCESS | CREATE_BREAKAWAY_FROM_JOB`），彻底杜绝在终端/子代理退出时 `:8765` 被 Windows Job Object 连带杀掉。
- **主机 Chrome 插件全自动云端 OTA 热更新（免传文件、免点刷新）**：
  1. 本机执行 `colab-pilot host-bundle --build --publish`（后续仅需 `colab-pilot host-bundle --publish`），将脱敏后的 5 个扩展源码文件（绝不含 `relay_config.json`）用本地 `relay_secret` 计算 **HMAC-SHA256 防篡改签名**，推送至私有孤儿分支 `pilot-host-relay` 的 `extension_release.json`；
  2. 主机双击一次 `一键开启主机全自动云端更新.cmd`（亦已集成进 `一键安装主机代开卡助手.cmd`），注册 `HKCU\...\Run\ColabPilotHostOTA` 无黑框静默守护（纯 Windows 原生 `wscript.exe` + PowerShell 5.1，每 90 秒带 ETag 304 零额度轮询，先验签再原子写盘且完整保留 `relay_config.json`，最后写入 `manifest.json`）；
  3. 插件 `background.js` 在空闲态检测到磁盘 `manifest.json` 版本号变化后自动调用 `chrome.runtime.reload()` 无感热重载并立即上报新版本心跳（选卡忙碌态自动延迟到空闲再重载）。

---

## 五、目录结构与自动化测试

```text
colab_pilot/
├── colab-pilot.cmd              # Windows 统一入口（自动锁定零 C 盘隔离环境变量）
├── 启动中文监控面板.cmd           # 双击以无窗口 pythonw.exe 启动全中文操作台并打开浏览器
├── scripts/
│   └── bootstrap_runtime.ps1    # 一键初始化 _runtime 隔离 Python 3.12 与上游组件
├── src/
│   ├── colab_pilot.py           # 主控 CLI（doctor / login / status / watch / monitor / autostart / job / queue / adopt / host-bundle / stop / colab）
│   ├── colab_pilot_fs.py        # Windows NTFS 跨进程防碰撞原子读写基础库
│   ├── colab_pilot_jobs.py      # 代码智能打包器、云端脱机守护生成器、双分流存储与多 Agent 借卡队列
│   ├── colab_pilot_keyring.py   # 零 C 盘文件型 Keyring 后端与 refresh_token 静默续期原子持久化
│   ├── colab_pilot_monitor.py   # 全中文操作台后端（智能休眠、主机中继自动收编、显存探测、云端文件转存、二次确认退卡、防空烧保护）
│   ├── colab_pilot_relay.py     # GitHub 私有孤儿分支中继客户端、HMAC-SHA256 云端 OTA 发布器与主机安装包生成器
│   └── monitor_ui/              # 版本受控的全中文前端资源（index.html / app.js / app.css）
├── host_chrome_extension/       # 主机原装 Chrome MV3 扩展源码模板（V4.3.0，含空闲态自动热重载，零真实密钥）
├── tests/
│   ├── test_colab_pilot.py           # 全量 Python 自动化单测与 Mock/集成测试
│   ├── test_host_chrome_content.js   # Node Shadow-DOM / MWC Radio / Closure 选卡与护号单测
│   └── test_host_chrome_background.js # Node 后台 OTA 版本检测与空闲态自动热重载单测
├── .gitignore                   # 严格忽略 _runtime/、*.env、*token*、*secret*、大体积权重
└── _runtime/                    # [gitignored] 全部运行态隔离目录（venv / 缓存 / 凭证 / 日志 / 作业 / 队列）
```

运行全量测试：

```bat
_runtime\venv\Scripts\python.exe -m pytest -v tests\test_colab_pilot.py
node tests\test_host_chrome_content.js
node tests\test_host_chrome_background.js
```

---

## 六、开源致谢与合规声明

- 基于 Google 官方 [`google-colab-cli`](https://github.com/googlecolab/google-colab-cli) 与社区 [`colab-monitor`](https://github.com/hohieuai/colab-monitor) 构建；
- 严格遵守 Google Colab 服务条款，**不使用**任何无头浏览器自动化点击或 CAPTCHA 绕过机制，仅通过官方认证接口提供温和限速、防降级与防空烧安全护栏。
