<div align="center">

<img src="docs/images/logo.png" alt="UnveilZip 图标" width="96" height="96" />

# UnveilZip

**快速、离线的 Windows 桌面工具，自动识别、重组并递归解压伪装文件与嵌套（套娃）压缩包。**

<p>
  <a href="https://github.com/XiaoWingHong/unveilzip/actions/workflows/ci.yml"><img src="https://github.com/XiaoWingHong/unveilzip/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/XiaoWingHong/unveilzip/releases"><img src="https://img.shields.io/github/v/release/XiaoWingHong/unveilzip?display_name=tag" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078d4.svg" alt="Platform: Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/built%20with-Rust-orange.svg" alt="Built with Rust" />
</p>

<p>
  <a href="README.md">English</a> · <a href="README.zh-TW.md">繁體中文</a> · <strong>简体中文</strong>
</p>

</div>

---

论坛或网盘分享的压缩包经常会修改文件名并伪装成 `.mp4`、`.jpg`、`.png` 或 `.bin`，或拼接在正常图片／视频尾部（图种）、删去开头 `PK` 字节、拆分为乱序分卷、多层嵌套打包，或把解压密码写在帖子正文中。

**UnveilZip** 完全忽略假后缀名。只需将伪装文件或文件夹拖放到窗口任意位置（或切换至**悬浮拖放球**），程序即会通过只读零拷贝虚拟流检测真实容器、还原分卷顺序、按优先级自动尝试本地密码库，并递归展开多层嵌套压缩包。

## 主要特性

- **按文件头魔数识别：** 自动检测改后缀的 ZIP、7z、RAR4/RAR5，扫描 JPEG EOI、PNG IEND、MP4 盒子、PDF EOF 之后的图种偏移，并在内存中虚拟补回缺失的 `PK` 字节，不改动源文件。
- **零拷贝分卷重组：** 直接在虚拟 `Read + Seek` 流中拼接原始字节分卷与多卷 `PK\x07\x08` 分跨 ZIP（`.z01`/`.z02`/`.zip`）。文件名被打乱时自动依据中央目录偏移（及单文件跨分卷时的 CRC-32）排序；若存在歧义可手动调整并实时校验偏移。
- **跨格式递归嵌套解压：** 每层解压完成后按目录重新分组扫描，自动重组并解压内层分卷（例如 `.7z` 内含 3 个乱序伪装的 ZIP 分卷），支持循环检测、最大深度上限，以及下一层验证成功后自动清理中间文件。
- **本地加密密码保险库：** 在 Windows 上通过 **DPAPI**（`CryptProtectData`）加密保存密码，并支持 **PBKDF2-HMAC-SHA256（600,000 次迭代）+ AES-256-GCM** 双层保护。自动按“来源网址／标签匹配 → 置顶 → 历史命中次数”顺序尝试。
- **帖子密码一键提取：** 粘贴英文、简体中文或繁体中文分享帖文本（支持 `pass:`、`pwd=`、`提取码:`、`解压密码：`、`解壓密碼：`、`口令：` 等标记），在本地抓取候选密码并立即重试锁定任务。
- **选择性解压与 ZIP 修改：** 文件列表是可筛选的文件夹树。只勾选一部分时，解压不会删除原压缩包。预览支持文本，以及 PNG、JPEG、WebP、GIF，上限 2 MB。普通的单个 ZIP 可以添加、删除、重命名或写备注，并保留 WinZip AES 字段。伪装、分卷、嵌套、7z 和 RAR 改为先解压，再放入打包。设置里可以登记 `.zip` 和 `.7z`，并打开 Windows 默认应用。
- **旧版 CJK 文件名恢复：** 对未设置 UTF-8 标记位的 ZIP 条目自动评分识别 Big5、GB18030、Shift_JIS、EUC-KR 或 CP437，也支持在解压前按任务手动切换。
- **安全防护机制：** 先解压至同级暂存目录再移入目标位置；拦截路径穿越（Zip Slip）与符号链接；转义 Windows 保留设备名（`CON`、`PRN`、`NUL`、`COM1`–`COM9` 等）；高亮可执行文件与脚本；拦截止异常膨胀率（压缩炸弹）；保留 NTFS 下载来源标记（`Zone.Identifier`）；可选在成功后将源文件移入回收站，或在解压成功后永久删除原压缩包（默认关闭，与移至回收站互斥）。
- **可撤销的解压历史：** 精确记录每次写入的文件路径，撤销时仅删除本次生成的文件，绝不影响原有内容。
- **轻量原生可执行文件：** 单个约 3.25 MiB 的静态 CRT Windows x64 `.exe`，由 Rust（`tao` + `wry`）构建，使用系统内置 Edge WebView2 渲染离线 Fluent 界面（支持浅色／深色主题并同步原生标题栏）。无需 Python 与 VC++ 运行库，零联网遥测。

## 支持格式

| 格式／伪装方式 | 后端引擎 | 说明 |
| --- | --- | --- |
| 改后缀 ZIP | 内置 Rust（`zip`） | 支持 Stored、DEFLATE、ZipCrypto、WinZip AES-256 |
| 图种／媒体文件附加 ZIP 或 7z | 内置 Rust | 可配置扫描窗口（1–64 MB，默认 8 MB） |
| 缺失开头 `PK` 的 ZIP | 内置 Rust | 仅在内存中补回 `PK`，不修改原文件 |
| 原始分卷 ZIP（`.001` 或乱序命名） | 内置 Rust | 通过中央目录偏移与 CRC-32 自动求解顺序 |
| 多卷分跨 ZIP（`PK\x07\x08` / `.z01`） | 内置 Rust | 仅在内存重写中央目录与 EOCD，主体零拷贝 |
| 7z 单文件、图种与原始分卷 | 内置 Rust（`sevenz-turbo`） | 支持 LZMA/LZMA2、Copy 与 AES-256（含 `-mhe` 加密文件头） |
| RAR4 / RAR5（单文件与多分卷） | 可选外部 `7z.exe` | 使用硬链接暂存标准分卷名；自动检测或在设置中指定路径 |
| 冷门 7z 压缩算法 | 可选外部 `7z.exe` | 内置 7z 引擎不支持时自动回退 |
| 跨格式嵌套压缩（如 `7z → 3 个 ZIP 分卷`） | 统一递归管线 | 跨内置 ZIP、内置 7z 与外部 `7z.exe` 自动协同 |

## 安装与使用（Windows 10 / 11 x64）

1. 前往 [Releases](https://github.com/XiaoWingHong/unveilzip/releases) 下载 `UnveilZip-v<version>-windows-x64.zip`（或独立 `.exe`）。
2. 解压后将 `UnveilZip.exe` 放入任意目录（配置与 WebView2 数据保存在 `%LOCALAPPDATA%\UnveilZip\`，即使放进只读目录也可正常运行）。
3. 双击运行 `UnveilZip.exe`。依赖 Windows 10/11 内置的 **Microsoft Edge WebView2 Runtime**；如缺失会在启动时弹出提示框引导安装。

> **关于 Windows SmartScreen 提示：** 本仓库发布的二进制文件目前未购买商业代码签名证书。首次启动如出现“Windows 已保护你的电脑”，请确认文件来自官方 Release 或自行编译后，点击**更多信息 → 仍要运行**。

### 注册资源管理器右键菜单（无需管理员权限）

为文件和文件夹注册 **UnveilZip** 子菜单（`HKCU`）。再次注册会删掉旧的直接命令 **Unveil with UnveilZip**，避免资源管理器留下那个动词。子菜单文案是英文：

- Extract Here
- Extract to "*\"
- Extract files...

Extract Here 和 Extract to "*\" 会打开一个小进度窗口，解压完成后窗口关闭，并且不会打开主界面。Extract files... 会先选择一个目标文件夹；取消选择则直接退出，不显示进度窗口。需要密码、安全确认或失败时，窗口保持打开。在警告或失败里选择 Open in UnveilZip 才会启动主界面。

资源管理器会为每个选中的文件启动一个进程。这些进程共用 `%LOCALAPPDATA%\UnveilZip\shell-batch-<action>.json`，只显示一个进度窗口。这个锁不是 `instance.json`，已经打开的主窗口不会把这次解压抢走。

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\register_context_menu.ps1
```

卸载右键菜单：

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\unregister_context_menu.ps1
```

## 系统语言自动检测

启动时自动读取 Windows UI 语言（`GetUserDefaultUILanguage`），`zh-CN`/`zh-SG` 默认显示**简体中文**，`zh-TW`/`zh-HK`/`zh-MO` 默认显示**繁體中文**，其余语言默认英文，随时可在标题栏或设置中切换。

## 命令行模式（CLI）

```powershell
.\UnveilZip.exe --inspect-only .\file1.mp4 .\file2.jpg
.\UnveilZip.exe --extract -o D:\Unpacked -p secret123 --save-password .\disguised.mp4
.\UnveilZip.exe --extract --delete-source .\disguised.mp4
.\UnveilZip.exe --action extract-here .\archive.zip
```

## 从源码构建

**Windows（MSVC）：**

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked --target x86_64-pc-windows-msvc
```

**Linux 交叉编译（`cargo-xwin`）：**

```bash
rustup target add x86_64-pc-windows-msvc
cargo install cargo-xwin
CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static" \
  cargo xwin build --release --locked --target x86_64-pc-windows-msvc
```

更多架构说明见 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，漏洞报告见 [SECURITY.md](SECURITY.md)，贡献流程见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 开源协议

基于 [MIT License](LICENSE) 发布。
