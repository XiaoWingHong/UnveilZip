<div align="center">

<img src="docs/images/logo.png" alt="UnveilZip 圖示" width="96" height="96" />

# UnveilZip

**快速、離線的 Windows 桌面工具，自動偵測、重組並遞迴解壓偽裝檔與巢狀壓縮檔。**

<p>
  <a href="https://github.com/XiaoWingHong/unveilzip/actions/workflows/ci.yml"><img src="https://github.com/XiaoWingHong/unveilzip/actions/workflows/ci.yml/badge.svg" alt="CI" /></a>
  <a href="https://github.com/XiaoWingHong/unveilzip/releases"><img src="https://img.shields.io/github/v/release/XiaoWingHong/unveilzip?display_name=tag" alt="Release" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0078d4.svg" alt="Platform: Windows 10/11 x64" />
  <img src="https://img.shields.io/badge/built%20with-Rust-orange.svg" alt="Built with Rust" />
</p>

<p>
  <a href="README.md">English</a> · <strong>繁體中文</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

</div>

---

論壇或網盤分享的壓縮檔經常會改掉檔名並偽裝成 `.mp4`、`.jpg`、`.png` 或 `.bin`，或藏在正常圖片／影片檔尾（圖種）、移除開頭 `PK` 位元組、拆成亂序分割檔、多層巢狀打包，或附上貼文內的解壓密碼。

**UnveilZip** 完全忽略假副檔名。只需將偽裝檔案或資料夾拖曳到視窗任意位置（或切換至**懸浮拖放球**），程式便會以唯讀零拷貝虛擬串流偵測真實容器、還原分割順序、依優先權自動嘗試本機密碼庫，並遞迴解開巢狀壓縮鏈。

## 主要功能

- **依據檔案魔術位元組辨識：** 自動偵測改副檔名的 ZIP、7z、RAR4/RAR5，掃描 JPEG EOI、PNG IEND、MP4 盒子、PDF EOF 之後的圖種偏移，並於記憶體中虛擬補回缺失的 `PK` 檔頭而不修改原檔。
- **零拷貝分割檔重組：** 直接透過虛擬 `Read + Seek` 串流拼接原始位元組分割檔與多磁碟 `PK\x07\x08` 分割 ZIP（`.z01`/`.z02`/`.zip`）。面對亂序檔名時自動依據中央目錄偏移（及單檔跨分割時的 CRC-32）排序；若無法唯一判定則可手動調整並即時驗證偏移。
- **跨格式遞迴巢狀解壓：** 每層解壓後依資料夾重新分組掃描，可自動還原並解開內層分割檔（例如 `.7z` 內含 3 個亂序偽裝的 ZIP 分割檔），支援循環偵測、深度上限，以及下層驗證成功後自動清理中間檔案。
- **本機加密密碼保險庫：** 在 Windows 上使用 **DPAPI**（`CryptProtectData`）加密儲存密碼，並支援以 **PBKDF2-HMAC-SHA256（600,000 次迭代）+ AES-256-GCM** 雙層保護。自動依「來源網址／標籤命中 → 置頂 → 歷史命中次數」順序嘗試。
- **貼文密碼擷取：** 貼上英文、繁體中文或簡體中文分享帖文字（支援 `pass:`、`pwd=`、`提取码:`、`解压密码：`、`解壓密碼：`、`口令：` 等標記），於本機提取候選密碼並立即重試鎖定任務。
- **選擇性解壓與 ZIP 修改：** 檔案清單是可篩選的資料夾樹。只勾選一部分時，解壓不會刪除原壓縮檔。預覽支援文字，以及 PNG、JPEG、WebP、GIF，上限 2 MB。一般的單一 ZIP 可以加入、移除、重新命名或寫備註，並保留 WinZip AES 欄位。偽裝、分割、巢狀、7z 和 RAR 改為先解壓，再放入打包。設定裡可以登記 `.zip` 和 `.7z`，並開啟 Windows 預設應用程式。
- **舊版 CJK 檔名自動修復：** 針對未標記 UTF-8 旗標的 ZIP 條目自動評分判斷 Big5、GB18030、Shift_JIS、EUC-KR 或 CP437，亦可於解壓前針對單一任務手動切換。
- **安全防護機制：** 先解壓至暫存資料夾再移入目的地；封鎖路徑穿越（Zip Slip）與符號連結；自動轉義 Windows 保留裝置名稱（`CON`、`PRN`、`NUL`、`COM1`–`COM9` 等）；標示可執行檔與指令碼；攔截異常膨脹率（壓縮炸彈）；繼承 NTFS 下載來源標記（`Zone.Identifier`）；可選在成功後將原檔移至資源回收筒，或在解壓成功後永久刪除原壓縮檔（預設關閉，與移至資源回收筒互斥）。
- **可復原的解壓紀錄：** 記錄每次實際寫入的檔案路徑，復原時只刪除 UnveilZip 產生的檔案，不影響目錄中原有項目。
- **輕量原生執行檔：** 單一約 3.25 MiB 的靜態 CRT Windows x64 執行檔，由 Rust（`tao` + `wry`）驅動，透過內建 Edge WebView2 呈現離線 Fluent 介面（支援淺色／深色主題與原生標題列同步）。免安裝 Python 與 VC++ 轉散發套件，零遙測連線。

## 支援格式一覽

| 格式／偽裝類型 | 後端引擎 | 說明 |
| --- | --- | --- |
| 改副檔名 ZIP | 內建 Rust（`zip`） | 支援 Stored、DEFLATE、ZipCrypto、WinZip AES-256 |
| 圖種／媒體檔附掛 ZIP 或 7z | 內建 Rust | 可調掃描視窗（1–64 MB，預設 8 MB） |
| 缺少開頭 `PK` 的 ZIP | 內建 Rust | 僅於記憶體補回 `PK`，不更動原始檔案 |
| 原始分割 ZIP（`.001` 或亂序檔名） | 內建 Rust | 依中央目錄偏移與 CRC-32 自動求解順序 |
| 多磁碟分割 ZIP（`PK\x07\x08` / `.z01`） | 內建 Rust | 僅在記憶體重寫中央目錄與 EOCD，資料本體零拷貝 |
| 7z 單檔、圖種與原始分割檔 | 內建 Rust（`sevenz-turbo`） | 支援 LZMA/LZMA2、Copy 與 AES-256（含 `-mhe` 加密檔頭） |
| RAR4 / RAR5（單檔與多分卷） | 可選外部 `7z.exe` | 以硬連結建立標準分卷名稱；自動偵測或於設定指定路徑 |
| 罕見 7z 壓縮演算法 | 可選外部 `7z.exe` | 若內建 7z 引擎回報不支援將自動切換 |
| 跨格式巢狀壓縮（如 `7z → 3 個 ZIP 分割檔`） | 統一遞迴管線 | 橫跨內建 ZIP、內建 7z 與外部 `7z.exe` 自動運作 |

## 安裝與使用（Windows 10 / 11 x64）

1. 從 [Releases](https://github.com/XiaoWingHong/unveilzip/releases) 下載 `UnveilZip-v<version>-windows-x64.zip`（或獨立 `.exe`）。
2. 解壓並將 `UnveilZip.exe` 放在任意資料夾（設定與 WebView2 快取均儲存於 `%LOCALAPPDATA%\UnveilZip\`，即使放在唯讀目錄也可正常執行）。
3. 雙擊啟動 `UnveilZip.exe`。需要 Windows 10/11 內建的 **Microsoft Edge WebView2 Runtime**；若環境缺少，啟動時會跳出提示視窗引導安裝。

> **關於 Windows SmartScreen 提示：** 本專案自動建置的執行檔目前未附加付費程式碼簽章。首次開啟時如出現「Windows 已保護您的電腦」，請在確認來源為官方 Release 或自行編譯後，點擊**其他資訊 → 仍要執行**。

### 註冊檔案總管右鍵選單（免系統管理員權限）

為檔案和資料夾註冊 **UnveilZip** 子選單（`HKCU`）。再次註冊會刪除舊的直接命令 **Unveil with UnveilZip**，避免檔案總管留下那個動詞。子選單文字為英文：

- Extract Here
- Extract to "*\"
- Extract files...

Extract Here 與 Extract to "*\" 會開啟一個小進度視窗，解壓完成後視窗關閉，而且不會開啟主視窗。Extract files... 會先選擇一個目標資料夾；取消選擇則直接結束，不顯示進度視窗。需要密碼、安全確認或失敗時，視窗保持開啟。在警告或失敗中選擇 Open in UnveilZip 才會啟動主視窗。

檔案總管會為每個選取的檔案啟動一個處理程序。這些處理程序共用 `%LOCALAPPDATA%\UnveilZip\shell-batch-<action>.json`，只顯示一個進度視窗。這個鎖不是 `instance.json`，已經開啟的主視窗不會把這次解壓拿走。

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\register_context_menu.ps1
```

移除右鍵選單：

```powershell
powershell -ExecutionPolicy Bypass -File .\installer\unregister_context_menu.ps1
```

## 系統語言自動偵測

啟動時自動讀取 Windows 顯示語言（`GetUserDefaultUILanguage`），香港（`zh-HK`）、澳門（`zh-MO`）與台灣（`zh-TW`）預設顯示**繁體中文**，中國大陸（`zh-CN`）與新加坡（`zh-SG`）顯示**简体中文**，其餘語系預設英文，隨時可於標題列或設定頁面切換。

## 指令列模式（CLI）

```powershell
.\UnveilZip.exe --inspect-only .\file1.mp4 .\file2.jpg
.\UnveilZip.exe --extract -o D:\Unpacked -p secret123 --save-password .\disguised.mp4
.\UnveilZip.exe --extract --delete-source .\disguised.mp4
.\UnveilZip.exe --action extract-here .\archive.zip
```

## 從原始碼編譯

**Windows（MSVC）：**

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
$env:RUSTFLAGS = "-C target-feature=+crt-static"
cargo build --release --locked --target x86_64-pc-windows-msvc
```

**Linux 交叉編譯（`cargo-xwin`）：**

```bash
rustup target add x86_64-pc-windows-msvc
cargo install cargo-xwin
CARGO_TARGET_X86_64_PC_WINDOWS_MSVC_RUSTFLAGS="-C target-feature=+crt-static" \
  cargo xwin build --release --locked --target x86_64-pc-windows-msvc
```

更多架構細節請參閱 [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)，安全回報請參閱 [SECURITY.md](SECURITY.md)，參與貢獻請參閱 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 授權條款

採用 [MIT License](LICENSE) 開源授權。
