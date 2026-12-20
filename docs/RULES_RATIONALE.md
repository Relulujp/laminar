# Creator PC Optimizer v1.0 — 最適化ルール根拠と安全不変条件

本書は `Creator PC Optimizer v1.0` が採用するすべての設定変更ルール、あえて実行しない危険な俗説チューニングの棄却理由、および Windows セキュリティ（Microsoft Defender / SmartScreen / UCPD）と一切競合しないアーキテクチャ境界を定義する。

## 1. 無意味な「高パフォーマンス」固定を排したナチュラル性能設計

従来の非公式チューニングツールや旧版の単純なデスクトップ判定では、Windows 電源プランを「高パフォーマンス（`8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c`）」または「究極のパフォーマンス」へ固定する手法が多用されてきた。しかし現代の CPU（AMD Ryzen `CPPC2` / `3D V-Cache`、Intel 第12世代以降 `Speed Shift EPP` / `Thread Director`、および標準的な Turbo Boost 対応デスクトップ CPU）において、最小プロセッサ状態を 100% に張り付ける「高パフォーマンス」プランは以下の実害を招く。

1. **待機時の無駄な発熱とファン騒音**: アイドル中も深い C ステートへ入れず、常時高電圧・高クロックを維持して室温とクーラー騒音を押し上げる。
2. **単コア瞬発ブースト余地の低下**: 全コアが常時発熱することで熱・電力バジェット（PPT / PL1 / TjMax）を消費し、ゲームや制作アプリのメインスレッドが必要とする単コア最大ブーストクロックの伸びを阻害する。
3. **3D V-Cache / P-E コア割り当ての崩壊**: AMD 2-CCD X3D（`7950X3D` / `9950X3D`）の非 V-Cache CCD コアパーキングや、Intel P/E ハイブリッド CPU のスレッド誘導は、Windows 標準の「バランス（`381b4222-f694-41f0-9685-ff5bb260df2e`）」プランと公式「ゲームモード」の組み合わせを前提に設計されている。

そのため v1.0 では全プロファイル（`X3dBalancedKeepParking`, `HybridBalancedNatural`, `DesktopBalancedNatural`, `BatterySafeCreator`）のターゲットを標準 **「バランス」** に統一し、「省電力」や「高パフォーマンス」に固定されていた PC を自然な自動ブースト状態へ回復させる。AC 電源接続のデスクトップでのみ `PCIe` リンク状態電源管理（ASPM）をオフにし、GPU や NVMe / USB コントローラの復帰スパイクだけを取り除く。

## 2. 重くなりがちな Windows 標準設定の安全な無効化（管理者許可不要・公式 HKCU 範囲）

Windows の初期状態で有効になっている機能のうち、日常操作や制作・ゲーム中に裏で GPU・CPU・通信を消費しやすい以下の 5 項目を、管理者権限（UAC）不要の標準ユーザー設定（`HKCU`）のみでオフにする。すべての項目は変更前の `Option<u32>` 値を記録し、1 クリックで元の状態へ戻せる。

| キー | 対象設定 | 書き換え座標（すべて `HKCU`） | 効果と安全性 |
| --- | --- | --- | --- |
| `gamedvr` | 自動ゲーム裏録画オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR\{AppCaptureEnabled, HistoricalCaptureEnabled} = 0`, `System\GameConfigStore\GameDVR_Enabled = 0` | 常時バックグラウンド録画による GPU エンコーダ占有を止め、Xbox Game Bar オーバーレイ本体と Core Parking 連携は維持する。 |
| `bgapps` | 未使用ストアアプリの裏動作オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\GlobalUserDisabled = 1`, `SOFTWARE\Microsoft\Windows\CurrentVersion\Search\BackgroundAppGlobalToggle = 0` | 開いていない標準 UWP アプリの定期バックグラウンド起動とメモリ消費を抑える。 |
| `transparency` | ウィンドウ透明ぼかしオフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize\EnableTransparency = 0` | DWM の Mica / Acrylic 多段ブラー合成による GPU 負荷を減らす。フォントの滑らかさ（ClearType）や ICC カラープロファイルは一切変更しない。 |
| `tips` | おすすめ通知・ヒント診断オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\{SoftLandingEnabled, SubscribedContent-338389Enabled, SystemPaneSuggestionsEnabled} = 0`, `Explorer\Advanced\ShowSyncProviderNotifications = 0` | 作業中のポップアップ提案と裏での利用状況ヒント判定を止める。 |
| `websearch` | スタート検索時の Web 通信オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\Search\BingSearchEnabled = 0` | スタートメニューでローカルアプリを探すたびに Bing 通信が走る遅延をなくす。`DisableSearchBoxSuggestions` 等の `Policies` キーは使わない。 |

さらに CPU 本来のスケジューリングを活かすため、公式設定である Windows ゲームモード（`HKCU\SOFTWARE\Microsoft\GameBar\{AllowAutoGameMode, AutoGameModeEnabled} = 1`）を有効状態へ整える（`gamemode`）。

## 3. PC ビルド適合チューンと 4 層ファイル保護フェンス

- **大容量 GPU のみ HAGS 有効化 (`hags`)**: VRAM 12 GiB 以上かつ AC 駆動のデスクトップでのみ `HwSchMode = 2` を提案する。8 GiB クラスの GPU ではゲームと OBS / Live2D の同時稼働時に VRAM 枯渇を招きやすいため、安全側に倒して変更しない。
- **音響・ペンタブ USB 省電力切断の個別解除 (`usb`)**: USB 全体を無差別に変更せず、検出されたオーディオインターフェースおよびペンタブレットの 3 セグメント PnP インスタンスのみ `SelectiveSuspendEnabled = 0` に設定する。
- **SSD TRIM とデータ HDD 待機時間の適正化 (`trim`, `hdd`)**: `advapi32.dll` から `DisableDeleteNotify` を直接確認・修復し、AC デスクトップのデータ用 HDD が短時間で回転停止してファイル参照時に固まる現象を 30 分待機へ緩和する。
- **外部ツールで壊れた通信・音声設定の修復のみ (`mmcss`, `tcp`)**: Windows 標準で健全な `NetworkThrottlingIndex`（未設定 = `10`）は一切いじらず、`0xFFFFFFFF` 等の極端な値に壊されている場合のみ `30` へ修復する。TCP 自動チューニングも `disabled` 等に制限されている場合のみ `normal` へ戻す。
- **4 層ファイル保護フェンス + ごみ箱移動 (`temp`)**: `%TEMP%`、`%LOCALAPPDATA%\CrashDumps`、`WER`、および UWP アプリの `TempState` のみを対象とし、制作拡張子（`.clip`, `.psd`, `.cmo3`, `.blend`, `.prproj`, `.als` 等）、自動保存パス、排他ロック中ファイル、指定時間（既定 72 時間、下限 24 時間）未満のファイルをすべて除外したうえで、直接削除（`unlink`）ではなく COM `IFileOperation`（`FOFX_ADDUNDORECORD | FOFX_RECYCLEONDELETE`）でごみ箱へ移動する。

## 4. Windows セキュリティ（Microsoft Defender / SmartScreen）に弾かれない設計

最適化ツールがセキュリティソフトに誤検知・ブロックされる主な原因は、(1) 隠しウィンドウでの `powershell.exe` / `cmd.exe` / `reg.exe` 子プロセス乱発、(2) `HKLM/HKCU\SOFTWARE\Policies`（管理者ポリシー領域）への書き込み、(3) セキュリティサービスや `UCPD.sys` 保護キーへの介入、(4) シンボル全削除・パッカー圧縮・バージョン情報欠落バイナリ、(5) スタートアップ常駐登録の 5 点である。v1.0 はこれらを構造的に排除している。

1. **`powershell.exe` / `cmd.exe` / `wmic.exe` / `reg.exe` / `fsutil.exe` 呼び出しゼロ**: レジストリ・電源・ファイル操作はすべてインプロセスの Win32 / COM API（`advapi32.dll`, `powrprof.dll`, `shell32.dll`, `srclient.dll`）で完結させ、TCP 自動チューニング修復時のみ `C:\Windows\System32\netsh.exe` を絶対パスで呼び出す。
2. **`SOFTWARE\Policies` および Defender 領域のハードブロック**: `ActionOp` の閉じた列挙型に存在しないだけでなく、`win-platform` のレジストリ書き込み関数自体が `software\policies` および `windows defender` を含むパスを実行時に拒否する。`WinDefend`, `SecurityHealthService`, `mpssvc` は保護サービス一覧に固定されており、`UCPD.sys` 監視対象（`TaskbarDa`, `UserChoice`）にも一切触れない。
3. **既定で UAC ゼロ動作（`asInvoker`）**: アプリ本体と CLI は常に一般ユーザー権限（`asInvoker`）で起動し、「管理者許可なしで整理・軽量化のみ」では昇格プロセスを一切起動せず `%LOCALAPPDATA%\CreatorPcOptimizer\journals` とごみ箱移動だけで完結する。システム設定を含む一括適用時のみ、SHA-256 ハッシュと親プロセス PID・SDDL 名前付きパイプを検証したオンデマンド昇格を実行し、完了後ただちに終了する（常駐ゼロ・`Run` キー登録ゼロ）。
4. **正規 PE メタデータ・非圧縮ビルド・Defender 事前スキャン**: `Cargo.toml` で `strip = "none"`, `panic = "unwind"` を維持してパッカー誤認を防ぎ、`build.rs` で正規 `VS_VERSION_INFO`（`CompanyName = "Relulu.jp"`, `ProductName = "Creator PC Optimizer"`）を埋め込み、`Build-Windows.ps1` と GitHub Actions で `MpCmdRun.exe -Scan -ScanType 3` による事前スキャンと Azure Trusted Signing 署名を通す構成としている。
