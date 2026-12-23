# Laminar v1.0 ルール根拠と安全設計

変更する項目と、Windows セキュリティと競合しないための制約をまとめます。

## 1. 電源プラン

現代の CPU（AMD Ryzen CPPC2 / 3D V-Cache、Intel 第12世代以降の Speed Shift / Thread Director）では、「高パフォーマンス」固定は待機時の発熱・騒音を増やし、単コアブーストやコア割り当てを損ねます。

- 全プロファイルで標準「バランス」（`381b4222-f694-41f0-9685-ff5bb260df2e`）と「ゲームモード」を基準にする
- AC 電源デスクトップのみ PCIe ASPM をオフにする

## 2. 重い標準設定のオフ（UAC 不要 / `HKCU`）

変更前の値を記録したうえで、`HKCU` のみ書き換えます。

| キー | 対象設定 | 書き換え先（`HKCU`） | 備考 |
| --- | --- | --- | --- |
| `gamedvr` | ゲーム裏録画オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR\{AppCaptureEnabled, HistoricalCaptureEnabled} = 0`, `System\GameConfigStore\GameDVR_Enabled = 0` | Game Bar 本体は維持 |
| `bgapps` | 未使用ストアアプリ裏動作オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications\GlobalUserDisabled = 1`, `SOFTWARE\Microsoft\Windows\CurrentVersion\Search\BackgroundAppGlobalToggle = 0` | 未起動 UWP の定期起動を停止 |
| `transparency` | 透明ぼかしオフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\Themes\Personalize\EnableTransparency = 0` | ClearType・ICC は維持 |
| `tips` | おすすめ通知・ヒントオフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\ContentDeliveryManager\{SoftLandingEnabled, SubscribedContent-338389Enabled, SystemPaneSuggestionsEnabled} = 0`, `Explorer\Advanced\ShowSyncProviderNotifications = 0` | 提案ポップアップを停止 |
| `websearch` | スタート検索 Web 通信オフ | `SOFTWARE\Microsoft\Windows\CurrentVersion\Search\BingSearchEnabled = 0` | `Policies` キーは不使用 |

あわせて `gamemode`（`HKCU\SOFTWARE\Microsoft\GameBar\{AllowAutoGameMode, AutoGameModeEnabled} = 1`）を有効にします。

## 3. 構成別の調整と保護

- `hags`: VRAM 12 GiB 以上かつ AC デスクトップのみ `HwSchMode = 2` を提案（8 GiB 帯は変更しない）
- `usb`: 検出した音響・ペンタブ機器（3 セグメント PnP）のみ `SelectiveSuspendEnabled = 0`
- `trim` / `hdd`: `DisableDeleteNotify` を修復し、AC デスクトップのデータ用 HDD 待機を 30 分へ延長
- `mmcss` / `tcp`: 標準値は維持し、外部ツールで壊された値（`0xFFFFFFFF`・`disabled` 等）のみ修復
- `memory`: `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management` の `DisablePagingExecutive`・`LargeSystemCache`・`ClearPageFileAtShutdown` が非ゼロのときのみ既定値 `0` へ修復
- `powerthrottle`: `HKLM\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling\PowerThrottlingOff` が非ゼロのときのみ削除し、P/E コア振り分けと省電力オフロードを回復
- `tdr`: `HKLM\SYSTEM\CurrentControlSet\Control\GraphicsDrivers\TdrLevel = 0`（GPU ハング復旧無効）を検知したときのみ削除し、標準復旧（`TdrLevelRecover`）へ戻す
- `fso`: `HKCU\System\GameConfigStore` の `GameDVR_FSEBehaviorMode = 2` または `GameDVR_DXGIHonorFSEWindowsCompatible = 1` を検知したときのみ `0` へ戻す（UAC 不要）
- `temp`: `%TEMP%`・`CrashDumps`・`WER`・UWP `TempState` のみ対象。制作拡張子・自動保存パス・使用中ファイル・指定時間未満（既定 72h / 下限 24h）を除外し、COM `IFileOperation` でごみ箱へ移動

## 4. セキュリティ非干渉

- `powershell.exe` / `cmd.exe` / `wmic.exe` / `reg.exe` / `fsutil.exe` は呼ばず、Win32 / COM API のみ使用（TCP 修復時のみ `C:\Windows\System32\netsh.exe`）
- `SOFTWARE\Policies`・Defender 領域・保護サービス（`WinDefend`, `SecurityHealthService`, `mpssvc`）・`UCPD.sys` 保護キーは実行時に拒否
- 既定は `asInvoker`・常駐ゼロ。昇格時のみ SHA-256 と親 PID・SDDL パイプを検証して一時実行し即終了
- `strip = "none"` / `panic = "unwind"`・正規 `VS_VERSION_INFO` を維持し、ビルド時に `MpCmdRun.exe` で事前スキャン
