# Creator PC Optimizer v1.0

PC 設定に詳しくない初心者からイラスト・Live2D・動画・音楽制作者・ゲーマーまで、**自分の PC ビルド構成を一目で把握し、無理な「高パフォーマンス」固定に頼らずパーツ本来の性能をナチュラルに発揮させる** Windows 10 / Windows 11 向けオープンソース最適化ツールである。

## かんたん起動方法（`start.exe` をダブルクリックするだけ）

1. Releases から `Creator-PC-Optimizer-windows-x64.zip`（デスクトップ画面版）または `Creator-PC-Optimizer-windows-x64-lite.zip`（軽量コンソール & CLI 版）をダウンロードして展開する。
2. 展開すると **`Creator-PC-Optimizer` という 1 つのフォルダだけ**が作られ、内部に複数のサブフォルダや DLL が飛び散ることはない（中身は `start.exe` と `README.txt` のみ）。
3. フォルダ内の **`start.exe`** をダブルクリックして起動する。

## v1.0 の主な特徴

1. **PC ビルド自動判定とナチュラル性能設計（無意味な高パフォーマンス強制なし）**
   - CPU（AMD 3D V-Cache / Intel P-E ハイブリッド / 標準デスクトップ / ノート PC）、GPU VRAM 容量、SSD/HDD 構成、音響・液タブ接続、電源状態を自動判定し、専門用語を使わない日本語で「この PC に合う最適化方針」を提示する。
   - アイドル時の発熱と騒音が増えるだけの「高パフォーマンス」固定を廃止し、全 CPU で標準「バランス」電源プランと公式「Windows ゲームモード」を組み合わせて、控えめな待機電力と自然な自動ブーストを両立させる（AC デスクトップのみ PCIe 復帰スパイクを解除）。
2. **重くなりがちな Windows 標準設定をワンクリックでオフ（管理者許可不要）**
   - 使っていない時の自動ゲーム裏録画（Game DVR）、ウィンドウ背景の透明ぼかし描画負荷、未使用ストアアプリの裏動作、おすすめ通知・ヒント診断、スタートメニュー検索時の Bing Web 通信の 5 項目を、標準ユーザー権限（UAC 画面なし）でまとめてオフにできる。
3. **ごみ箱移動のみの安全な一時ファイルお掃除（4 層保護フェンス）**
   - CLIP STUDIO・Live2D・Photoshop・Blender・動画/DAW プロジェクト、自動保存ファイル、使用中ロックファイル、ブラウザのログイン情報、指定期間（既定 3 日、最短 1 日）未満の新しいファイルをすべて自動保護し、安全な古い一時ファイルだけを Windows のごみ箱へ移動する。
4. **いつでも 1 クリックで元の設定に戻せるトランザクション記録**
   - 設定を変更する前に必ず元の値をジャーナルファイルへ書き出してから適用するため、画面の「元の設定に戻す」ボタンまたは `.\start.exe undo` 1 コマンドで変更前の状態へ正確に復元できる。
5. **Windows セキュリティ（Defender / SmartScreen）に弾かれないクリーン設計**
   - 誤検知の原因になる隠し `powershell.exe` / `cmd.exe` / `reg.exe` / `fsutil.exe` 呼び出し、`SOFTWARE\Policies` 書き換え、セキュリティサービス介入、スタートアップ常駐、シンボル剥ぎ取り（strip）を一切行わず、Microsoft 公式 Win32 / COM API と正規バージョン情報付きバイナリのみで動作する。

## 画面とコマンドラインの操作

### デスクトップ UI（3 タブ構成）

- **かんたん最適化**: PC ビルド構成と現在の負荷を確認し、「おすすめ最適化をまとめて適用」「管理者許可なしで整理・軽量化のみ」「元の設定に戻す」の 3 ボタンだけで完結する。レジストリ名などの専門情報は `<details>` を開いたときだけ表示される。
- **前後比較**: スライダーで適用前と適用後の設定差分を見比べられる。
- **保護と復元履歴**: 自動保存された変更前記録からの個別復元と、4 層ファイル保護フェンスの事前チェッカーを備える。

### コマンドライン操作（軽量版 `start.exe`）

PowerShell やコマンドプロンプトから操作する場合は、組込みの `start` コマンドとの重複を避けるため先頭に `.\` を付けて `.\start.exe` を呼び出す。

```powershell
# PCビルド構成とおすすめ項目の診断（対話端末およびダブルクリック時は1キー選択メニューを起動）
.\start.exe

# 管理者許可なし（UACゼロ）でお掃除 + 重いWindows標準設定オフ + ゲームモードを実行
.\start.exe quick

# PCビルド適合チューンを含むおすすめ最適化を一括適用
.\start.exe tune

# 重くなりがちなWindows標準設定5項目のみをオフ（UACゼロ）
.\start.exe debloat

# 古い一時ファイルのみをごみ箱へ安全移動（UACゼロ）
.\start.exe clean

# 直前の最適化を元の設定へ1コマンドで戻す
.\start.exe undo
```

## リポジトリ構成

- `crates/ipc-contract`: 閉じた `ActionOp` スキーマ、`ActionCategory`、`OptimizationPreset`、前後比較・復元ジャーナル型定義
- `crates/rule-engine`: `BuildArchetype` / `PcBuildSummary` ビルド判定、ナチュラル電源・Windows 標準設定提案、4 層保護フェンス
- `crates/win-platform`: Win32 / COM 直接境界（`powershell.exe` / `Policies` 不使用）および決定論的 `SimulatedWindowsBackend`
- `crates/elevated-worker`: Write-Ahead ジャーナル、TOCTOU プリフライト再検証、ユーザー権限 / 管理者権限の自動分割コーディネータ
- `crates/optimizer-cli`: 単一バイナリ起動ランチャー & CLI（`start.exe`）
- `src-tauri` & `ui/`: Tauri v2 デスクトップシェル（`start.exe`）と厳格 CSP 対応フロントエンド（ブラウザ単体でも 5 種類の検証ビルド切替シミュレータとして動作）
- `design/`: `cpo-v10-blueprint.svg` / `cpo-v10-spec.md`（部品 ID `BP-*` トレーサビリティ仕様）
- `docs/RULES_RATIONALE.md`: 各最適化ルールの技術根拠と Windows セキュリティ適合設計

## テストと Windows リリース ZIP 作成手順

```powershell
# 全ワークスペース + Tauri コマンド層のユニット・結合テストと Clippy 検証
$env:RUSTFLAGS = "-D warnings"
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --no-default-features
cargo clippy --manifest-path src-tauri/Cargo.toml --no-default-features --all-targets -- -D warnings

# Windows リリースバイナリ (start.exe) + 散乱防止ポータブル ZIP 生成 + Defender 事前スキャン検証
powershell -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1
```

## ライセンス

`MIT OR Apache-2.0` のデュアルライセンスで公開している（[LICENSE-MIT](LICENSE-MIT) / [LICENSE-APACHE](LICENSE-APACHE)）。
