# Laminar

Windows 10 / 11（64-bit）向けの PC 最適化・定期メンテナンスアプリです。PC 構成を自動判定し、重い標準設定のオフと古い一時ファイルの整理を安全に行えます。完全オフライン（外部通信・テレメトリなし）・常駐ゼロで動作します。

## 使い方

1. [Releases](https://github.com/Relulujp/laminar/releases/latest) から `Laminar-v1.0.0-windows-x64.zip` をダウンロードして展開します。
2. `Laminar` フォルダ内の `start.exe` を起動し、画面から実行します。変更は「元の設定に戻す」で復元できます。

> コード署名が未設定のため、初回起動時に Windows SmartScreen の警告が表示される場合があります。配布バイナリは Windows Defender スキャンで問題ないことを確認済みで、全ソースコードも公開しています。警告が出た場合は「詳細情報」から「実行」を選択してください（ソースからのビルドも可能です）。

## できること

- 電源プランを「バランス」と「ゲームモード」に整え、発熱を抑えつつ CPU 本来のブーストを活かす
- 逆効果になりやすいレジストリ設定（メモリ管理・電力スロットリング無効・GPU TDR 無効・フルスクリーン最適化一括無効）を検知したときだけ標準へ修復する
- ゲーム裏録画・透明ぼかし・未使用ストアアプリの裏動作・おすすめ通知・スタート検索の Web 通信をオフにする（UAC 不要）
- 制作データや新しいファイルを 4 層保護で除外し、古い一時ファイルのみごみ箱へ移動する
- 公式 Win32 / COM API のみで動作し、変更前の値を自動保存して 1 クリックで復元する

## ビルド

GUI は Tauri v2（WebView2、`src-tauri/`・`ui/`）、コア処理は Rust（`crates/`）です。ルール根拠は [`docs/RULES_RATIONALE.md`](docs/RULES_RATIONALE.md) を参照してください。

```powershell
# テスト（elevated-worker を含む全件実行は管理者権限が必要）
cargo test --workspace --all-targets
cargo test --manifest-path src-tauri/Cargo.toml --no-default-features

# リリースビルド + ポータブル ZIP + Defender スキャン
powershell -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1
```

## ライセンス

[Apache License 2.0](LICENSE)（`Apache-2.0`）
