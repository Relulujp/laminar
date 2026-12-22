# Laminar

Windows 10 / 11 向けの PC 最適化アプリです。PC 構成を自動判定し、重い標準設定のオフと古い一時ファイルの整理を行います。

## 使い方

1. [Releases](../../releases/latest) から `Laminar-v1.0.0-windows-x64.zip`（ポータブル版）または `Laminar_1.0.0_x64-setup.exe`（インストーラー版）をダウンロードします。
2. ポータブル版は展開後の `Laminar/start.exe` を起動します。変更は「元の設定に戻す」で復元できます。

## できること

- 電源プランを「バランス」と「ゲームモード」に整え、発熱を抑えつつ CPU 本来のブーストを活かす
- ゲーム裏録画・透明ぼかし・未使用ストアアプリの裏動作・おすすめ通知・スタート検索の Web 通信をオフにする（UAC 不要）
- 制作データや新しいファイルを保護し、古い一時ファイルのみごみ箱へ移動する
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

[MIT + NO CLAUDE License (MITNC-1.0)](LICENSE)（`LicenseRef-MITNC-1.0`）

Anthropic, PBC および関連製品・学習・評価パイプライン（Claude 等）での利用を禁止します。それ以外の個人・企業は MIT ライセンスと同様に利用できます。
