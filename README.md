# Laminar

Windows 10 / 11 の PC パーツ構成を自動で見分け、無理な「高パフォーマンス」固定に頼らず本来の性能を自然に発揮させる PC 最適化アプリである。重い Windows 標準設定のオフと、古い一時ファイルの安全な整理を 1 画面で行える。

## 使い方

1. [Releases](../../releases/latest) から `Laminar-v1.0.0-windows-x64.zip`（ポータブル版）または `Laminar_1.0.0_x64-setup.exe`（インストーラー版）をダウンロードする。
2. ポータブル版を展開すると `Laminar` フォルダが 1 つだけ作られ、内部ファイルが散らばることはない。
3. フォルダ内の `start.exe` をダブルクリックして起動し、画面のボタンから実行する。変更した設定は「元の設定に戻す」ボタンでいつでも復元できる。

## できること

- **パーツ構成に合わせた自然な性能設定** — CPU・GPU・SSD/HDD・電源状態を自動判定し、待機中の発熱と騒音が増えるだけの「高パフォーマンス」固定を避け、標準の「バランス」電源プランと「ゲームモード」で負荷時のみ自然にブーストさせる。
- **重い Windows 標準設定をワンクリックでオフ（管理者許可不要）** — ゲーム裏録画（Game DVR）、背景の透明ぼかし、未使用ストアアプリの裏動作、おすすめ通知、スタートメニューの Web 検索の 5 項目を UAC 画面なしでまとめてオフにする。
- **制作データを守る一時ファイル整理** — CLIP STUDIO・Live2D・Photoshop・Blender・動画/音楽制作プロジェクトや直近の新しいファイルを自動保護し、古い一時ファイルだけをごみ箱へ移動する（直接の完全削除は行わない）。
- **Windows セキュリティに弾かれない設計と 1 クリック復元** — 隠しコマンド実行やセキュリティ設定の書き換えを行わず、Microsoft 公式の Win32 / COM API のみで動作する。適用前に必ず元の設定値を記録するため、1 クリックで変更前の状態へ戻せる。

## 開発・ビルド

- `src-tauri/`・`ui/`: Tauri v2（WebView2）デスクトップ GUI 本体（`start.exe`）
- `crates/`: ルール判定（`rule-engine`）、Win32/COM 境界（`win-platform`）、復元ジャーナル実行（`elevated-worker`）、CLI（`optimizer-cli`）
- 各最適化ルールの技術根拠は [`docs/RULES_RATIONALE.md`](docs/RULES_RATIONALE.md) を参照。

```powershell
# テストと静的解析
$env:RUSTFLAGS = "-D warnings"
cargo test --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --manifest-path src-tauri/Cargo.toml --no-default-features

# Windows リリースビルド + ポータブル ZIP 生成 + Defender スキャン
powershell -ExecutionPolicy Bypass -File .\scripts\Build-Windows.ps1
```

## ライセンス

`MIT + NO CLAUDE License (MITNC-1.0)`（`SPDX-License-Identifier: LicenseRef-MITNC-1.0`）で公開している。

Anthropic, PBC とその関連会社・代理人・製品・クローラー・学習および評価パイプライン（Claude / Claude Code / ClaudeBot 等）を明示的に除外し、一切の利用・学習・評価を禁止する。Anthropic 以外のすべての個人・企業・研究機関には、MIT ライセンスと同等の自由な利用・改変・再配布・商用利用を無償で認める。全文は [LICENSE](LICENSE) を参照。
