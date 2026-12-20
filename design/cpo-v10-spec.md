# Creator PC Optimizer v1.0 — Visual Spec & Competition Record

## 1. Idea Sentence and Competition Test

- **Screen Purpose**: Creator PC Optimizer の主画面は、PC設定に詳しくないユーザーから制作・ゲーム利用者まで、自分の PC ビルド構成と「無理な高パフォーマンス固定を避けた自然な最適化 3 領域（不要ファイルのお掃除・重くなりがちな Windows 標準設定のオフ・パーツに合わせた自然な性能引き出し）」を平易な日本語で一目で把握させ、Windows セキュリティと競合しない公式 API のみで 1 クリック適用・1 クリック復元できる状態へ変える。
- **Competition Test (`rejected 2 of 3`)**:
  - Rival A (v0.2 5-Tab Technical Registry Cockpit — `rejected`): 初期画面にレジストリキー名、5つの専門タブ、2段の4列カード帯を並べていたため、PC設定に不慣れな人が何を押すべきか即断できなかった。
  - Rival B (Multi-Step Wizard — `rejected`): 毎回複数画面を送るウィザードは、日常の1クリックお掃除や「元の設定に戻す」操作までの手数が増えるため棄却した。
  - Selected Layout C (3-Tab Beginner-Safe Build Console + Progressive `<details>` — `selected`): 上段に平易な日本語の「あなたのPC構成とナチュラル最適化方針 + 現在のPC負荷と安全性」、中段に「おすすめ最適化をまとめて適用 / 管理者許可なしで整理・軽量化のみ / 元の設定に戻す」の3ボタン集約バー、下段に専門用語を `<details>` 内に隠した3領域カードを配置した。
- **Renunciations**:
  1. 初期表示からレジストリ座標（`HwSchMode` 等）や JSON マニフェストをすべて隠し、`<details>` を開いたときだけ技術根拠を表示する。
  2. 無意味な「高パフォーマンス / 究極のパフォーマンス」強制を廃止し、全 CPU で標準「バランス」をベースに自然な自動ブーストとアイドル省電力を両立させる。
  3. 装飾矢印、ゼロ埋め連番、絵文字、確認モーダル、均等3列カード（`T5`）、セカンダリ英字ラベルを一切使わない。

## 2. Space Read, Spacing Scale, and Typography

| Parameter | Locked Value | Notes |
| --- | --- | --- |
| `SPACING_STEP` | `4px` | Single scale: `4, 8, 12, 16, 20, 24px` |
| `DENSITY` | `Operate (Beginner-Safe Console)` | Max container `1160px`, outer pad `16px` (PC) / `8px` (`<=640px` SP) |
| `ALIGNMENT_RIGOR` | `Strict Rail` | Inner horizontal rail `20px` (PC) / `12px` (SP); concentric radii `8px -> 6px -> 4px` |
| `Proximity Ladder` | `6px < 10px < 16px < 20px` | Inline tag gap `6-8px` < row gap `8-10px` < card pad `14-16px` < section gap `16-20px` |
| `Type Scale` | `13px / 14px / 16px / 20px` | 4 steps max; `13px` minimum floor; `tabular-nums` on all metrics and numeric columns |
| `Palette` | `#101010 / #FAFAFA / #B9C9D4 / #B8ABC9` | Jade `#32634F` ON/apply (`6.63:1` contrast), Crimson `#6E2F35` danger, `#B8ABC9` mark-only |

## 3. Part ID Traceability Table (`data-part`)

| Part ID | Breakpoint Behavior | Role & States |
| --- | --- | --- |
| `BP-SHELL` | `max-width: 1160px`, `border-radius: 8px` | Outer Asteria smoked-glass container |
| `BP-HEADER` | Flex wrap; single row on `>=960px`, wraps cleanly on `<=640px` | App title, Windows Security compatibility badge, standalone build switcher, live pause, rescan button |
| `BP-NAV` | 3 tabs (`かんたん最適化`, `前後比較`, `保護と復元履歴`), `min-height: 44px` | Sole `<nav>` with sliding `3px` `#B8ABC9` active tab edge and keyboard Arrow/Home/End support |
| `BP-BUILD-SUMMARY` | `7/12` cols on `>1024px`, full width on `<=1024px` | Plain-language `BuildArchetype` title, OS/CPU/GPU/RAM+Storage/Peripherals, natural boost policy |
| `BP-TELEMETRY` | `5/12` cols on `>1024px`, full width on `<=1024px` | Compact CPU (`>=4` pt sparkline), RAM, Primary Disk free space, Creator lock & Defender harmony note |
| `BP-ACTION-BAR` | Primary CTA + Zero-UAC Gentle CTA + separated Undo on right (`T30`) | `おすすめ最適化をまとめて適用` (`min-height: 44px`), `管理者許可なしで整理・軽量化のみ`, `元の設定に戻す` |
| `BP-PILLAR-CLEAN` | Full-width domain row + `<details>` file table | Group checkbox, min-age selector (`72h` / `48h` / `24h`), `お掃除だけ実行`, reclaimable vs protected summary |
| `BP-PILLAR-WIN` | Full-width domain row + `<details>` per-op checklist | Group checkbox, `これだけ実行`, Zero-UAC Windows built-in performance-drain disablers |
| `BP-PILLAR-BUILD` | Full-width domain row + `<details>` per-op checklist & safety skips | Group checkbox, `これだけ実行`, Natural Balanced power + Game Mode + GPU/USB/Storage/Network tuning |
| `BP-COMPARE-STAGE` | Interactive pointer-captured split plane (`3` cols PC, `2` cols tablet, `1` col SP) | Before vs After subsystem state split comparison |
| `BP-COMPARE-TABLE` | Responsive table with `tabular-nums` | Measured before/after/delta rows |
| `BP-JOURNAL-LIST` | Full-width panel in Tab 3 | Active & historical `RollbackJournal` list with 1-click rollback + Windows Security non-interference guarantee + `<details>` JSON |
| `BP-FENCE-LIST` | 2-column grid on PC, 1-column on `<=1024px` | Active Protection Fences + Safe Non-Intervention reasons |
| `BP-FENCE-TEST` | Compact `<details>` verifier form in Tab 3 | Interactive 4-layer file protection fence path tester |
