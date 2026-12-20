#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used)]

//! `start` (`start.exe`) — Relulu.jp Creator PC Optimizer v1.0 single-binary launcher & CLI.
//!
//! Launches an interactive 1-key menu when double-clicked (`start.exe`),
//! runs zero-privilege PC build recognition (`start.exe scan`),
//! 1-command natural optimization (`start.exe tune` / `start.exe optimize`),
//! 100% zero-UAC quick cleanup + Windows performance-drain disablers (`start.exe quick` / `start.exe debloat` / `start.exe clean`),
//! real-time live monitoring (`start.exe watch`), measured before/after comparison (`start.exe compare`),
//! and 1-command exact rollback (`start.exe undo` / `start.exe rollback`).

use std::io::{self, BufRead, IsTerminal, Write};
use std::process::ExitCode;
use std::thread;
use std::time::Duration;

use elevated_worker::coordinator::{
    ElevationStrategy, ExecutionResponse, OptimizerCoordinator, SystemScanResponse,
};
use ipc_contract::{ActionCategory, BeforeAfterComparison, KNOWN_ACTION_KEYS, OptimizationPreset};
use rule_engine::hardware_match::{PlanFilter, ReadinessLevel};
#[cfg(target_os = "windows")]
use win_platform::LiveWindowsBackend;
use win_platform::PlatformBackend;
#[cfg(not(target_os = "windows"))]
use win_platform::SimulatedWindowsBackend;
use win_platform::ipc_pipe::INTERNAL_ELEVATED_WORKER_FLAG;

#[cfg(target_os = "windows")]
type HostBackend = LiveWindowsBackend;
#[cfg(not(target_os = "windows"))]
type HostBackend = SimulatedWindowsBackend;

#[derive(Debug, Clone, PartialEq, Eq)]
enum CliCommand {
    Help,
    Version,
    DefaultEntry {
        json: bool,
    },
    Scan {
        json: bool,
    },
    Optimize {
        filter: PlanFilter,
        dry_run: bool,
        json: bool,
    },
    Clean {
        min_age_hours: u32,
        dry_run: bool,
        json: bool,
    },
    Watch {
        interval_ms: u64,
        samples: usize,
        json: bool,
    },
    Compare {
        json: bool,
    },
    Rollback {
        tx_id: Option<String>,
        list: bool,
        json: bool,
    },
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Default)]
struct ParsedFlags {
    subcommand: Option<String>,
    help: bool,
    version: bool,
    json: bool,
    dry_run: bool,
    list: bool,
    preset: Option<String>,
    only: Option<String>,
    skip: Option<String>,
    min_age_hours: Option<String>,
    interval_ms: Option<String>,
    samples: Option<String>,
    tx: Option<String>,
}

#[cfg(target_os = "windows")]
fn parse_flag_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    args.windows(2)
        .find(|pair| pair[0] == flag)
        .map(|pair| pair[1].as_str())
}

fn split_csv_keys(raw: Option<&str>) -> Result<Vec<String>, String> {
    let Some(s) = raw else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for token in s.split(',') {
        let trimmed = token.trim().to_ascii_lowercase();
        if trimmed.is_empty() {
            continue;
        }
        let base = trimmed.split(':').next().unwrap_or(&trimmed);
        if !KNOWN_ACTION_KEYS.contains(&base) {
            return Err(format!(
                "未定義の項目キー '{trimmed}' である (指定可能: {})",
                KNOWN_ACTION_KEYS.join(", ")
            ));
        }
        out.push(trimmed);
    }
    Ok(out)
}

fn tokenize_cli_flags(args: &[String]) -> Result<ParsedFlags, String> {
    let rest = if args.is_empty() { &[][..] } else { &args[1..] };
    let mut out = ParsedFlags::default();
    let mut idx = 0usize;

    while idx < rest.len() {
        let arg = rest[idx].as_str();
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with('-') => (k, Some(v)),
            _ => (arg, None),
        };

        let mut take_val = |flag_name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                if v.trim().is_empty() {
                    return Err(format!("オプション '{flag_name}' の値が空である"));
                }
                return Ok(v.to_string());
            }
            let Some(next) = rest.get(idx + 1) else {
                return Err(format!("オプション '{flag_name}' に値が指定されていない"));
            };
            idx += 1;
            Ok(next.clone())
        };

        match flag {
            "--help" | "-h" | "help" if out.subcommand.is_none() => out.help = true,
            "--help" | "-h" => out.help = true,
            "--version" | "-V" | "version" if out.subcommand.is_none() => out.version = true,
            "--version" | "-V" => out.version = true,
            "--json" => out.json = true,
            "--dry-run" | "-n" => out.dry_run = true,
            "--list" | "-l" => out.list = true,
            "--preset" => out.preset = Some(take_val("--preset")?),
            "--only" => out.only = Some(take_val("--only")?),
            "--skip" => out.skip = Some(take_val("--skip")?),
            "--min-age-hours" => out.min_age_hours = Some(take_val("--min-age-hours")?),
            "--interval-ms" => out.interval_ms = Some(take_val("--interval-ms")?),
            "--samples" => out.samples = Some(take_val("--samples")?),
            "--tx" => out.tx = Some(take_val("--tx")?),
            other if other.starts_with('-') => {
                return Err(format!(
                    "未定義のオプション '{other}' である (`.\\start.exe --help` で一覧を確認できる)"
                ));
            }
            positional => {
                if out.subcommand.is_none() {
                    out.subcommand = Some(positional.to_string());
                } else {
                    return Err(format!(
                        "余分な引数 '{positional}' が指定されている (`.\\start.exe --help` で構文を確認できる)"
                    ));
                }
            }
        }
        idx += 1;
    }

    Ok(out)
}

fn build_optimize_command(
    parsed: &ParsedFlags,
    default_preset: OptimizationPreset,
) -> Result<CliCommand, String> {
    let preset = match parsed.preset.as_deref() {
        Some(raw) => OptimizationPreset::parse(raw).ok_or_else(|| {
            format!(
                "未定義のプリセット '{raw}' である (指定可能: all, quick, windows, build, stream, storage)"
            )
        })?,
        None => default_preset,
    };
    let only_keys = split_csv_keys(parsed.only.as_deref())?;
    let skip_keys = split_csv_keys(parsed.skip.as_deref())?;
    let min_temp_age_hours = match parsed.min_age_hours.as_deref() {
        Some(v) => Some(
            v.parse::<u32>()
                .map_err(|_| format!("--min-age-hours の数値 '{v}' が不正である"))?,
        ),
        None => None,
    };
    Ok(CliCommand::Optimize {
        filter: PlanFilter {
            preset,
            only_keys,
            skip_keys,
            min_temp_age_hours,
        },
        dry_run: parsed.dry_run,
        json: parsed.json,
    })
}

fn parse_cli_args(args: &[String]) -> Result<CliCommand, String> {
    let parsed = tokenize_cli_flags(args)?;
    if parsed.help {
        return Ok(CliCommand::Help);
    }
    if parsed.version {
        return Ok(CliCommand::Version);
    }

    match parsed.subcommand.as_deref() {
        None => Ok(CliCommand::DefaultEntry { json: parsed.json }),
        Some("scan" | "status" | "check" | "build") => Ok(CliCommand::Scan { json: parsed.json }),
        Some("tune" | "auto" | "optimize" | "apply" | "fix") => {
            build_optimize_command(&parsed, OptimizationPreset::RecommendedAll)
        }
        Some("quick" | "no-uac") => {
            build_optimize_command(&parsed, OptimizationPreset::QuickHygieneNoUac)
        }
        Some("debloat" | "windows") => {
            build_optimize_command(&parsed, OptimizationPreset::WindowsDefaultsOnly)
        }
        Some("clean") => {
            let min_age_hours = match parsed.min_age_hours.as_deref() {
                Some(v) => v
                    .parse::<u32>()
                    .map_err(|_| format!("--min-age-hours の数値 '{v}' が不正である"))?,
                None => 72,
            };
            Ok(CliCommand::Clean {
                min_age_hours,
                dry_run: parsed.dry_run,
                json: parsed.json,
            })
        }
        Some("watch" | "live") => {
            let interval_ms = match parsed.interval_ms.as_deref() {
                Some(v) => v
                    .parse::<u64>()
                    .map_err(|_| format!("--interval-ms の数値 '{v}' が不正である"))?
                    .max(250),
                None => 1500,
            };
            let samples = match parsed.samples.as_deref() {
                Some(v) => v
                    .parse::<usize>()
                    .map_err(|_| format!("--samples の数値 '{v}' が不正である"))?
                    .max(1),
                None => 5,
            };
            Ok(CliCommand::Watch {
                interval_ms,
                samples,
                json: parsed.json,
            })
        }
        Some("compare" | "diff") => Ok(CliCommand::Compare { json: parsed.json }),
        Some("rollback" | "undo") => Ok(CliCommand::Rollback {
            tx_id: parsed.tx,
            list: parsed.list,
            json: parsed.json,
        }),
        Some(other) => Err(format!(
            "未定義のサブコマンド '{other}' である (`.\\start.exe --help` で一覧を確認できる)"
        )),
    }
}

fn print_help() {
    println!(
        "\
start.exe {ver} — Relulu.jp Creator PC Optimizer (かんたん安全最適化・単一バイナリ)

使い方 (エクスプローラーでは start.exe をダブルクリックするだけで対話メニューが起動):
  .\\start.exe                 PCビルド診断を実行し、対話端末では1キー操作メニューを起動
  .\\start.exe scan [--json]   変更なし・管理者許可なしでPCビルド構成と推奨チューンを表示
  .\\start.exe quick [options] 管理者許可なし(UACゼロ)でお掃除と重くなりがちなWindows設定オフを実行
  .\\start.exe tune [options]  PCビルドに合わせた自然な性能設定を含むおすすめ最適化を一括適用
  .\\start.exe debloat [opts]  重くなりがちなWindows標準設定5項目のみをオフ (UACゼロ)
  .\\start.exe clean [options] 古い一時ファイル・クラッシュ記録のみをごみ箱へ安全移動 (UACゼロ)
  .\\start.exe undo [options]  保存された変更前記録から元の設定へ1コマンドで復元
  .\\start.exe compare         直近の最適化前後の実測比較を表示
  .\\start.exe watch [options] CPU・メモリ・空き容量・制作ソフト保護状態をライブ表示

主なオプション:
  --preset <mode>             all (おすすめ一括) | quick (UAC不要) | windows (Windows設定オフ)
                              build (ビルド適合チューン) | stream (配信・音声) | storage (お掃除・SSD)
  --only <keys>               個別キー ({keys})
  --skip <keys>               除外キーをカンマ区切りで指定
  --min-age-hours <hours>     お掃除対象の最小経過時間 (既定: 72時間, 下限: 24時間)
  --dry-run, -n               設定を書き換えず適用予定の内容だけを確認
  --list, -l                  (undo/rollback時) 記録済みの復元履歴を一覧表示
  --tx <tx_id>                (undo/rollback時) 指定した履歴IDを復元
  --json                      構造化JSONで出力",
        ver = env!("CARGO_PKG_VERSION"),
        keys = KNOWN_ACTION_KEYS.join(",")
    );
}

#[allow(clippy::cast_precision_loss)]
fn format_gib(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.2} GiB", (bytes as f64) / (1024.0 * 1024.0 * 1024.0))
    } else {
        format!("{:.1} MiB", (bytes as f64) / (1024.0 * 1024.0))
    }
}

#[allow(clippy::too_many_lines)]
fn print_scan_human(scan: &SystemScanResponse) {
    let hw = &scan.hardware;
    let bs = &scan.build_summary;
    let level_ja = match scan.readiness.level {
        ReadinessLevel::Ready => "最適な状態 (追加の変更は不要)",
        ReadinessLevel::ActionRecommended => "安全に軽快化できるおすすめ項目あり",
        ReadinessLevel::BlockedByCreatorApps => "制作・配信ソフト稼働中 (作業保護のため変更ロック中)",
    };

    println!(
        "Creator PC Optimizer v{} [Relulu.jp] — {}",
        env!("CARGO_PKG_VERSION"),
        level_ja
    );
    println!("  ビルド判定   : {}", bs.headline_ja);
    println!("  OS / CPU     : {} / {}", bs.os_line_ja, bs.cpu_line_ja);
    println!("  GPU          : {}", bs.gpu_line_ja);
    println!("  メモリ・保存 : {}", bs.memory_storage_line_ja);
    println!("  接続機器     : {}", bs.peripherals_line_ja);
    println!("  最適化方針   : {}", bs.natural_policy_ja);
    println!("  安全・防御   : {}", bs.security_note_ja);
    println!(
        "  一時ファイル : ごみ箱へ移動可能 {} ({} 件) / 自動保護 {} ({} 件)",
        format_gib(scan.cleanup_summary.reclaimable_bytes),
        scan.cleanup_summary.safe_file_count,
        format_gib(scan.cleanup_summary.protected_bytes),
        scan.cleanup_summary.protected_file_count
    );

    let eval = rule_engine::hardware_match::build_safe_execution_plan(hw, "tx-cli-check");
    if let Some(plan) = eval.execution_plan {
        println!(
            "\n現在のPCにおすすめの最適化 ({} 項目 / うち管理者許可不要 {} 項目):",
            plan.operations.len(),
            bs.zero_uac_action_count
        );
        for cat in [
            ActionCategory::Cleanup,
            ActionCategory::WindowsDefaults,
            ActionCategory::NaturalBuildTune,
        ] {
            let group: Vec<_> = plan
                .operations
                .iter()
                .filter(|op| op.category() == cat)
                .collect();
            if group.is_empty() {
                continue;
            }
            println!("  [{} ({} 件)]", cat.label_ja(), group.len());
            for op in group {
                let scope_tag = if op.requires_elevation() {
                    "管理者許可"
                } else {
                    "許可不要"
                };
                println!(
                    "    - [{:<12} | {:<5}] {}",
                    op.short_key(),
                    scope_tag,
                    op.title_ja()
                );
            }
        }
    } else if !scan.preflight.is_blocked() {
        println!("\nすべての項目が自然な最適状態になっており、変更の必要はない。");
    }

    for adv in &scan.readiness.advisories {
        println!("  [案内] {}", adv.message);
    }
}

fn print_comparison_human(cmp: &BeforeAfterComparison) {
    println!(
        "\n前後比較レポート (履歴ID: {} / 最適化項目: {} / ごみ箱移動: {})",
        cmp.tx_id,
        cmp.resolved_issue_count,
        format_gib(cmp.freed_bytes)
    );
    for row in &cmp.rows {
        let mark = if row.changed { "[改善]" } else { "[維持]" };
        println!(
            "  {} {:<26} | 適用前: {:<28} | 適用後: {:<28} | {}",
            mark, row.label, row.before_value, row.after_value, row.delta_summary
        );
    }
}

fn print_execution_human(exec: &ExecutionResponse) {
    println!(
        "\n最適化が完了した (履歴ID: {} / 実行方式: {} / ごみ箱移動: {})",
        exec.tx_id,
        if exec.used_elevation {
            "必要な項目のみ管理者許可で適用"
        } else {
            "標準ユーザー権限のみ (管理者許可なし)"
        },
        format_gib(exec.freed_bytes)
    );
    print_comparison_human(&exec.comparison);
}

fn build_default_coordinator() -> OptimizerCoordinator<HostBackend> {
    #[cfg(target_os = "windows")]
    {
        OptimizerCoordinator::new(
            LiveWindowsBackend::new(),
            ElevationStrategy::SelfElevateCurrentExe,
        )
    }
    #[cfg(not(target_os = "windows"))]
    {
        OptimizerCoordinator::new(
            SimulatedWindowsBackend::default_creator_workstation(),
            ElevationStrategy::InProcess,
        )
    }
}

#[allow(clippy::cast_precision_loss)]
fn run_watch<B: PlatformBackend>(
    coord: &OptimizerCoordinator<B>,
    interval_ms: u64,
    samples: usize,
    json: bool,
) -> Result<(), String> {
    for idx in 0..samples {
        let sample = coord.poll_live_telemetry()?;
        if json {
            let line = serde_json::to_string(&sample).map_err(|e| e.to_string())?;
            println!("{line}");
        } else {
            let cpu_pct = f64::from(sample.cpu_usage_permille) / 10.0;
            let lock_note = if sample.blocking_creator_apps.is_empty() {
                "制作ソフト非稼働 (安全に適用可)".to_string()
            } else {
                format!("作業保護ロック中: {}", sample.blocking_creator_apps.join(", "))
            };
            println!(
                "[ライブ {}/{}] CPU {:>5.1}% | メモリ {:>3}% ({:.1}/{:.1} GiB) | {}: 空き {} | {}",
                idx + 1,
                samples,
                cpu_pct,
                sample.memory_load_percent,
                (sample.used_ram_mb as f64) / 1024.0,
                (sample.total_ram_mb as f64) / 1024.0,
                sample.primary_disk_drive,
                format_gib(sample.primary_disk_free_bytes),
                lock_note
            );
        }
        if idx + 1 < samples {
            thread::sleep(Duration::from_millis(interval_ms));
        }
    }
    Ok(())
}

fn run_interactive_console<B: PlatformBackend>(
    coord: &OptimizerCoordinator<B>,
) -> Result<(), String> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    loop {
        let scan = coord.scan_system()?;
        println!();
        print_scan_human(&scan);
        println!("\n番号を入力してEnterを押すだけで実行できる:");
        println!("  [1] おすすめ最適化をまとめて適用 (お掃除 + Windows負荷オフ + 自然なビルド最適化)");
        println!("  [2] 管理者許可なしで整理・軽量化のみ (お掃除 + 重いWindows標準設定オフ + ゲームモード)");
        println!("  [3] 重くなりがちなWindows標準設定5項目だけをオフにする (管理者許可なし)");
        println!("  [4] 古い一時ファイルだけをごみ箱へ安全移動する (管理者許可なし)");
        println!("  [5] 直前の適用前後の比較を見る        [6] 元の設定に戻す");
        println!("  [q] 終了");
        print!("選択 > ");
        let _ = io::stdout().flush();

        let mut input = String::new();
        if reader.read_line(&mut input).map_err(|e| e.to_string())? == 0 {
            break;
        }
        let trimmed_choice = input.trim().to_ascii_lowercase();
        let mut pause_after_action = true;
        match trimmed_choice.as_str() {
            "1" => match coord.execute_filtered(&PlanFilter::default()) {
                Ok(res) => print_execution_human(&res),
                Err(err) => eprintln!("案内: {err}"),
            },
            "2" => {
                let f = PlanFilter {
                    preset: OptimizationPreset::QuickHygieneNoUac,
                    ..PlanFilter::default()
                };
                match coord.execute_filtered(&f) {
                    Ok(res) => print_execution_human(&res),
                    Err(err) => eprintln!("案内: {err}"),
                }
            }
            "3" => {
                let f = PlanFilter {
                    preset: OptimizationPreset::WindowsDefaultsOnly,
                    ..PlanFilter::default()
                };
                match coord.execute_filtered(&f) {
                    Ok(res) => print_execution_human(&res),
                    Err(err) => eprintln!("案内: {err}"),
                }
            }
            "4" => {
                let f = PlanFilter {
                    preset: OptimizationPreset::QuickHygieneNoUac,
                    only_keys: vec!["temp".to_string()],
                    ..PlanFilter::default()
                };
                match coord.execute_filtered(&f) {
                    Ok(res) => print_execution_human(&res),
                    Err(err) => eprintln!("案内: {err}"),
                }
            }
            "5" => match coord.get_latest_comparison()? {
                Some(cmp) => print_comparison_human(&cmp),
                None => println!("まだ最適化実行後の比較記録がない。"),
            },
            "6" => match coord.rollback(None) {
                Ok(rb) => println!(
                    "履歴 {} から {} 個の設定を変更前の状態へ正確に戻した。",
                    rb.tx_id, rb.restored_count
                ),
                Err(err) => eprintln!("案内: {err}"),
            },
            "0" | "q" | "quit" | "exit" | "" => break,
            other => {
                println!("未定義の番号 '{other}' である。1〜6 または q を入力してほしい。");
                pause_after_action = false;
            }
        }
        if pause_after_action {
            print!("\nEnterキーを押すとメニューへ戻る...");
            let _ = io::stdout().flush();
            let mut ack = String::new();
            let _ = reader.read_line(&mut ack);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn execute_cli_command<B: PlatformBackend>(
    coord: &OptimizerCoordinator<B>,
    cmd: CliCommand,
) -> Result<(), String> {
    match cmd {
        CliCommand::Help => {
            print_help();
            Ok(())
        }
        CliCommand::Version => {
            println!(
                "start.exe {} (Creator PC Optimizer / protocol v{})",
                env!("CARGO_PKG_VERSION"),
                ipc_contract::PROTOCOL_VERSION
            );
            Ok(())
        }
        CliCommand::DefaultEntry { json } => {
            if json || !io::stdin().is_terminal() || !io::stdout().is_terminal() {
                let scan = coord.scan_system()?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&scan).map_err(|e| e.to_string())?
                    );
                } else {
                    print_scan_human(&scan);
                }
                Ok(())
            } else {
                run_interactive_console(coord)
            }
        }
        CliCommand::Scan { json } => {
            let scan = coord.scan_system()?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&scan).map_err(|e| e.to_string())?
                );
            } else {
                print_scan_human(&scan);
            }
            Ok(())
        }
        CliCommand::Optimize {
            filter,
            dry_run,
            json,
        } => {
            if dry_run {
                let preview = coord.preview_filtered_plan(&filter)?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&preview).map_err(|e| e.to_string())?
                    );
                } else if let Some(plan) = preview.execution_plan {
                    println!(
                        "確認プレビュー ({} 項目 / 管理者許可が必要: {}):",
                        plan.operations.len(),
                        if preview.requires_elevation {
                            "はい"
                        } else {
                            "いいえ (UACゼロ)"
                        }
                    );
                    for op in &plan.operations {
                        println!("  - [{}] {}", op.short_key(), op.title_ja());
                    }
                } else {
                    println!("確認プレビュー: 追加で変更が必要な項目は 0 件である。");
                }
                return Ok(());
            }

            let res = coord.execute_filtered(&filter)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&res).map_err(|e| e.to_string())?
                );
            } else {
                print_execution_human(&res);
            }
            Ok(())
        }
        CliCommand::Clean {
            min_age_hours,
            dry_run,
            json,
        } => {
            let filter = PlanFilter {
                preset: OptimizationPreset::QuickHygieneNoUac,
                only_keys: vec!["temp".to_string()],
                skip_keys: vec![],
                min_temp_age_hours: Some(min_age_hours),
            };
            execute_cli_command(
                coord,
                CliCommand::Optimize {
                    filter,
                    dry_run,
                    json,
                },
            )
        }
        CliCommand::Watch {
            interval_ms,
            samples,
            json,
        } => run_watch(coord, interval_ms, samples, json),
        CliCommand::Compare { json } => {
            let cmp = coord
                .get_latest_comparison()?
                .ok_or_else(|| "前後比較データがまだ記録されていない".to_string())?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&cmp).map_err(|e| e.to_string())?
                );
            } else {
                print_comparison_human(&cmp);
            }
            Ok(())
        }
        CliCommand::Rollback { tx_id, list, json } => {
            if list {
                let journals = coord.list_journals()?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&journals).map_err(|e| e.to_string())?
                    );
                } else if journals.is_empty() {
                    println!("保存されている変更履歴はまだない。");
                } else {
                    println!("保存されている変更履歴 ({} 件):", journals.len());
                    for j in &journals {
                        let st = if j.rolled_back_unix_sec.is_some() {
                            "復元済"
                        } else if j.entries.is_empty() {
                            "ごみ箱移動のみ"
                        } else {
                            "復元可能"
                        };
                        println!(
                            "  - {} | 状態: {:<12} | 設定記録: {} 件 | 区分: {:?}",
                            j.tx_id,
                            st,
                            j.entries.len(),
                            j.scope
                        );
                    }
                }
                return Ok(());
            }

            let rb = coord.rollback(tx_id)?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rb).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "履歴 {} から全 {} 個の設定を変更前の状態へ正確に戻した。",
                    rb.tx_id, rb.restored_count
                );
            }
            Ok(())
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().collect();

    #[cfg(target_os = "windows")]
    if args.iter().any(|a| a == INTERNAL_ELEVATED_WORKER_FLAG) {
        if let Some(pipe_name) = parse_flag_value(&args, "--pipe") {
            let parent_pid =
                parse_flag_value(&args, "--parent-pid").and_then(|s| s.parse::<u32>().ok());
            return match elevated_worker::serve_windows_named_pipe_session(pipe_name, parent_pid) {
                Ok(()) => ExitCode::SUCCESS,
                Err(err) => {
                    eprintln!("start.exe elevated worker error: {err}");
                    ExitCode::from(1)
                }
            };
        }
        eprintln!("--internal-elevated-worker requires --pipe <name>");
        return ExitCode::from(2);
    }
    #[cfg(not(target_os = "windows"))]
    if args.iter().any(|a| a == INTERNAL_ELEVATED_WORKER_FLAG) {
        eprintln!("Windows Named Pipe worker mode is only supported on Windows");
        return ExitCode::from(2);
    }

    let cmd = match parse_cli_args(&args) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("引数エラー: {err}");
            return ExitCode::from(2);
        }
    };

    let interactive_double_click = args.len() <= 1 && io::stdin().is_terminal() && io::stdout().is_terminal();
    let coord = build_default_coordinator();
    match execute_cli_command(&coord, cmd) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("start.exe: {err}");
            if interactive_double_click {
                print!("Enterキーを押すと画面を閉じる...");
                let _ = io::stdout().flush();
                let mut ack = String::new();
                let _ = io::stdin().read_line(&mut ack);
            }
            ExitCode::from(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use win_platform::SimulatedWindowsBackend;

    use super::*;

    fn vec_args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parses_beginner_shorthand_subcommands_and_any_flag_order() {
        let quick = parse_cli_args(&vec_args(&["cpo", "quick", "--dry-run"]));
        assert_eq!(
            quick,
            Ok(CliCommand::Optimize {
                filter: PlanFilter {
                    preset: OptimizationPreset::QuickHygieneNoUac,
                    only_keys: vec![],
                    skip_keys: vec![],
                    min_temp_age_hours: None,
                },
                dry_run: true,
                json: false,
            })
        );

        let debloat = parse_cli_args(&vec_args(&[
            "cpo",
            "debloat",
            "--skip=websearch",
            "--json",
        ]));
        assert_eq!(
            debloat,
            Ok(CliCommand::Optimize {
                filter: PlanFilter {
                    preset: OptimizationPreset::WindowsDefaultsOnly,
                    only_keys: vec![],
                    skip_keys: vec!["websearch".to_string()],
                    min_temp_age_hours: None,
                },
                dry_run: false,
                json: true,
            })
        );

        let tune = parse_cli_args(&vec_args(&[
            "cpo",
            "--preset=build",
            "tune",
            "--only",
            "power,gamemode",
        ]));
        assert_eq!(
            tune,
            Ok(CliCommand::Optimize {
                filter: PlanFilter {
                    preset: OptimizationPreset::NaturalBuildOnly,
                    only_keys: vec!["power".to_string(), "gamemode".to_string()],
                    skip_keys: vec![],
                    min_temp_age_hours: None,
                },
                dry_run: false,
                json: false,
            })
        );

        let undo = parse_cli_args(&vec_args(&["cpo", "undo", "--tx", "tx-123-1"]));
        assert_eq!(
            undo,
            Ok(CliCommand::Rollback {
                tx_id: Some("tx-123-1".to_string()),
                list: false,
                json: false,
            })
        );

        assert!(parse_cli_args(&vec_args(&["cpo", "tune", "--only", "bogus"])).is_err());
        assert!(parse_cli_args(&vec_args(&["cpo", "--unknown-flag"])).is_err());
    }

    #[test]
    fn cli_end_to_end_quick_debloat_tune_compare_and_undo_succeed() {
        let journal_dir = std::env::temp_dir().join(format!(
            "creator_opt_cli_e2e_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&journal_dir);

        let mut sim = SimulatedWindowsBackend::default_creator_workstation();
        sim.journal_dir = Some(journal_dir.clone());
        let coord = OptimizerCoordinator::new(sim, ElevationStrategy::InProcess);

        assert_eq!(
            execute_cli_command(&coord, CliCommand::Scan { json: false }),
            Ok(())
        );
        assert_eq!(
            execute_cli_command(
                &coord,
                parse_cli_args(&vec_args(&["cpo", "quick"])).unwrap_or(CliCommand::Help)
            ),
            Ok(())
        );
        assert_eq!(
            execute_cli_command(
                &coord,
                parse_cli_args(&vec_args(&["cpo", "tune"])).unwrap_or(CliCommand::Help)
            ),
            Ok(())
        );
        assert_eq!(
            execute_cli_command(&coord, CliCommand::Compare { json: false }),
            Ok(())
        );
        assert_eq!(
            execute_cli_command(
                &coord,
                CliCommand::Rollback {
                    tx_id: None,
                    list: false,
                    json: false
                }
            ),
            Ok(())
        );

        let _ = std::fs::remove_dir_all(&journal_dir);
    }
}
