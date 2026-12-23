/* Laminar v1.0 — Frontend Controller & Deterministic Browser Simulator
   Zero inline `style="..."` mutations (100% strict CSP `style-src 'self'`),
   Zero decorative arrows, zero zero-padded counters, plain beginner-safe Japanese. */
(function () {
  "use strict";

  const NATURAL_BALANCED_GUID = "381b4222-f694-41f0-9685-ff5bb260df2e";
  const HIGH_PERF_GUID = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c";
  const SAVER_GUID = "a1841308-3541-4fab-bc81-f71556f20b4a";

  const PROTECTED_EXTENSIONS = [
    "clip", "lip", "cmc", "psd", "psb", "ai", "prproj", "aep", "blend", "blend1",
    "kra", "sai2", "live2d", "cmo3", "can3", "als", "cpr", "rpp", "flp",
    "wav", "flac", "icc", "icm"
  ];
  const PROTECTED_PATH_SEGMENTS = [
    "obs-studio", "celsys", "celsysuserdata", "adobe", "blender foundation",
    "live2d", "vst3", "steinberg", "vtube studio", "elgato", "vb-audio",
    "wacom", "cookies", "local storage", "indexeddb"
  ];
  const PROTECTED_SYSTEM_SEGMENTS = [
    "system32", "syswow64", "program files", "program files (x86)", "winsxs"
  ];

  const tauriInvoke =
    window.__TAURI__ &&
    window.__TAURI__.core &&
    typeof window.__TAURI__.core.invoke === "function"
      ? window.__TAURI__.core.invoke
      : null;

  /* ==================== DETERMINISTIC STANDALONE SIMULATOR ==================== */
  function createSimProfiles() {
    return {
      x3d_creator: {
        os_caption: "Windows 11 26H2 (Build 26300)",
        cpu_model: "AMD Ryzen 9 7950X3D 16-Core Processor",
        cpu_logical_cores: 32,
        cpu_topology: "AmdMultiCcdX3d",
        gpu: {
          name: "NVIDIA GeForce RTX 4060",
          vram_mb: 8192,
          supports_hags: true,
          hags_already_enabled: false
        },
        disks: [
          { drive_letter: "C", kind: "NvmeSsd", trim_disabled: true, total_bytes: 2000000000000, free_bytes: 842000000000 },
          { drive_letter: "D", kind: "SpinningHdd", trim_disabled: false, total_bytes: 4000000000000, free_bytes: 2610000000000 }
        ],
        on_battery: false,
        has_battery: false,
        running_processes: ["explorer.exe", "discord.exe"],
        usb_audio_hub_ids: ["USB\\VID_056A&PID_0357\\5&1A2B3C4D&0&2"],
        has_asio_or_usb_audio: true,
        has_wacom_or_pen_tablet: true,
        has_custom_icc_profile: true,
        obs_installed: true,
        game_dvr_background_capture_enabled: true,
        background_uwp_apps_enabled: true,
        desktop_transparency_enabled: true,
        windows_tips_enabled: true,
        start_menu_web_search_enabled: true,
        game_mode_enabled: false,
        tcp_autotuning_level: "disabled",
        mmcss_network_throttling_index: 4294967295,
        active_power_scheme_guid: SAVER_GUID,
        active_pcie_lspm_ac: 2,
        active_hdd_spindown_ac_seconds: 300,
        total_ram_mb: 65536,
        available_ram_mb: 44032,
        temp_files: [
          { path: "C:\\Users\\Creator\\AppData\\Local\\Temp\\old_installer_unpack.tmp", age_hours: 128, size_bytes: 314572800, is_locked: false, recycled: false },
          { path: "C:\\Users\\Creator\\AppData\\Local\\CrashDumps\\legacy_helper.exe.4120.dmp", age_hours: 96, size_bytes: 146800640, is_locked: false, recycled: false },
          { path: "C:\\Users\\Creator\\AppData\\Local\\Temp\\recent_cache_30h.tmp", age_hours: 30, size_bytes: 52428800, is_locked: false, recycled: false },
          { path: "C:\\Users\\Creator\\AppData\\Local\\Temp\\vtuber_rig_autosave.cmo3", age_hours: 180, size_bytes: 88080384, is_locked: false, recycled: false },
          { path: "C:\\Users\\Creator\\AppData\\Local\\Temp\\active_render_pipe.tmp", age_hours: 140, size_bytes: 16777216, is_locked: true, recycled: false }
        ]
      },
      desktop_highperf_fix: {
        os_caption: "Windows 11 26H2 (Build 26300)",
        cpu_model: "Intel(R) Core(TM) i7-11700 @ 2.50GHz",
        cpu_logical_cores: 16,
        cpu_topology: "HomogeneousDesktop",
        gpu: {
          name: "NVIDIA GeForce RTX 3070",
          vram_mb: 8192,
          supports_hags: true,
          hags_already_enabled: false
        },
        disks: [
          { drive_letter: "C", kind: "NvmeSsd", trim_disabled: false, total_bytes: 1000000000000, free_bytes: 690000000000 }
        ],
        on_battery: false,
        has_battery: false,
        running_processes: ["explorer.exe"],
        usb_audio_hub_ids: [],
        has_asio_or_usb_audio: false,
        has_wacom_or_pen_tablet: false,
        has_custom_icc_profile: false,
        obs_installed: false,
        game_dvr_background_capture_enabled: true,
        background_uwp_apps_enabled: true,
        desktop_transparency_enabled: true,
        windows_tips_enabled: true,
        start_menu_web_search_enabled: true,
        game_mode_enabled: false,
        tcp_autotuning_level: "normal",
        mmcss_network_throttling_index: null,
        memory_disable_paging_executive_enabled: true,
        memory_large_system_cache_enabled: false,
        memory_clear_pagefile_at_shutdown_enabled: true,
        power_throttling_off_enabled: true,
        gpu_tdr_level: 0,
        fso_globally_disabled: true,
        active_power_scheme_guid: HIGH_PERF_GUID,
        active_pcie_lspm_ac: 1,
        active_hdd_spindown_ac_seconds: null,
        total_ram_mb: 32768,
        available_ram_mb: 23800,
        temp_files: [
          { path: "C:\\Users\\Owner\\AppData\\Local\\Temp\\setup_bundle_old.tmp", age_hours: 160, size_bytes: 209715200, is_locked: false, recycled: false },
          { path: "C:\\Users\\Owner\\AppData\\Local\\Temp\\illustration_backup.clip", age_hours: 200, size_bytes: 67108864, is_locked: false, recycled: false }
        ]
      },
      intel_high_vram: {
        os_caption: "Windows 11 26H2 (Build 26300)",
        cpu_model: "Intel Core i7-14700K",
        cpu_logical_cores: 28,
        cpu_topology: "IntelHybridPe",
        gpu: {
          name: "NVIDIA GeForce RTX 4080 SUPER",
          vram_mb: 16384,
          supports_hags: true,
          hags_already_enabled: false
        },
        disks: [
          { drive_letter: "C", kind: "NvmeSsd", trim_disabled: false, total_bytes: 2000000000000, free_bytes: 1280000000000 }
        ],
        on_battery: false,
        has_battery: false,
        running_processes: ["explorer.exe"],
        usb_audio_hub_ids: ["USB\\VID_0499&PID_172F\\6&289AB10&0&3"],
        has_asio_or_usb_audio: true,
        has_wacom_or_pen_tablet: false,
        has_custom_icc_profile: true,
        obs_installed: true,
        game_dvr_background_capture_enabled: true,
        background_uwp_apps_enabled: true,
        desktop_transparency_enabled: false,
        windows_tips_enabled: true,
        start_menu_web_search_enabled: true,
        game_mode_enabled: true,
        tcp_autotuning_level: "normal",
        mmcss_network_throttling_index: null,
        active_power_scheme_guid: NATURAL_BALANCED_GUID,
        active_pcie_lspm_ac: 1,
        active_hdd_spindown_ac_seconds: null,
        total_ram_mb: 65536,
        available_ram_mb: 49200,
        temp_files: [
          { path: "C:\\Users\\Studio\\AppData\\Local\\Temp\\shader_old_pack.tmp", age_hours: 90, size_bytes: 125829120, is_locked: false, recycled: false }
        ]
      },
      laptop_battery: {
        os_caption: "Windows 11 26H2 (Build 26300)",
        cpu_model: "Intel Core Ultra 7 155H",
        cpu_logical_cores: 22,
        cpu_topology: "IntelHybridPe",
        gpu: {
          name: "NVIDIA GeForce RTX 4060 Laptop GPU",
          vram_mb: 8192,
          supports_hags: true,
          hags_already_enabled: false
        },
        disks: [
          { drive_letter: "C", kind: "NvmeSsd", trim_disabled: false, total_bytes: 1000000000000, free_bytes: 540000000000 }
        ],
        on_battery: true,
        has_battery: true,
        running_processes: ["explorer.exe"],
        usb_audio_hub_ids: [],
        has_asio_or_usb_audio: false,
        has_wacom_or_pen_tablet: true,
        has_custom_icc_profile: false,
        obs_installed: false,
        game_dvr_background_capture_enabled: true,
        background_uwp_apps_enabled: true,
        desktop_transparency_enabled: true,
        windows_tips_enabled: true,
        start_menu_web_search_enabled: true,
        game_mode_enabled: false,
        tcp_autotuning_level: "normal",
        mmcss_network_throttling_index: null,
        active_power_scheme_guid: NATURAL_BALANCED_GUID,
        active_pcie_lspm_ac: null,
        active_hdd_spindown_ac_seconds: null,
        total_ram_mb: 32768,
        available_ram_mb: 21500,
        temp_files: [
          { path: "C:\\Users\\Mobile\\AppData\\Local\\Temp\\old_browser_installer.tmp", age_hours: 100, size_bytes: 94371840, is_locked: false, recycled: false }
        ]
      },
      creator_busy: {
        os_caption: "Windows 11 26H2 (Build 26300)",
        cpu_model: "AMD Ryzen 9 7950X3D 16-Core Processor",
        cpu_logical_cores: 32,
        cpu_topology: "AmdMultiCcdX3d",
        gpu: {
          name: "NVIDIA GeForce RTX 4070 SUPER",
          vram_mb: 12288,
          supports_hags: true,
          hags_already_enabled: false
        },
        disks: [
          { drive_letter: "C", kind: "NvmeSsd", trim_disabled: false, total_bytes: 2000000000000, free_bytes: 910000000000 }
        ],
        on_battery: false,
        has_battery: false,
        running_processes: ["explorer.exe", "CLIPStudioPaint.exe", "obs64.exe"],
        usb_audio_hub_ids: [],
        has_asio_or_usb_audio: true,
        has_wacom_or_pen_tablet: true,
        has_custom_icc_profile: true,
        obs_installed: true,
        game_dvr_background_capture_enabled: true,
        background_uwp_apps_enabled: true,
        desktop_transparency_enabled: true,
        windows_tips_enabled: false,
        start_menu_web_search_enabled: false,
        game_mode_enabled: true,
        tcp_autotuning_level: "normal",
        mmcss_network_throttling_index: null,
        memory_disable_paging_executive_enabled: true,
        memory_large_system_cache_enabled: false,
        memory_clear_pagefile_at_shutdown_enabled: true,
        power_throttling_off_enabled: true,
        gpu_tdr_level: 0,
        fso_globally_disabled: true,
        active_power_scheme_guid: HIGH_PERF_GUID,
        active_pcie_lspm_ac: 1,
        active_hdd_spindown_ac_seconds: null,
        total_ram_mb: 65536,
        available_ram_mb: 34800,
        temp_files: []
      }
    };
  }

  function classifyFileFence(path, ageHours, minAgeHours, isLocked) {
    if (isLocked) {
      return { safe: false, rule: "使用中ロック保護 (開いているファイルを維持)" };
    }
    const trimmed = String(path || "").trim();
    if (!trimmed) {
      return { safe: false, rule: "経路安全保護 (空パス)" };
    }
    const segments = trimmed
      .replace(/\\/g, "/")
      .toLowerCase()
      .split("/")
      .map(function (s) { return s.trim(); })
      .filter(function (s) { return s.length > 0; });
    if (segments.length === 0) {
      return { safe: false, rule: "経路安全保護 (空パス)" };
    }

    for (let i = 0; i < segments.length; i += 1) {
      const seg = segments[i];
      if (seg === "..") {
        return { safe: false, rule: "経路安全保護 (上位参照を拒否)" };
      }
      if (PROTECTED_SYSTEM_SEGMENTS.includes(seg)) {
        return { safe: false, rule: "Windowsシステム領域保護 (" + seg + ")" };
      }
      for (let j = 0; j < PROTECTED_PATH_SEGMENTS.length; j += 1) {
        if (seg === PROTECTED_PATH_SEGMENTS[j] || seg.includes(PROTECTED_PATH_SEGMENTS[j])) {
          return { safe: false, rule: "制作アプリ・ログイン領域保護 (" + PROTECTED_PATH_SEGMENTS[j] + ")" };
        }
      }
    }

    const filename = segments[segments.length - 1];
    const parts = filename.split(".");
    if (parts.length < 2 || !parts[0]) {
      return { safe: false, rule: "拡張子なし安全保護" };
    }
    for (let i = 1; i < parts.length; i += 1) {
      if (PROTECTED_EXTENSIONS.includes(parts[i])) {
        return { safe: false, rule: "制作プロジェクト拡張子保護 (." + parts[i] + ")" };
      }
    }

    const effectiveMinAge = Math.max(24, Number(minAgeHours || 72));
    if (Number(minAgeHours || 0) < 24 || Number(ageHours || 0) < effectiveMinAge) {
      return { safe: false, rule: "経過時間保護 (" + effectiveMinAge + "時間未満の新しいファイルを維持)" };
    }
    return { safe: true, rule: "ごみ箱へ安全移動可能 (エクスプローラーから復元可)" };
  }

  function formatBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1024 * 1024 * 1024) {
      return (n / (1024 * 1024 * 1024)).toFixed(2) + " GiB";
    }
    return (n / (1024 * 1024)).toFixed(1) + " MiB";
  }

  const simStore = {
    profiles: createSimProfiles(),
    activeKey: "x3d_creator",
    txSeq: 1,
    journals: [],
    lastComparison: null,
    cpuTick: 0
  };

  function simCurrentHw() {
    return simStore.profiles[simStore.activeKey];
  }

  function simScanCleanup(hw, minAgeHours) {
    let reclaimableBytes = 0;
    let protectedBytes = 0;
    let safeCount = 0;
    let protectedCount = 0;
    const entries = [];

    (hw.temp_files || []).forEach(function (f) {
      if (f.recycled) {
        return;
      }
      const verdict = classifyFileFence(f.path, f.age_hours, minAgeHours, f.is_locked);
      if (verdict.safe) {
        reclaimableBytes += f.size_bytes;
        safeCount += 1;
        entries.push({
          path: f.path,
          size_bytes: f.size_bytes,
          age_hours: f.age_hours,
          is_locked: f.is_locked,
          disposition: "SafeToRecycle"
        });
      } else {
        protectedBytes += f.size_bytes;
        protectedCount += 1;
        entries.push({
          path: f.path,
          size_bytes: f.size_bytes,
          age_hours: f.age_hours,
          is_locked: f.is_locked,
          disposition: { Protected: { rule: verdict.rule } }
        });
      }
    });

    return {
      reclaimable_bytes: reclaimableBytes,
      protected_bytes: protectedBytes,
      safe_file_count: safeCount,
      protected_file_count: protectedCount,
      entries: entries
    };
  }

  function simEvaluateOps(hw, minAgeHours) {
    const blocking = (hw.running_processes || []).filter(function (p) {
      const l = p.toLowerCase();
      return l.includes("clipstudiopaint") || l.includes("obs64") || l.includes("cubism");
    });
    if (blocking.length > 0) {
      return {
        preflight: { Blocked: { running_creator_apps: blocking } },
        operations: [],
        skipped_reasons: ["制作・配信ソフトが稼働中のため、データ保護のため変更を一時ロックしている。"],
        requires_elevation: false
      };
    }

    const cleanup = simScanCleanup(hw, minAgeHours);
    const ops = [];
    const skipped = [];

    if (cleanup.safe_file_count > 0) {
      ops.push({ CleanExpiredSafeTemp: { min_age_hours: minAgeHours } });
    }
    if (hw.game_dvr_background_capture_enabled) {
      ops.push("DisableGameDvrBackgroundCaptureOnly");
    }
    if (hw.background_uwp_apps_enabled) {
      ops.push("DisableBackgroundUwpApps");
    }
    if (hw.desktop_transparency_enabled) {
      ops.push("DisableDesktopTransparencyBlur");
    }
    if (hw.windows_tips_enabled) {
      ops.push("DisableWindowsTipsAndSuggestions");
    }
    if (hw.start_menu_web_search_enabled) {
      ops.push("DisableStartMenuWebSearch");
    }
    if (!hw.game_mode_enabled) {
      ops.push("EnsureWindowsGameModeEnabled");
    }

    const onBalanced =
      String(hw.active_power_scheme_guid || "").toLowerCase() === NATURAL_BALANCED_GUID;
    const lspmHealthy = hw.on_battery || hw.active_pcie_lspm_ac === 0;
    if (!onBalanced || !lspmHealthy) {
      let profile = "DesktopBalancedNatural";
      if (hw.on_battery || hw.has_battery) {
        profile = "BatterySafeCreator";
      } else if (hw.cpu_topology === "AmdMultiCcdX3d") {
        profile = "X3dBalancedKeepParking";
      } else if (hw.cpu_topology === "IntelHybridPe") {
        profile = "HybridBalancedNatural";
      }
      ops.push({ ApplyPowerProfile: { profile: profile } });
    }

    if (hw.gpu.supports_hags && !hw.gpu.hags_already_enabled) {
      if (hw.on_battery) {
        skipped.push("バッテリー駆動中のため、消費電力が増えやすいGPUスケジューリング(HAGS)変更を見送った。");
      } else if (hw.gpu.vram_mb >= 12288) {
        ops.push("EnableHagsForHighVramGpu");
      } else {
        skipped.push(
          hw.gpu.name + " (" + (hw.gpu.vram_mb / 1024).toFixed(1) + " GiB VRAM) はゲームや配信ソフトとのVRAM競合を防ぐためHAGS強制オンを行わず保護した。"
        );
      }
    }

    (hw.usb_audio_hub_ids || []).forEach(function (hub) {
      ops.push({ DisableUsbSelectiveSuspendOnAudioHub: { hub_instance_id: hub } });
    });

    (hw.disks || []).forEach(function (d) {
      if ((d.kind === "NvmeSsd" || d.kind === "SataSsd") && d.trim_disabled) {
        ops.push({ RepairSsdTrim: { drive_letter: d.drive_letter } });
      }
    });

    const hasHdd = (hw.disks || []).some(function (d) { return d.kind === "SpinningHdd"; });
    if (hasHdd && !hw.on_battery && hw.active_hdd_spindown_ac_seconds !== null && hw.active_hdd_spindown_ac_seconds > 0 && hw.active_hdd_spindown_ac_seconds < 1800) {
      ops.push({ ExtendHddSpinDownTimeout: { minutes: 30 } });
    }

    if (hw.mmcss_network_throttling_index === 4294967295) {
      ops.push({ SetMultimediaNetworkThrottling: { throttling_index: 30 } });
    } else {
      skipped.push("音声・通信バランス値(MMCSS)はWindows標準の健全値のため変更せず維持した。");
    }

    if (String(hw.tcp_autotuning_level || "").toLowerCase() !== "normal") {
      ops.push("RepairTcpAutoTuningToNormal");
    }

    if (hw.memory_disable_paging_executive_enabled || hw.memory_large_system_cache_enabled || hw.memory_clear_pagefile_at_shutdown_enabled) {
      ops.push("RepairMemoryManagementDefaults");
    }

    if (hw.power_throttling_off_enabled) {
      ops.push("RepairPowerThrottlingOverride");
    }

    if (hw.gpu_tdr_level === 0) {
      ops.push("RepairGpuTdrDisabled");
    }

    if (hw.fso_globally_disabled) {
      ops.push("RepairFullscreenOptimizations");
    }

    if (hw.has_custom_icc_profile) {
      skipped.push("モニターのカラープロファイル(ICC)・フォント描画設定は色味保護のため一切変更しない。");
    }

    const reqAdmin = ops.some(opRequiresElevation);
    return {
      preflight: "Clear",
      operations: ops,
      skipped_reasons: skipped,
      requires_elevation: reqAdmin
    };
  }

  function simBuildSummary(hw, evaluated) {
    let headline = "標準デスクトップPC (GPUメモリ保護・自然ブースト)";
    if (hw.has_battery || hw.on_battery) {
      headline = "発熱・バッテリー保護 ノートPC";
    } else if (hw.cpu_topology === "AmdMultiCcdX3d") {
      headline = "AMD 3D V-Cache 配信・ゲーム向けデスクトップ";
    } else if (hw.cpu_topology === "IntelHybridPe" && hw.gpu.vram_mb >= 12288) {
      headline = "Intel P/Eコア + 大容量GPU 制作・ゲームPC";
    } else if (hw.cpu_topology === "IntelHybridPe") {
      headline = "Intel P/Eコア バランス型デスクトップ (GPUメモリ保護)";
    } else if (hw.gpu.vram_mb >= 12288) {
      headline = "大容量GPU搭載 ハイエンド制作・ゲームPC";
    }

    const disksText = (hw.disks || []).map(function (d) {
      const kindJa = d.kind === "NvmeSsd" ? "NVMe SSD" : (d.kind === "SataSsd" ? "SATA SSD" : "HDD");
      return d.drive_letter + ": " + kindJa + " (空き " + formatBytes(d.free_bytes) + ")";
    }).join(" / ");

    const peri = [];
    if (hw.has_asio_or_usb_audio) peri.push("USB音響・ASIO保護");
    if (hw.has_wacom_or_pen_tablet) peri.push("ペンタブ・液タブ保護");
    if (hw.obs_installed) peri.push("OBS配信環境");
    if (hw.has_custom_icc_profile) peri.push("ICC色管理保護");

    let policy = "待機中の発熱とファン騒音が増えるだけの「高パフォーマンス」固定は避け、標準バランス電源とゲームモードでCPU本来の自動ブーストを自然に引き出す。";
    if (hw.cpu_topology === "AmdMultiCcdX3d") {
      policy = "3D V-Cache搭載CPUが本来のキャッシュ優先コアへ自然に集中できるよう、無理な高パフォーマンス固定を解除して標準バランスとゲームモードを組み合わせる。";
    } else if (hw.on_battery) {
      policy = "バッテリー駆動中のため無理な電力設定は一切行わず、管理者許可なしでできる不要ファイル整理と重いWindows標準設定のオフだけを安全に提案する。";
    }

    const ops = evaluated.operations;
    return {
      headline_ja: headline,
      os_line_ja: hw.os_caption + (hw.on_battery ? " / バッテリー駆動" : " / AC電源"),
      cpu_line_ja: hw.cpu_model + " (" + hw.cpu_logical_cores + "スレッド)",
      gpu_line_ja: hw.gpu.name + " (" + (hw.gpu.vram_mb / 1024).toFixed(1) + " GiB VRAM / HAGS: " + (hw.gpu.hags_already_enabled ? "有効" : "無効") + ")",
      memory_storage_line_ja: "メモリ " + (hw.total_ram_mb / 1024).toFixed(1) + " GiB / " + disksText,
      peripherals_line_ja: peri.length > 0 ? peri.join("・") : "標準デスクトップ構成 (Windows セキュリティ保護維持)",
      natural_policy_ja: policy,
      security_note_ja: "Windows Defender・ポリシー領域非干渉 / PowerShell隠し実行なし / 公式APIのみ",
      cleanup_action_count: ops.filter(function (o) { return opCategory(o) === "cleanup"; }).length,
      windows_default_action_count: ops.filter(function (o) { return opCategory(o) === "windows_defaults"; }).length,
      natural_build_action_count: ops.filter(function (o) { return opCategory(o) === "natural_build_tune"; }).length,
      zero_uac_action_count: ops.filter(function (o) { return !opRequiresElevation(o); }).length
    };
  }

  function simBaseline(hw) {
    const ev = simEvaluateOps(hw, 72);
    const cleanup = simScanCleanup(hw, 72);
    return {
      active_power_scheme_guid: hw.active_power_scheme_guid,
      active_pcie_lspm_ac: hw.active_pcie_lspm_ac,
      active_hdd_spindown_ac_seconds: hw.active_hdd_spindown_ac_seconds,
      game_dvr_enabled: hw.game_dvr_background_capture_enabled,
      background_uwp_apps_enabled: hw.background_uwp_apps_enabled,
      desktop_transparency_enabled: hw.desktop_transparency_enabled,
      windows_tips_enabled: hw.windows_tips_enabled,
      start_menu_web_search_enabled: hw.start_menu_web_search_enabled,
      game_mode_enabled: hw.game_mode_enabled,
      hags_enabled: hw.gpu.hags_already_enabled,
      impaired_ssd_trim_count: (hw.disks || []).filter(function (d) { return d.trim_disabled; }).length,
      pending_usb_selective_suspend_count: (hw.usb_audio_hub_ids || []).length,
      tcp_autotuning_level: hw.tcp_autotuning_level,
      mmcss_network_throttling_index: hw.mmcss_network_throttling_index,
      counterproductive_registry_issue_count:
        ((hw.memory_disable_paging_executive_enabled || hw.memory_large_system_cache_enabled || hw.memory_clear_pagefile_at_shutdown_enabled) ? 1 : 0) +
        (hw.power_throttling_off_enabled ? 1 : 0) +
        (hw.gpu_tdr_level === 0 ? 1 : 0) +
        (hw.fso_globally_disabled ? 1 : 0),
      reclaimable_temp_bytes: cleanup.reclaimable_bytes,
      reclaimable_temp_count: cleanup.safe_file_count,
      actionable_issue_count: ev.operations.length
    };
  }

  function formatPowerJa(guid, lspm, onBattery) {
    const g = String(guid || "").toLowerCase();
    let name = "未取得";
    if (g === NATURAL_BALANCED_GUID) name = "標準バランス (自然ブースト)";
    else if (g === HIGH_PERF_GUID) name = "高パフォーマンス (待機発熱過多)";
    else if (g === SAVER_GUID) name = "省電力 (性能制限)";
    else if (guid) name = guid;

    if (onBattery) return name + " / バッテリー駆動";
    const p = lspm === 0 ? "PCIe省電力オフ" : (lspm === 1 ? "PCIe省電力:中" : "PCIe省電力:最大");
    return name + " / " + p;
  }

  function countWinDrains(snap) {
    return (snap.game_dvr_enabled ? 1 : 0) +
      (snap.background_uwp_apps_enabled ? 1 : 0) +
      (snap.desktop_transparency_enabled ? 1 : 0) +
      (snap.windows_tips_enabled ? 1 : 0) +
      (snap.start_menu_web_search_enabled ? 1 : 0);
  }

  function formatWinDrainsJa(snap) {
    const c = countWinDrains(snap);
    if (c === 0) return "すべてオフ (0 件)";
    const names = [];
    if (snap.game_dvr_enabled) names.push("裏録画");
    if (snap.background_uwp_apps_enabled) names.push("裏アプリ");
    if (snap.desktop_transparency_enabled) names.push("透明ぼかし");
    if (snap.windows_tips_enabled) names.push("おすすめ通知");
    if (snap.start_menu_web_search_enabled) names.push("Web検索");
    return "負荷設定 " + c + " 件オン (" + names.join("・") + ")";
  }

  function simBuildComparison(txId, freedBytes, onBattery, before, after) {
    const pBefore = formatPowerJa(before.active_power_scheme_guid, before.active_pcie_lspm_ac, onBattery);
    const pAfter = formatPowerJa(after.active_power_scheme_guid, after.active_pcie_lspm_ac, onBattery);
    const wBefore = countWinDrains(before);
    const wAfter = countWinDrains(after);
    const resolved = Math.max(0, before.actionable_issue_count - after.actionable_issue_count);

    const rows = [
      {
        key: "power",
        label: "電源プラン・自然ブースト",
        before_value: pBefore,
        after_value: pAfter,
        delta_summary: pBefore !== pAfter ? "無理な高クロック固定を避け自然な自動ブーストへ調整" : "自然なバランス状態を維持",
        changed: pBefore !== pAfter
      },
      {
        key: "win_defaults",
        label: "重くなりがちなWindows標準設定",
        before_value: formatWinDrainsJa(before),
        after_value: formatWinDrainsJa(after),
        delta_summary: wBefore > wAfter ? "-" + (wBefore - wAfter) + " 件の裏動作・描画負荷をオフ (管理者許可不要)" : "変更なし",
        changed: wBefore !== wAfter
      },
      {
        key: "gamemode",
        label: "Windows ゲームモード連携",
        before_value: before.game_mode_enabled ? "有効 (前景アプリ優先)" : "無効",
        after_value: after.game_mode_enabled ? "有効 (前景アプリ優先)" : "無効",
        delta_summary: before.game_mode_enabled !== after.game_mode_enabled ? "本来のコア割り当て支援を有効化" : "健全維持",
        changed: before.game_mode_enabled !== after.game_mode_enabled
      },
      {
        key: "hags",
        label: "大容量GPU描画分担 (HAGS)",
        before_value: before.hags_enabled ? "有効" : "無効",
        after_value: after.hags_enabled ? "有効 (再起動後反映)" : "無効 (GPUメモリ保護維持)",
        delta_summary: before.hags_enabled !== after.hags_enabled ? "余裕のあるGPUへ描画準備を分担" : "ビルド基準どおり維持",
        changed: before.hags_enabled !== after.hags_enabled
      },
      {
        key: "usb",
        label: "USB音響・ペンタブ省電力切断",
        before_value: before.pending_usb_selective_suspend_count > 0 ? "省電力切断あり (" + before.pending_usb_selective_suspend_count + " 機器)" : "保護済 (0 機器)",
        after_value: after.pending_usb_selective_suspend_count > 0 ? "未解除 (" + after.pending_usb_selective_suspend_count + " 機器)" : "全対象機器で自動切断オフ",
        delta_summary: before.pending_usb_selective_suspend_count !== after.pending_usb_selective_suspend_count ? "音飛び・ペン復帰遅れ要因を解消" : "健全維持",
        changed: before.pending_usb_selective_suspend_count !== after.pending_usb_selective_suspend_count
      },
      {
        key: "storage",
        label: "SSD速度維持 (TRIM)・HDD待機",
        before_value: (before.impaired_ssd_trim_count === 0 ? "TRIM有効" : "TRIM無効") + " / " + (before.active_hdd_spindown_ac_seconds ? "HDD待機" + Math.floor(before.active_hdd_spindown_ac_seconds / 60) + "分" : "SSD単体"),
        after_value: (after.impaired_ssd_trim_count === 0 ? "TRIM有効" : "TRIM無効") + " / " + (after.active_hdd_spindown_ac_seconds ? "HDD待機" + Math.floor(after.active_hdd_spindown_ac_seconds / 60) + "分" : "SSD単体"),
        delta_summary: (before.impaired_ssd_trim_count !== after.impaired_ssd_trim_count || before.active_hdd_spindown_ac_seconds !== after.active_hdd_spindown_ac_seconds) ? "書き込み速度低下とHDD再開待ちを予防" : "健全維持",
        changed: before.impaired_ssd_trim_count !== after.impaired_ssd_trim_count || before.active_hdd_spindown_ac_seconds !== after.active_hdd_spindown_ac_seconds
      },
      {
        key: "network",
        label: "通信自動調整・音声割り込み保護",
        before_value: "TCP:" + before.tcp_autotuning_level + " / " + (before.mmcss_network_throttling_index === null ? "MMCSS標準(10)" : "MMCSS(" + before.mmcss_network_throttling_index + ")"),
        after_value: "TCP:" + after.tcp_autotuning_level + " / " + (after.mmcss_network_throttling_index === null ? "MMCSS標準(10)" : "MMCSS(" + after.mmcss_network_throttling_index + ")"),
        delta_summary: (before.tcp_autotuning_level !== after.tcp_autotuning_level || before.mmcss_network_throttling_index !== after.mmcss_network_throttling_index) ? "制限された通信速度と音声保護を修復" : "Windows標準の健全値を維持",
        changed: before.tcp_autotuning_level !== after.tcp_autotuning_level || before.mmcss_network_throttling_index !== after.mmcss_network_throttling_index
      },
      {
        key: "reg_repairs",
        label: "逆効果レジストリ設定の修復",
        before_value: Number(before.counterproductive_registry_issue_count || 0) > 0 ? "逆効果設定 " + before.counterproductive_registry_issue_count + " 件あり" : "健全 (0 件)",
        after_value: Number(after.counterproductive_registry_issue_count || 0) > 0 ? "未修復 " + after.counterproductive_registry_issue_count + " 件" : "Windows標準へ修復済 (0 件)",
        delta_summary: Number(before.counterproductive_registry_issue_count || 0) > Number(after.counterproductive_registry_issue_count || 0)
          ? "-" + (Number(before.counterproductive_registry_issue_count || 0) - Number(after.counterproductive_registry_issue_count || 0)) + " 件の逆効果レジストリ設定を標準へ修復"
          : "Windows標準の健全値を維持",
        changed: Number(before.counterproductive_registry_issue_count || 0) !== Number(after.counterproductive_registry_issue_count || 0)
      },
      {
        key: "temp",
        label: "古い一時ファイル・クラッシュ記録",
        before_value: formatBytes(before.reclaimable_temp_bytes) + " (" + before.reclaimable_temp_count + " 件)",
        after_value: formatBytes(after.reclaimable_temp_bytes) + " (" + after.reclaimable_temp_count + " 件)",
        delta_summary: freedBytes > 0 ? "-" + formatBytes(freedBytes) + " ごみ箱へ移動" : "移動対象なし",
        changed: freedBytes > 0
      },
      {
        key: "issues",
        label: "残りのおすすめ最適化項目数",
        before_value: before.actionable_issue_count + " 項目",
        after_value: after.actionable_issue_count + " 項目",
        delta_summary: resolved > 0 ? "-" + resolved + " 項目を最適化" : "全項目健全",
        changed: resolved > 0
      }
    ];

    return {
      tx_id: txId,
      freed_bytes: freedBytes,
      resolved_issue_count: resolved,
      before: before,
      after: after,
      rows: rows
    };
  }

  /* ==================== ACTION METADATA HELPERS ==================== */
  function opShortKey(op) {
    if (typeof op === "string") {
      switch (op) {
        case "DisableGameDvrBackgroundCaptureOnly": return "gamedvr";
        case "DisableBackgroundUwpApps": return "bgapps";
        case "DisableDesktopTransparencyBlur": return "transparency";
        case "DisableWindowsTipsAndSuggestions": return "tips";
        case "DisableStartMenuWebSearch": return "websearch";
        case "EnsureWindowsGameModeEnabled": return "gamemode";
        case "EnableHagsForHighVramGpu": return "hags";
        case "RepairTcpAutoTuningToNormal": return "tcp";
        case "RepairMemoryManagementDefaults": return "memory";
        case "RepairPowerThrottlingOverride": return "powerthrottle";
        case "RepairGpuTdrDisabled": return "tdr";
        case "RepairFullscreenOptimizations": return "fso";
        default: return op.toLowerCase();
      }
    }
    if (op.CleanExpiredSafeTemp) return "temp";
    if (op.ApplyPowerProfile) return "power";
    if (op.DisableUsbSelectiveSuspendOnAudioHub) return "usb";
    if (op.RepairSsdTrim) return "trim";
    if (op.ExtendHddSpinDownTimeout) return "hdd";
    if (op.SetMultimediaNetworkThrottling) return "mmcss";
    return "other";
  }

  function opSelectionId(op) {
    if (typeof op === "object" && op.DisableUsbSelectiveSuspendOnAudioHub) {
      return "usb:" + String(op.DisableUsbSelectiveSuspendOnAudioHub.hub_instance_id || "").toLowerCase();
    }
    return opShortKey(op);
  }

  function opCategory(op) {
    const k = opShortKey(op);
    if (k === "temp") return "cleanup";
    if (k === "gamedvr" || k === "bgapps" || k === "transparency" || k === "tips" || k === "websearch") {
      return "windows_defaults";
    }
    return "natural_build_tune";
  }

  function opRequiresElevation(op) {
    const k = opShortKey(op);
    return !(
      k === "temp" ||
      k === "gamedvr" ||
      k === "bgapps" ||
      k === "transparency" ||
      k === "tips" ||
      k === "websearch" ||
      k === "gamemode" ||
      k === "fso"
    );
  }

  function opDisplayMeta(op) {
    const k = opShortKey(op);
    switch (k) {
      case "temp":
        return {
          title: "古い一時ファイル・クラッシュ記録をごみ箱へ移動",
          benefit: "制作データやログイン状態を避け、古くなった一時ファイルだけをごみ箱へ移動する。",
          tech: "COM IFileOperation (FOFX_ADDUNDORECORD | FOFX_RECYCLEONDELETE)"
        };
      case "gamedvr":
        return {
          title: "Windowsの自動ゲーム裏録画（Game DVR）をオフにする",
          benefit: "ゲームや配信をしていない時まで裏でGPU録画が回り続けるのを防ぎ、Game Bar本体はそのまま残す。",
          tech: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\GameDVR (AppCaptureEnabled = 0)"
        };
      case "bgapps":
        return {
          title: "使っていない標準ストアアプリの裏動作をオフにする",
          benefit: "開いていない天気やニュース等の標準アプリが裏でメモリとCPUを消費するのを抑える。",
          tech: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\BackgroundAccessApplications (GlobalUserDisabled = 1)"
        };
      case "transparency":
        return {
          title: "ウィンドウ背景の透明ぼかし描画（DWM負荷）をオフにする",
          benefit: "文字の滑らかさや色味は一切変えず、半透明ぼかし計算によるGPU負荷とカクつきを減らす。",
          tech: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize (EnableTransparency = 0)"
        };
      case "tips":
        return {
          title: "Windowsのおすすめ通知・ヒント診断の裏動作をオフにする",
          benefit: "作業中の通知ポップアップと使用状況の常時ヒント判定を止め、バックグラウンド負荷を減らす。",
          tech: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\ContentDeliveryManager (SoftLandingEnabled = 0)"
        };
      case "websearch":
        return {
          title: "スタートメニュー検索時のBing Web通信をオフにする",
          benefit: "アプリを探すたびにネット検索が走ってスタートメニューが重くなるのを防ぎ、PC内検索を素早くする。",
          tech: "HKCU\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Search (BingSearchEnabled = 0)"
        };
      case "gamemode":
        return {
          title: "Windows ゲームモードを有効化して前景アプリへの自動最適化を活かす",
          benefit: "3D V-CacheやP/EコアCPUが本来の設計どおり動くよう支援し、作業中の自動再起動通知も抑える。",
          tech: "HKCU\\SOFTWARE\\Microsoft\\GameBar (AutoGameModeEnabled = 1)"
        };
      case "power":
        return {
          title: "電源設定を自然な自動ブースト構成（標準バランス）へ整える",
          benefit: "発熱と騒音が増えるだけの無意味な高クロック固定を避け、控えめな待機電力と瞬発ブーストを両立する。",
          tech: "powrprof.dll PowerSetActiveScheme(381b4222-f694-41f0-9685-ff5bb260df2e) + AC PCIe ASPM Off"
        };
      case "hags":
        return {
          title: "大容量GPU向けの描画スケジューリング（HAGS）を有効にする",
          benefit: "12 GiB以上の余裕があるGPUでのみCPUの描画準備負担をGPUへ分担する（再起動後に反映）。",
          tech: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers (HwSchMode = 2)"
        };
      case "usb": {
        const hub = op.DisableUsbSelectiveSuspendOnAudioHub
          ? op.DisableUsbSelectiveSuspendOnAudioHub.hub_instance_id
          : "";
        return {
          title: "音響・ペンタブUSB機器の自動省電力切断をオフにする",
          benefit: "オーディオインターフェースの音飛びや液タブのペン復帰遅れの原因になるUSB省電力切断だけを防ぐ。",
          tech: "HKLM\\SYSTEM\\CurrentControlSet\\Enum\\" + hub + "\\Device Parameters (SelectiveSuspendEnabled = 0)"
        };
      }
      case "trim": {
        const drv = op.RepairSsdTrim ? op.RepairSsdTrim.drive_letter : "C";
        return {
          title: "無効になっていたSSDの速度維持機能（TRIM）を戻す（" + drv + ":）",
          benefit: "SSDの書き込み速度低下を防ぐWindows標準の空き領域整理通知（TRIM）を正常な有効状態へ戻す。",
          tech: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\FileSystem (DisableDeleteNotify = 0)"
        };
      }
      case "hdd": {
        const mins = op.ExtendHddSpinDownTimeout ? op.ExtendHddSpinDownTimeout.minutes : 30;
        return {
          title: "データ用HDDの自動スリープ待機時間を延ばす（" + mins + "分）",
          benefit: "保存用HDDが頻繁に回転停止してファイルを開くたびに数秒固まる現象を和らげる。",
          tech: "powrprof.dll PowerWriteACValueIndex(DISKIDLE = " + (mins * 60) + " sec)"
        };
      }
      case "mmcss":
        return {
          title: "外部ツールで崩れた音声・通信バランス値（MMCSS）を安全な値へ修復（30）",
          benefit: "無理な高速化ツールが壊した通信割り込み上限を整え、音声の途切れやノイズを防ぐ。",
          tech: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Multimedia\\SystemProfile (NetworkThrottlingIndex = 30)"
        };
      case "tcp":
        return {
          title: "制限されていた通信速度の自動調整（TCP自動チューニング）を標準へ戻す",
          benefit: "Windows本来の通信ウィンドウ自動調整（normal）へ戻し、配信や大容量ダウンロードの速度低下を直す。",
          tech: "System32\\netsh.exe int tcp set global autotuninglevel=normal"
        };
      case "memory":
        return {
          title: "メモリ圧迫や終了遅延を招く逆効果なメモリ管理設定を標準へ戻す",
          benefit: "DisablePagingExecutive・LargeSystemCache・ClearPageFileAtShutdown の逆効果な強制値を0へ戻し、RAM圧迫やシャットダウン遅延を防ぐ。",
          tech: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Session Manager\\Memory Management (DisablePagingExecutive / LargeSystemCache / ClearPageFileAtShutdown = 0)"
        };
      case "powerthrottle":
        return {
          title: "CPUコア振り分けを妨げる電力スロットリング強制無効化を解除する",
          benefit: "PowerThrottlingOff の強制無効を解除し、Intel P/Eコアの自動振り分けと省電力オフロードを正常に戻す。",
          tech: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\Power\\PowerThrottling (delete PowerThrottlingOff)"
        };
      case "tdr":
        return {
          title: "無効化されていたGPUハング自動復旧（TDR）を標準へ戻す",
          benefit: "TdrLevel = 0 を解除し、GPUドライバが一時停止した際にPC全体が復旧不能なフリーズへ陥るのを防ぐ。",
          tech: "HKLM\\SYSTEM\\CurrentControlSet\\Control\\GraphicsDrivers (delete TdrLevel)"
        };
      case "fso":
        return {
          title: "一括無効化されていたフルスクリーン最適化（FSO）を標準へ戻す",
          benefit: "旧世代のフルスクリーン最適化一括無効を解除し、Windows 11の低遅延表示やAlt+Tab切り替えを正常化する。",
          tech: "HKCU\\System\\GameConfigStore (GameDVR_FSEBehaviorMode = 0, GameDVR_DXGIHonorFSEWindowsCompatible = 0)"
        };
      default:
        return { title: k, benefit: "", tech: "" };
    }
  }

  /* ==================== BACKEND ADAPTER (TAURI OR STANDALONE SIM) ==================== */
  async function apiScanAndPreview(minAgeHours) {
    if (tauriInvoke) {
      const scan = await tauriInvoke("scan_system", { minTempAgeHours: minAgeHours });
      const filter = {
        preset: "recommended_all",
        only_keys: [],
        skip_keys: [],
        min_temp_age_hours: minAgeHours
      };
      const plan = await tauriInvoke("preview_filtered_plan", { filter: filter });
      return { scan: scan, plan: plan };
    }

    const hw = simCurrentHw();
    const ev = simEvaluateOps(hw, minAgeHours);
    const cleanup = simScanCleanup(hw, minAgeHours);
    const summary = simBuildSummary(hw, ev);
    const badges = [
      {
        id: "security_harmony",
        rule_id: "PROTECT_WINDOWS_SECURITY_HARMONY",
        title: "Windows セキュリティ・Defender 非干渉保証",
        targets: "Microsoft Defender, SmartScreen, メモリ整合性(HVCI), Policies領域, UCPD保護領域",
        description: "セキュリティ機能やポリシー領域には一切触れず、PowerShell隠し実行も行わず、Windows公式APIとごみ箱機能のみを使用する。"
      },
      {
        id: "natural_boost",
        rule_id: "PROTECT_NATURAL_BALANCED_BOOST",
        title: "無意味な高パフォーマンス固定を排除",
        targets: "CPPC2 / Speed Shift 自動ブースト, アイドル省電力 C-State",
        description: "待機時の発熱と騒音が増えるだけの高クロック固定を避け、標準バランスとゲームモードでCPU本来の自動ブーストを引き出す。"
      },
      {
        id: "assets",
        rule_id: "PROTECT_CREATOR_STORAGE_AND_AUTH",
        title: "制作ファイル・ログイン状態の永久保護",
        targets: "obs-studio, CELSYS, Live2D, Adobe, Blender, VST3, Browser Cookies, .clip/.cmo3/.psd/.blend",
        description: "制作データ、ブラシ設定、配信ソフトのシーン、ブラウザのログインCookieはお掃除対象から永久に除外する。"
      },
      {
        id: "journal",
        rule_id: "PROTECT_TRANSACTIONAL_UNDO",
        title: "変更前の完全自動記録と1クリック復元",
        targets: "HKCU / HKLM レジストリ値, 電源プランGUID, PCIe / HDD待機設定, TCP自動チューニング",
        description: "設定変更前にすべての元の値を記録してから適用するため、いつでも1クリックで変更前の状態へ正確に戻せる。"
      }
    ];
    const activeJournal = simStore.journals.find(function (j) { return !j.rolled_back_unix_sec && j.entries.length > 0; }) || null;
    const blocked = typeof ev.preflight === "object" && ev.preflight.Blocked;

    return {
      scan: {
        hardware: hw,
        build_summary: summary,
        preflight: ev.preflight,
        readiness: {
          level: blocked ? "blocked_by_creator_apps" : (ev.operations.length > 0 ? "action_recommended" : "ready"),
          advisories: []
        },
        protection_badges: badges,
        cleanup_summary: cleanup,
        latest_journal: activeJournal,
        journal_history: simStore.journals.slice(),
        latest_comparison: simStore.lastComparison
      },
      plan: {
        preflight: ev.preflight,
        execution_plan: ev.operations.length > 0 ? { protocol_version: 1, tx_id: "tx-preview-1", operations: ev.operations } : null,
        skipped_reasons: ev.skipped_reasons,
        requires_elevation: ev.requires_elevation
      }
    };
  }

  async function apiPollTelemetry() {
    if (tauriInvoke) {
      return tauriInvoke("poll_live_telemetry");
    }
    const hw = simCurrentHw();
    simStore.cpuTick += 1;
    const wave = [128, 146, 134, 162, 118, 141, 152, 124];
    const permille = wave[simStore.cpuTick % wave.length];
    const usedRam = Math.max(0, hw.total_ram_mb - hw.available_ram_mb);
    const blocking = (hw.running_processes || []).filter(function (p) {
      const l = p.toLowerCase();
      return l.includes("clipstudiopaint") || l.includes("obs64");
    });
    const firstDisk = (hw.disks && hw.disks[0]) ? hw.disks[0] : { drive_letter: "C", free_bytes: 0, total_bytes: 0 };

    return {
      sampled_unix_ms: Date.now(),
      cpu_usage_permille: permille,
      total_ram_mb: hw.total_ram_mb,
      used_ram_mb: usedRam,
      available_ram_mb: hw.available_ram_mb,
      memory_load_percent: Math.round((usedRam * 100) / Math.max(1, hw.total_ram_mb)),
      primary_disk_drive: firstDisk.drive_letter,
      primary_disk_free_bytes: firstDisk.free_bytes,
      primary_disk_total_bytes: firstDisk.total_bytes,
      on_battery: hw.on_battery,
      blocking_creator_apps: blocking
    };
  }

  async function apiExecuteFilter(filter) {
    if (tauriInvoke) {
      return tauriInvoke("execute_selected", { filter: filter });
    }
    const hw = simCurrentHw();
    const minAge = filter.min_temp_age_hours || 72;
    const ev = simEvaluateOps(hw, minAge);
    if (typeof ev.preflight === "object" && ev.preflight.Blocked) {
      throw new Error("制作・配信ソフトが稼働中のため、作業データ保護のため適用をブロックした: " + ev.preflight.Blocked.running_creator_apps.join(", "));
    }

    const selectedOps = ev.operations.filter(function (op) {
      const short = opShortKey(op);
      const sel = opSelectionId(op);
      if (filter.preset === "quick_hygiene_no_uac" && opRequiresElevation(op)) return false;
      if (filter.preset === "windows_defaults_only" && opCategory(op) !== "windows_defaults") return false;
      if (filter.preset === "natural_build_only" && opCategory(op) !== "natural_build_tune") return false;
      if (filter.only_keys && filter.only_keys.length > 0) {
        if (!filter.only_keys.includes(short) && !filter.only_keys.includes(sel)) return false;
      }
      if (filter.skip_keys && filter.skip_keys.length > 0) {
        if (filter.skip_keys.includes(short) || filter.skip_keys.includes(sel)) return false;
      }
      return true;
    });

    if (selectedOps.length === 0) {
      throw new Error("選択された範囲で追加の最適化が必要な項目はない（すでに最適な状態）。");
    }

    const beforeSnap = simBaseline(hw);
    const undoSnapshot = JSON.parse(JSON.stringify(hw));
    const entries = [];
    let freedBytes = 0;

    selectedOps.forEach(function (op) {
      const k = opShortKey(op);
      if (k === "temp") {
        (hw.temp_files || []).forEach(function (f) {
          if (!f.recycled && classifyFileFence(f.path, f.age_hours, minAge, f.is_locked).safe) {
            f.recycled = true;
            freedBytes += f.size_bytes;
          }
        });
      } else {
        entries.push({ op: k });
        if (k === "gamedvr") hw.game_dvr_background_capture_enabled = false;
        if (k === "bgapps") hw.background_uwp_apps_enabled = false;
        if (k === "transparency") hw.desktop_transparency_enabled = false;
        if (k === "tips") hw.windows_tips_enabled = false;
        if (k === "websearch") hw.start_menu_web_search_enabled = false;
        if (k === "gamemode") hw.game_mode_enabled = true;
        if (k === "power") {
          hw.active_power_scheme_guid = NATURAL_BALANCED_GUID;
          if (!hw.on_battery) hw.active_pcie_lspm_ac = 0;
        }
        if (k === "hags") hw.gpu.hags_already_enabled = true;
        if (k === "usb") hw.usb_audio_hub_ids = [];
        if (k === "trim") {
          (hw.disks || []).forEach(function (d) { d.trim_disabled = false; });
        }
        if (k === "hdd") hw.active_hdd_spindown_ac_seconds = 1800;
        if (k === "mmcss") hw.mmcss_network_throttling_index = 30;
        if (k === "tcp") hw.tcp_autotuning_level = "normal";
        if (k === "memory") {
          hw.memory_disable_paging_executive_enabled = false;
          hw.memory_large_system_cache_enabled = false;
          hw.memory_clear_pagefile_at_shutdown_enabled = false;
        }
        if (k === "powerthrottle") hw.power_throttling_off_enabled = false;
        if (k === "tdr") hw.gpu_tdr_level = null;
        if (k === "fso") hw.fso_globally_disabled = false;
      }
    });

    const txId = "tx-20261220-" + simStore.txSeq;
    simStore.txSeq += 1;
    const afterSnap = simBaseline(hw);
    const cmp = simBuildComparison(txId, freedBytes, hw.on_battery, beforeSnap, afterSnap);
    const usedAdmin = selectedOps.some(opRequiresElevation);

    const journal = {
      tx_id: txId,
      created_unix_sec: Math.floor(Date.now() / 1000),
      restore_point_seq: usedAdmin ? (100 + simStore.txSeq) : null,
      entries: entries,
      rolled_back_unix_sec: null,
      scope: usedAdmin ? "system_and_user" : "user_only",
      applied_operations: selectedOps.map(function (o) { return opDisplayMeta(o).title; }),
      comparison: cmp,
      _sim_restore_hw: undoSnapshot
    };
    simStore.journals.unshift(journal);
    simStore.lastComparison = cmp;

    return {
      tx_id: txId,
      freed_bytes: freedBytes,
      used_elevation: usedAdmin,
      journal: journal,
      comparison: cmp
    };
  }

  async function apiRollback(txId) {
    if (tauriInvoke) {
      return tauriInvoke("rollback_last", { txId: txId || null });
    }
    const target = simStore.journals.find(function (j) {
      if (txId) return j.tx_id === txId;
      return !j.rolled_back_unix_sec && j.entries.length > 0;
    });
    if (!target) {
      throw new Error("元に戻せる未復元の設定変更記録がまだない。");
    }
    if (target.rolled_back_unix_sec) {
      throw new Error("この履歴はすでに元の設定へ戻されている。");
    }
    if (target._sim_restore_hw) {
      const currentFiles = simCurrentHw().temp_files;
      simStore.profiles[simStore.activeKey] = JSON.parse(JSON.stringify(target._sim_restore_hw));
      simStore.profiles[simStore.activeKey].temp_files = currentFiles;
    }
    target.rolled_back_unix_sec = Math.floor(Date.now() / 1000);
    return {
      tx_id: target.tx_id,
      restored_count: target.entries.length,
      used_elevation: target.scope !== "user_only"
    };
  }

  /* ==================== UI STATE & DOM RENDERING ==================== */
  const uiState = {
    busy: false,
    telemetryInFlight: false,
    liveEnabled: true,
    cpuHistory: [13.2, 14.0, 12.8, 14.6, 13.5, 13.9],
    uncheckedSelectionIds: new Set(),
    latestScan: null,
    latestPlan: null
  };

  function el(id) {
    return document.getElementById(id);
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function showBanner(message, tone) {
    const b = el("status-banner");
    b.textContent = message;
    b.className = "status-banner " + (tone === "warn" ? "banner-warn" : "banner-ok");
    b.hidden = false;
  }

  function renderSparkline() {
    const pts = uiState.cpuHistory.slice(-16);
    while (pts.length < 4) {
      pts.unshift(13.0);
    }
    const width = 240;
    const height = 36;
    const step = width / Math.max(1, pts.length - 1);
    const coords = pts.map(function (pct, idx) {
      const x = (idx * step).toFixed(1);
      const clamped = Math.max(2, Math.min(98, pct));
      const y = (height - (clamped / 100) * (height - 6) - 3).toFixed(1);
      return x + "," + y;
    });
    el("cpu-sparkline-line").setAttribute("points", coords.join(" "));
    el("cpu-sparkline-fill").setAttribute(
      "points",
      "0," + height + " " + coords.join(" ") + " " + width + "," + height
    );
  }

  function renderTelemetry(sample) {
    const cpuPct = (Number(sample.cpu_usage_permille || 0) / 10).toFixed(1);
    uiState.cpuHistory.push(Number(cpuPct));
    if (uiState.cpuHistory.length > 20) {
      uiState.cpuHistory.shift();
    }
    el("metric-cpu-text").textContent = cpuPct + "%";
    renderSparkline();

    const usedGib = (Number(sample.used_ram_mb || 0) / 1024).toFixed(1);
    const totalGib = (Number(sample.total_ram_mb || 0) / 1024).toFixed(1);
    const availGib = (Number(sample.available_ram_mb || 0) / 1024).toFixed(1);
    el("metric-ram-text").textContent = "空き " + availGib + " GiB (使用 " + usedGib + " / " + totalGib + " GiB)";

    el("metric-disk-text").textContent =
      sample.primary_disk_drive + ": 空き " + formatBytes(sample.primary_disk_free_bytes);

    const blocking = sample.blocking_creator_apps || [];
    if (blocking.length > 0) {
      el("metric-lock-text").textContent = "作業保護ロック中 (" + blocking.join(", ") + ")";
    } else {
      el("metric-lock-text").textContent = "制作ソフト非稼働 (安全に適用可)";
    }
    el("telemetry-sample-state").textContent = uiState.liveEnabled ? "リアルタイム計測中" : "更新一時停止中";
  }

  function renderCleanupTable(cleanupSummary) {
    const tbody = el("cleanup-files-tbody");
    clearNode(tbody);
    const entries = cleanupSummary.entries || [];
    if (entries.length === 0) {
      const tr = document.createElement("tr");
      const td = document.createElement("td");
      td.colSpan = 5;
      td.textContent = "現在、対象フォルダに一時ファイルはない。";
      tr.appendChild(td);
      tbody.appendChild(tr);
      return;
    }

    entries.forEach(function (entry) {
      const tr = document.createElement("tr");
      const isSafe = entry.disposition === "SafeToRecycle";
      const rawRule = (entry.disposition && entry.disposition.Protected)
        ? entry.disposition.Protected.rule
        : "自動保護";
      const ruleMap = {
        LOCKED_ACTIVE_FILE: "使用中ロック保護 (開いているファイルを維持)",
        PROTECTED_CREATOR_EXTENSION: "制作プロジェクト拡張子保護",
        PROTECTED_CREATOR_APP_DIR: "制作アプリ・ログイン領域保護",
        PROTECTED_SYSTEM_PATH: "Windowsシステム領域保護",
        NO_EXTENSION_SAFETY_SKIP: "拡張子なし安全保護",
        RECENT_SESSION_SCRATCH: "経過時間保護 (新しい一時ファイルを維持)",
        PATH_TRAVERSAL_GUARD: "経路安全保護",
        INVALID_EMPTY_PATH: "経路安全保護"
      };
      const ruleText = isSafe
        ? "ごみ箱へ安全移動 (復元可)"
        : (ruleMap[rawRule] || rawRule);

      const tdBadge = document.createElement("td");
      const span = document.createElement("span");
      span.className = "scope-tag " + (isSafe ? "scope-user" : "scope-admin");
      span.textContent = isSafe ? "整理対象" : "自動保護";
      tdBadge.appendChild(span);

      const tdPath = document.createElement("td");
      tdPath.className = "cell-path";
      tdPath.textContent = entry.path;

      const tdAge = document.createElement("td");
      tdAge.textContent = Math.floor(entry.age_hours / 24) + "日 (" + entry.age_hours + "時間)";

      const tdSize = document.createElement("td");
      tdSize.className = "num-col";
      tdSize.textContent = formatBytes(entry.size_bytes);

      const tdRule = document.createElement("td");
      tdRule.textContent = ruleText;

      tr.appendChild(tdBadge);
      tr.appendChild(tdPath);
      tr.appendChild(tdAge);
      tr.appendChild(tdSize);
      tr.appendChild(tdRule);
      tbody.appendChild(tr);
    });
  }

  function renderOpChecklist(containerId, ops, emptyText) {
    const box = el(containerId);
    clearNode(box);
    if (ops.length === 0) {
      const p = document.createElement("p");
      p.className = "op-empty-note";
      p.textContent = emptyText;
      box.appendChild(p);
      return;
    }

    ops.forEach(function (op) {
      const selId = opSelectionId(op);
      const meta = opDisplayMeta(op);
      const needsAdmin = opRequiresElevation(op);

      const row = document.createElement("div");
      row.className = "op-item";

      const label = document.createElement("label");
      label.className = "op-item-label";

      const chk = document.createElement("input");
      chk.type = "checkbox";
      chk.className = "op-checkbox";
      chk.checked = !uiState.uncheckedSelectionIds.has(selId);
      chk.dataset.selId = selId;
      chk.addEventListener("change", function () {
        if (chk.checked) {
          uiState.uncheckedSelectionIds.delete(selId);
        } else {
          uiState.uncheckedSelectionIds.add(selId);
        }
        updateActionButtonsState();
      });

      const copy = document.createElement("span");
      copy.className = "op-item-copy";

      const t = document.createElement("span");
      t.className = "op-item-title";
      t.textContent = meta.title;

      const b = document.createElement("span");
      b.className = "op-item-benefit";
      b.textContent = meta.benefit;

      const tech = document.createElement("span");
      tech.className = "op-item-tech";
      tech.textContent = "対象設定: " + meta.tech;

      copy.appendChild(t);
      copy.appendChild(b);
      copy.appendChild(tech);

      label.appendChild(chk);
      label.appendChild(copy);

      const tag = document.createElement("span");
      tag.className = "scope-tag " + (needsAdmin ? "scope-admin" : "scope-user");
      tag.textContent = needsAdmin ? "管理者許可" : "許可不要";

      row.appendChild(label);
      row.appendChild(tag);
      box.appendChild(row);
    });
  }

  function renderComparisonView(comparison, fallbackHw, cleanupSummary, plannedOpsCount) {
    const beforeCards = el("compare-before-cards");
    const afterCards = el("compare-after-cards");
    const tbody = el("compare-rows-tbody");
    clearNode(beforeCards);
    clearNode(afterCards);
    clearNode(tbody);

    let cmp = comparison;
    if (!cmp && fallbackHw) {
      const base = simBaseline(fallbackHw);
      if (cleanupSummary) {
        base.reclaimable_temp_bytes = Number(cleanupSummary.reclaimable_bytes || 0);
        base.reclaimable_temp_count = Number(cleanupSummary.safe_file_count || 0);
      }
      if (typeof plannedOpsCount === "number") {
        base.actionable_issue_count = plannedOpsCount;
      }
      const projected = Object.assign({}, base, {
        active_power_scheme_guid: NATURAL_BALANCED_GUID,
        active_pcie_lspm_ac: fallbackHw.on_battery ? null : 0,
        game_dvr_enabled: false,
        background_uwp_apps_enabled: false,
        desktop_transparency_enabled: false,
        windows_tips_enabled: false,
        start_menu_web_search_enabled: false,
        game_mode_enabled: true,
        impaired_ssd_trim_count: 0,
        pending_usb_selective_suspend_count: 0,
        tcp_autotuning_level: "normal",
        counterproductive_registry_issue_count: 0,
        reclaimable_temp_bytes: 0,
        reclaimable_temp_count: 0,
        actionable_issue_count: 0
      });
      cmp = simBuildComparison("適用後イメージ (未実行)", base.reclaimable_temp_bytes, fallbackHw.on_battery, base, projected);
      el("compare-tx-badge").textContent = "適用イメージプレビュー";
    } else if (cmp) {
      el("compare-tx-badge").textContent = "実測記録: " + cmp.tx_id;
    }

    if (!cmp) return;

    el("compare-freed-summary").textContent = "ごみ箱移動: " + formatBytes(cmp.freed_bytes);

    const highlightKeys = ["power", "win_defaults", "gamemode", "temp"];
    cmp.rows.forEach(function (row) {
      if (highlightKeys.includes(row.key)) {
        const bCard = document.createElement("div");
        bCard.className = "compare-mini-card";
        const bLbl = document.createElement("div");
        bLbl.className = "compare-mini-label";
        bLbl.textContent = row.label;
        const bVal = document.createElement("div");
        bVal.className = "compare-mini-val";
        bVal.textContent = row.before_value;
        bCard.appendChild(bLbl);
        bCard.appendChild(bVal);
        beforeCards.appendChild(bCard);

        const aCard = document.createElement("div");
        aCard.className = "compare-mini-card";
        const aLbl = document.createElement("div");
        aLbl.className = "compare-mini-label";
        aLbl.textContent = row.label;
        const aVal = document.createElement("div");
        aVal.className = "compare-mini-val";
        aVal.textContent = row.after_value;
        aCard.appendChild(aLbl);
        aCard.appendChild(aVal);
        afterCards.appendChild(aCard);
      }

      const tr = document.createElement("tr");
      const tdSt = document.createElement("td");
      const pill = document.createElement("span");
      pill.className = "scope-tag " + (row.changed ? "scope-user" : "scope-admin");
      pill.textContent = row.changed ? "改善" : "健全維持";
      tdSt.appendChild(pill);

      const tdLabel = document.createElement("td");
      tdLabel.textContent = row.label;
      const tdBefore = document.createElement("td");
      tdBefore.textContent = row.before_value;
      const tdAfter = document.createElement("td");
      tdAfter.textContent = row.after_value;
      const tdDelta = document.createElement("td");
      tdDelta.textContent = row.delta_summary;

      tr.appendChild(tdSt);
      tr.appendChild(tdLabel);
      tr.appendChild(tdBefore);
      tr.appendChild(tdAfter);
      tr.appendChild(tdDelta);
      tbody.appendChild(tr);
    });
  }

  function renderSafetyAndJournals(scan) {
    const jList = el("journal-history-list");
    clearNode(jList);
    const journals = scan.journal_history || [];
    el("nav-count-journals").textContent = String(journals.length);

    if (journals.length === 0) {
      const empty = document.createElement("div");
      empty.className = "journal-card";
      empty.textContent = "まだ設定変更の記録はない。最適化を実行すると、変更前のすべての設定値がここへ自動保存される。";
      jList.appendChild(empty);
    } else {
      journals.forEach(function (j) {
        const card = document.createElement("div");
        card.className = "journal-card";

        const head = document.createElement("div");
        head.className = "journal-head";

        const title = document.createElement("span");
        title.className = "journal-title";
        const isRolled = Boolean(j.rolled_back_unix_sec);
        const canUndo = !isRolled && (j.entries || []).length > 0;
        const stText = isRolled ? "元の設定へ復元済" : (canUndo ? "復元可能" : "ごみ箱移動のみ");
        title.textContent = "履歴 " + j.tx_id + " (" + stText + " / 記録設定数: " + (j.entries || []).length + ")";
        head.appendChild(title);

        if (canUndo) {
          const btn = document.createElement("button");
          btn.type = "button";
          btn.className = "btn btn-secondary";
          btn.textContent = "この変更を元に戻す";
          btn.addEventListener("click", function () {
            handleRollback(j.tx_id);
          });
          head.appendChild(btn);
        }

        const opsP = document.createElement("p");
        const legacyOpMap = {
          DisableGameDvrBackgroundCaptureOnly: "Windowsの自動ゲーム裏録画（Game DVR）をオフにする",
          DisableBackgroundUwpApps: "使っていない標準ストアアプリの裏動作をオフにする",
          DisableDesktopTransparencyBlur: "ウィンドウ背景の透明ぼかし描画（DWM負荷）をオフにする",
          DisableWindowsTipsAndSuggestions: "Windowsのおすすめ通知・ヒント診断の裏動作をオフにする",
          DisableStartMenuWebSearch: "スタートメニュー検索時のBing Web通信をオフにする",
          EnsureWindowsGameModeEnabled: "Windows ゲームモードを有効化して前景アプリへの自動最適化を活かす",
          EnableHagsForHighVramGpu: "大容量GPU向けの描画スケジューリング（HAGS）を有効にする",
          RepairTcpAutoTuningToNormal: "制限されていた通信速度の自動調整（TCP自動チューニング）を標準へ戻す",
          RepairMemoryManagementDefaults: "メモリ圧迫や終了遅延を招く逆効果なメモリ管理設定を標準へ戻す",
          RepairPowerThrottlingOverride: "CPUコア振り分けを妨げる電力スロットリング強制無効化を解除する",
          RepairGpuTdrDisabled: "無効化されていたGPUハング自動復旧（TDR）を標準へ戻す",
          RepairFullscreenOptimizations: "一括無効化されていたフルスクリーン最適化（FSO）を標準へ戻す"
        };
        const prettyOps = (j.applied_operations || []).map(function (item) {
          return legacyOpMap[item] || item;
        });
        opsP.textContent = "適用内容: " + (prettyOps.join(" / ") || "一時ファイル整理");

        const details = document.createElement("details");
        details.className = "progressive-details";
        const sum = document.createElement("summary");
        sum.className = "details-summary";
        sum.textContent = "保存されている技術ログ(JSON)を確認する";
        const pre = document.createElement("pre");
        pre.className = "journal-json";
        const cleanCopy = Object.assign({}, j);
        delete cleanCopy._sim_restore_hw;
        pre.textContent = JSON.stringify(cleanCopy, null, 2);
        details.appendChild(sum);
        details.appendChild(pre);

        card.appendChild(head);
        card.appendChild(opsP);
        card.appendChild(details);
        jList.appendChild(card);
      });
    }

    const fGrid = el("protection-badges-grid");
    clearNode(fGrid);
    (scan.protection_badges || []).forEach(function (b) {
      const card = document.createElement("div");
      card.className = "fence-badge-card";
      const h = document.createElement("h3");
      h.className = "sub-heading";
      h.textContent = b.title || b.category || "保護フェンス";
      card.appendChild(h);
      if (b.targets) {
        const tgt = document.createElement("p");
        tgt.className = "op-item-tech";
        tgt.textContent = "保護対象: " + b.targets;
        card.appendChild(tgt);
      }
      const p = document.createElement("p");
      p.textContent = b.description || b.detail || "";
      card.appendChild(p);
      fGrid.appendChild(card);
    });
  }

  function collectActiveSkipKeys(allOps) {
    const skips = [];
    const cleanOn = el("chk-pillar-clean").checked;
    const winOn = el("chk-pillar-win").checked;
    const buildOn = el("chk-pillar-build").checked;

    allOps.forEach(function (op) {
      const cat = opCategory(op);
      const sel = opSelectionId(op);
      if ((cat === "cleanup" && !cleanOn) ||
          (cat === "windows_defaults" && !winOn) ||
          (cat === "natural_build_tune" && !buildOn) ||
          uiState.uncheckedSelectionIds.has(sel)) {
        skips.push(sel);
      }
    });
    return skips;
  }

  function updateActionButtonsState() {
    const scan = uiState.latestScan;
    const plan = uiState.latestPlan;
    if (!scan || !plan) return;

    const blocked = typeof scan.preflight === "object" && scan.preflight.Blocked;
    const allOps = (plan.execution_plan && plan.execution_plan.operations) ? plan.execution_plan.operations : [];
    const skips = collectActiveSkipKeys(allOps);
    const activeOps = allOps.filter(function (op) { return !skips.includes(opSelectionId(op)); });
    const zeroUacOps = activeOps.filter(function (op) { return !opRequiresElevation(op); });
    const cleanOps = allOps.filter(function (op) { return opCategory(op) === "cleanup"; });
    const winOps = allOps.filter(function (op) {
      return opCategory(op) === "windows_defaults" && !uiState.uncheckedSelectionIds.has(opSelectionId(op));
    });
    const buildOps = allOps.filter(function (op) {
      return opCategory(op) === "natural_build_tune" && !uiState.uncheckedSelectionIds.has(opSelectionId(op));
    });

    el("btn-apply-recommended").disabled = uiState.busy || blocked || activeOps.length === 0;
    el("btn-apply-recommended").textContent =
      activeOps.length > 0
        ? "おすすめ最適化をまとめて適用 (" + activeOps.length + "件)"
        : "すべて最適な状態 (変更不要)";

    el("btn-apply-no-uac").disabled = uiState.busy || blocked || zeroUacOps.length === 0;
    el("btn-apply-no-uac").textContent =
      "管理者許可なしで整理・軽量化のみ (" + zeroUacOps.length + "件)";

    el("btn-run-clean-only").disabled = uiState.busy || blocked || cleanOps.length === 0;
    el("btn-run-win-only").disabled = uiState.busy || blocked || winOps.length === 0;
    el("btn-run-build-only").disabled = uiState.busy || blocked || buildOps.length === 0;
    el("btn-undo-latest").disabled = uiState.busy || blocked || !scan.latest_journal;
  }

  function renderFullDashboard(scan, plan) {
    uiState.latestScan = scan;
    uiState.latestPlan = plan;

    const bs = scan.build_summary;
    const allOps = (plan.execution_plan && plan.execution_plan.operations) ? plan.execution_plan.operations : [];
    el("nav-count-issues").textContent = String(allOps.length);

    const pill = el("readiness-pill");
    if (scan.readiness.level === "blocked_by_creator_apps" || scan.readiness.level === "BlockedByCreatorApps") {
      pill.textContent = "作業中ロック保護";
      pill.className = "state-pill pill-blocked";
    } else if (allOps.length === 0) {
      pill.textContent = "最適な状態";
      pill.className = "state-pill pill-ready";
    } else {
      pill.textContent = "おすすめ " + allOps.length + " 件";
      pill.className = "state-pill pill-action";
    }

    const advisories = (scan.readiness && scan.readiness.advisories) ? scan.readiness.advisories : [];
    const importantNotes = advisories
      .filter(function (a) { return a.severity === "warning" || a.severity === "notice"; })
      .map(function (a) { return a.message; });
    if (importantNotes.length > 0) {
      el("action-bar-summary").textContent = importantNotes.join(" / ");
    } else {
      el("action-bar-summary").textContent =
        "チェックが入っているおすすめ項目をまとめて安全に適用できる。管理者画面を出したくない場合は「管理者許可なしで整理・軽量化のみ」を選べる。";
    }

    el("build-headline").textContent = bs.headline_ja;
    el("spec-os-line").textContent = bs.os_line_ja;
    el("spec-cpu-line").textContent = bs.cpu_line_ja;
    el("spec-gpu-line").textContent = bs.gpu_line_ja;
    el("spec-mem-disk-line").textContent = bs.memory_storage_line_ja;
    el("spec-peripherals-line").textContent = bs.peripherals_line_ja;
    el("build-natural-policy").textContent = "このPCの方針: " + bs.natural_policy_ja;
    el("telemetry-security-note").textContent = bs.security_note_ja;

    const cs = scan.cleanup_summary;
    el("clean-pillar-summary").textContent =
      "ごみ箱へ移動可能: " + formatBytes(cs.reclaimable_bytes) + " (" + cs.safe_file_count + " 件) / " +
      "自動保護されたファイル: " + formatBytes(cs.protected_bytes) + " (" + cs.protected_file_count + " 件)。万一必要なファイルがあってもWindowsのごみ箱から戻せる。";
    renderCleanupTable(cs);

    const winOps = allOps.filter(function (op) { return opCategory(op) === "windows_defaults"; });
    el("badge-win-count").textContent =
      winOps.length > 0 ? "管理者許可なし・" + winOps.length + "件オフ可能" : "すべてオフ済";
    renderOpChecklist(
      "win-ops-list",
      winOps,
      "重くなりがちなWindows標準設定はすべてオフになっており、追加の変更は不要である。"
    );

    const buildOps = allOps.filter(function (op) { return opCategory(op) === "natural_build_tune"; });
    const buildNeedsAdmin = buildOps.some(opRequiresElevation);
    const buildBadge = el("badge-build-scope");
    buildBadge.className = "scope-tag " + (buildNeedsAdmin ? "scope-admin" : "scope-user");
    buildBadge.textContent =
      buildOps.length === 0
        ? "自然な最適状態"
        : (buildNeedsAdmin ? "パーツ適合・一部管理者許可 (" + buildOps.length + "件)" : "管理者許可なし (" + buildOps.length + "件)");
    renderOpChecklist(
      "build-ops-list",
      buildOps,
      "電源バランス・ゲームモード・GPU・USB・SSD・通信設定はすべてこのビルドに最適な状態である。"
    );

    const skippedList = el("build-skipped-list");
    clearNode(skippedList);
    const reasons = plan.skipped_reasons || [];
    if (reasons.length === 0) {
      const li = document.createElement("li");
      li.textContent = "無理なオーバークロックやWindowsセキュリティ無効化は設計上すべて除外されている。";
      skippedList.appendChild(li);
    } else {
      reasons.forEach(function (r) {
        const li = document.createElement("li");
        li.textContent = r;
        skippedList.appendChild(li);
      });
    }

    renderComparisonView(scan.latest_comparison, scan.hardware, cs, allOps.length);
    renderSafetyAndJournals(scan);
    updateActionButtonsState();
  }

  async function refreshAll() {
    const minAge = Number(el("select-temp-age").value || 72);
    try {
      const res = await apiScanAndPreview(minAge);
      renderFullDashboard(res.scan, res.plan);
      const sample = await apiPollTelemetry();
      renderTelemetry(sample);
    } catch (err) {
      showBanner("診断中にエラーが発生した: " + String(err && err.message ? err.message : err), "warn");
    }
  }

  async function handleExecute(preset, extraOnlyKeys, respectPillarChecks) {
    if (uiState.busy) return;
    const minAge = Number(el("select-temp-age").value || 72);
    const allOps =
      (uiState.latestPlan && uiState.latestPlan.execution_plan)
        ? uiState.latestPlan.execution_plan.operations
        : [];
    const skipKeys = respectPillarChecks
      ? collectActiveSkipKeys(allOps)
      : Array.from(uiState.uncheckedSelectionIds);

    uiState.busy = true;
    updateActionButtonsState();
    try {
      const res = await apiExecuteFilter({
        preset: preset,
        only_keys: extraOnlyKeys || [],
        skip_keys: skipKeys,
        min_temp_age_hours: minAge
      });
      const modeText = res.used_elevation ? "必要な項目のみ管理者許可で適用" : "管理者許可なしで適用";
      showBanner(
        "最適化が完了した（" + modeText + " / ごみ箱移動: " + formatBytes(res.freed_bytes) + "）。いつでも「元の設定に戻す」から復元できる。",
        "ok"
      );
      await refreshAll();
    } catch (err) {
      showBanner(String(err && err.message ? err.message : err), "warn");
    } finally {
      uiState.busy = false;
      updateActionButtonsState();
    }
  }

  async function handleRollback(txId) {
    if (uiState.busy) return;
    uiState.busy = true;
    updateActionButtonsState();
    try {
      const res = await apiRollback(txId);
      showBanner(
        "履歴 " + res.tx_id + " から " + res.restored_count + " 個の設定を変更前の状態へ正確に戻した。",
        "ok"
      );
      await refreshAll();
    } catch (err) {
      showBanner(String(err && err.message ? err.message : err), "warn");
    } finally {
      uiState.busy = false;
      updateActionButtonsState();
    }
  }

  /* ==================== ACCESSIBLE TABS & SPLIT SLIDER ==================== */
  function activateTab(tabKey, focusTab) {
    const tabs = [
      { key: "easy", btn: el("tab-btn-easy"), panel: el("panel-easy") },
      { key: "compare", btn: el("tab-btn-compare"), panel: el("panel-compare") },
      { key: "safety", btn: el("tab-btn-safety"), panel: el("panel-safety") }
    ];
    tabs.forEach(function (t) {
      const active = t.key === tabKey;
      t.btn.setAttribute("aria-selected", active ? "true" : "false");
      t.btn.tabIndex = active ? 0 : -1;
      t.panel.hidden = !active;
      if (active && focusTab) {
        t.btn.focus();
      }
    });
  }

  function updateCompareSplit(rawVal) {
    const clamped = Math.max(0, Math.min(100, Number(rawVal)));
    const snapped = Math.round(clamped / 5) * 5;
    const stage = document.querySelector("[data-part='BP-COMPARE-STAGE']");
    if (stage) {
      stage.setAttribute("data-split", String(snapped));
    }
    el("compare-split-range").value = String(snapped);
    el("compare-split-text").textContent = snapped + "%";
  }

  function bindEvents() {
    if (!tauriInvoke) {
      el("standalone-sim-bar").hidden = false;
      el("sim-profile-select").addEventListener("change", function (ev) {
        simStore.activeKey = ev.target.value;
        uiState.uncheckedSelectionIds.clear();
        el("status-banner").hidden = true;
        refreshAll();
      });
    }

    const tabOrder = ["easy", "compare", "safety"];
    tabOrder.forEach(function (key, idx) {
      const btn = el("tab-btn-" + key);
      btn.addEventListener("click", function () {
        activateTab(key, false);
      });
      btn.addEventListener("keydown", function (ev) {
        if (ev.key === "ArrowRight") {
          ev.preventDefault();
          activateTab(tabOrder[(idx + 1) % tabOrder.length], true);
        } else if (ev.key === "ArrowLeft") {
          ev.preventDefault();
          activateTab(tabOrder[(idx - 1 + tabOrder.length) % tabOrder.length], true);
        } else if (ev.key === "Home") {
          ev.preventDefault();
          activateTab(tabOrder[0], true);
        } else if (ev.key === "End") {
          ev.preventDefault();
          activateTab(tabOrder[tabOrder.length - 1], true);
        }
      });
    });

    el("btn-live-toggle").addEventListener("click", function () {
      uiState.liveEnabled = !uiState.liveEnabled;
      const btn = el("btn-live-toggle");
      btn.setAttribute("aria-pressed", uiState.liveEnabled ? "true" : "false");
      btn.textContent = uiState.liveEnabled ? "負荷更新: オン" : "負荷更新: 停止中";
      el("telemetry-sample-state").textContent = uiState.liveEnabled ? "リアルタイム計測中" : "更新一時停止中";
    });

    el("btn-rescan").addEventListener("click", function () {
      if (uiState.busy) return;
      refreshAll();
    });

    el("select-temp-age").addEventListener("change", function () {
      if (uiState.busy) return;
      refreshAll();
    });

    ["chk-pillar-clean", "chk-pillar-win", "chk-pillar-build"].forEach(function (id) {
      el(id).addEventListener("change", updateActionButtonsState);
    });

    el("btn-apply-recommended").addEventListener("click", function () {
      handleExecute("recommended_all", null, true);
    });
    el("btn-apply-no-uac").addEventListener("click", function () {
      handleExecute("quick_hygiene_no_uac", null, true);
    });
    el("btn-undo-latest").addEventListener("click", function () {
      handleRollback(null);
    });
    el("btn-run-clean-only").addEventListener("click", function () {
      handleExecute("quick_hygiene_no_uac", ["temp"], false);
    });
    el("btn-run-win-only").addEventListener("click", function () {
      handleExecute("windows_defaults_only", null, false);
    });
    el("btn-run-build-only").addEventListener("click", function () {
      handleExecute("natural_build_only", null, false);
    });

    const splitRange = el("compare-split-range");
    splitRange.addEventListener("input", function () {
      updateCompareSplit(splitRange.value);
    });

    const viewport = el("compare-viewport");
    let dragging = false;
    viewport.addEventListener("pointerdown", function (ev) {
      dragging = true;
      if (viewport.setPointerCapture) {
        viewport.setPointerCapture(ev.pointerId);
      }
      const rect = viewport.getBoundingClientRect();
      if (rect.width > 0) {
        updateCompareSplit(((ev.clientX - rect.left) / rect.width) * 100);
      }
    });
    viewport.addEventListener("pointermove", function (ev) {
      if (!dragging) return;
      const rect = viewport.getBoundingClientRect();
      if (rect.width > 0) {
        updateCompareSplit(((ev.clientX - rect.left) / rect.width) * 100);
      }
    });
    viewport.addEventListener("pointerup", function () {
      dragging = false;
    });
    viewport.addEventListener("pointercancel", function () {
      dragging = false;
    });

    el("btn-fence-check").addEventListener("click", function () {
      const p = el("fence-test-path").value;
      const age = Number(el("fence-test-age").value || 0);
      const minAge = Number(el("select-temp-age").value || 72);
      const locked = el("fence-test-locked").checked;
      const res = classifyFileFence(p, age, minAge, locked);
      const out = el("fence-test-output");
      out.textContent = res.safe
        ? "判定結果: 整理対象 — " + res.rule
        : "判定結果: 自動保護 (削除しない) — " + res.rule;
    });

    setInterval(function () {
      if (!uiState.liveEnabled || uiState.busy || uiState.telemetryInFlight || document.hidden) return;
      uiState.telemetryInFlight = true;
      apiPollTelemetry()
        .then(renderTelemetry)
        .catch(function () {})
        .finally(function () {
          uiState.telemetryInFlight = false;
        });
    }, 2000);
  }

  document.addEventListener("DOMContentLoaded", function () {
    bindEvents();
    updateCompareSplit(50);
    el("btn-fence-check").click();
    refreshAll();
  });
})();
