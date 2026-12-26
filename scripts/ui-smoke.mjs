import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
const UI_DIR = path.join(REPO_ROOT, "ui");
const CHROME_BIN = process.env.CHROME_BIN || "/usr/bin/google-chrome";

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".mjs": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".ico": "image/x-icon",
  ".json": "application/json; charset=utf-8",
};

function startStaticServer(rootDir) {
  return new Promise((resolve, reject) => {
    const server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url || "/", "http://127.0.0.1");
      let relPath = decodeURIComponent(reqUrl.pathname);
      if (relPath === "/favicon.ico") {
        res.writeHead(204);
        res.end();
        return;
      }
      if (relPath === "/") relPath = "/index.html";
      const candidate = path.resolve(rootDir, "." + relPath);
      if (candidate !== rootDir && !candidate.startsWith(rootDir + path.sep)) {
        res.writeHead(403, { "Content-Type": "text/plain; charset=utf-8" });
        res.end("Forbidden");
        return;
      }
      fs.readFile(candidate, (err, data) => {
        if (err) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          res.end("Not Found");
          return;
        }
        const ext = path.extname(candidate).toLowerCase();
        const contentType = MIME_TYPES[ext] || "application/octet-stream";
        res.writeHead(200, {
          "Content-Type": contentType,
          "Cache-Control": "no-store",
        });
        res.end(data);
      });
    });
    server.on("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        reject(new Error("Failed to bind loopback HTTP server"));
        return;
      }
      resolve({ server, url: `http://127.0.0.1:${addr.port}/` });
    });
  });
}

function launchChrome(userDataDir) {
  return new Promise((resolve, reject) => {
    const args = [
      "--headless=new",
      "--no-sandbox",
      "--disable-dev-shm-usage",
      "--remote-debugging-port=0",
      `--user-data-dir=${userDataDir}`,
      "--disable-gpu",
      "--no-first-run",
      "--no-default-browser-check",
      "about:blank",
    ];
    const proc = spawn(CHROME_BIN, args, {
      stdio: ["ignore", "ignore", "pipe"],
      detached: true,
    });
    let stderr = "";
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        try {
          process.kill(-proc.pid, "SIGKILL");
        } catch {
          try {
            proc.kill("SIGKILL");
          } catch {
            // Process may have already exited.
          }
        }
        reject(new Error(`Timed out waiting for Chrome DevTools port. stderr:\n${stderr}`));
      }
    }, 15000);

    proc.on("error", (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    proc.on("exit", (code, signal) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(
          new Error(
            `Chrome exited early (code=${code}, signal=${signal}). stderr:\n${stderr}`
          )
        );
      }
    });

    proc.stderr.setEncoding("utf8");
    proc.stderr.on("data", (chunk) => {
      stderr += chunk;
      const match = stderr.match(/DevTools listening on ws:\/\/127\.0\.0\.1:(\d+)\//);
      if (match && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ proc, port: Number(match[1]) });
      }
    });
  });
}

async function fetchPageWebSocketUrl(port) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json/list`);
      if (res.ok) {
        const targets = await res.json();
        const page = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
        if (page) return page.webSocketDebuggerUrl;
      }
    } catch {
      // DevTools HTTP endpoint may still be starting.
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error(`No inspectable Chrome page target found on port ${port}`);
}

function createCdpClient(wsUrl) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(wsUrl);
    let nextId = 1;
    const pending = new Map();
    const listeners = new Map();

    ws.addEventListener("open", () => {
      resolve({
        send(method, params = {}) {
          const id = nextId++;
          return new Promise((res, rej) => {
            pending.set(id, { res, rej, method });
            ws.send(JSON.stringify({ id, method, params }));
          });
        },
        on(eventName, handler) {
          if (!listeners.has(eventName)) listeners.set(eventName, []);
          listeners.get(eventName).push(handler);
        },
        close() {
          if (ws.readyState === WebSocket.OPEN || ws.readyState === WebSocket.CONNECTING) {
            ws.close();
          }
        },
      });
    });

    ws.addEventListener("error", (ev) => {
      reject(new Error(`CDP WebSocket error: ${ev.message || "connection failed"}`));
    });

    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(String(ev.data));
      if (msg.id) {
        const entry = pending.get(msg.id);
        if (!entry) return;
        pending.delete(msg.id);
        if (msg.error) {
          entry.rej(new Error(`CDP ${entry.method} failed: ${msg.error.message}`));
        } else {
          entry.res(msg.result);
        }
        return;
      }
      if (msg.method && listeners.has(msg.method)) {
        for (const fn of listeners.get(msg.method)) {
          fn(msg.params || {});
        }
      }
    });

    ws.addEventListener("close", () => {
      for (const [, entry] of pending) {
        entry.rej(new Error(`CDP connection closed before ${entry.method} completed`));
      }
      pending.clear();
    });
  });
}

function buildTauriMockScript() {
  return `(() => {
    const invoked = [];
    const balancedGuid = "381b4222-f694-41f0-9685-ff5bb260df2e";
    const saverGuid = "a1841308-3541-4fab-bc81-f71556f20b4a";
    const hw = {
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
        {
          drive_letter: "C",
          kind: "NvmeSsd",
          trim_disabled: false,
          total_bytes: 2000000000000,
          free_bytes: 842000000000
        }
      ],
      on_battery: false,
      has_battery: false,
      running_processes: ["explorer.exe"],
      active_services: [],
      usb_audio_hub_ids: [],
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
      tcp_autotuning_level: "normal",
      mmcss_network_throttling_index: null,
      memory_disable_paging_executive_enabled: false,
      memory_large_system_cache_enabled: false,
      memory_clear_pagefile_at_shutdown_enabled: false,
      power_throttling_off_enabled: false,
      gpu_tdr_level: null,
      fso_globally_disabled: false,
      active_power_scheme_guid: saverGuid,
      active_pcie_lspm_ac: 2,
      active_hdd_spindown_ac_seconds: null,
      total_ram_mb: 65536,
      available_ram_mb: 44032,
      has_scanned_temp: true,
      scanned_temp_min_age_hours: 72,
      reclaimable_temp_count: 1,
      reclaimable_temp_bytes: 104857600
    };

    const planOps = [
      { CleanExpiredSafeTemp: { min_age_hours: 72 } },
      "DisableGameDvrBackgroundCaptureOnly",
      "EnsureWindowsGameModeEnabled",
      { ApplyPowerProfile: { profile: "X3dBalancedKeepParking" } }
    ];

    const comparison = {
      tx_id: "tx-smoke-1",
      freed_bytes: 104857600,
      resolved_issue_count: 4,
      before: {
        active_power_scheme_guid: saverGuid,
        active_pcie_lspm_ac: 2,
        active_hdd_spindown_ac_seconds: null,
        game_dvr_enabled: true,
        background_uwp_apps_enabled: true,
        desktop_transparency_enabled: true,
        windows_tips_enabled: true,
        start_menu_web_search_enabled: true,
        game_mode_enabled: false,
        hags_enabled: false,
        impaired_ssd_trim_count: 0,
        pending_usb_selective_suspend_count: 0,
        tcp_autotuning_level: "normal",
        mmcss_network_throttling_index: null,
        counterproductive_registry_issue_count: 0,
        reclaimable_temp_bytes: 104857600,
        reclaimable_temp_count: 1,
        actionable_issue_count: 4
      },
      after: {
        active_power_scheme_guid: balancedGuid,
        active_pcie_lspm_ac: 0,
        active_hdd_spindown_ac_seconds: null,
        game_dvr_enabled: false,
        background_uwp_apps_enabled: false,
        desktop_transparency_enabled: false,
        windows_tips_enabled: false,
        start_menu_web_search_enabled: false,
        game_mode_enabled: true,
        hags_enabled: false,
        impaired_ssd_trim_count: 0,
        pending_usb_selective_suspend_count: 0,
        tcp_autotuning_level: "normal",
        mmcss_network_throttling_index: null,
        counterproductive_registry_issue_count: 0,
        reclaimable_temp_bytes: 0,
        reclaimable_temp_count: 0,
        actionable_issue_count: 0
      },
      rows: [
        {
          key: "power",
          label: "電源プラン・自然ブースト",
          before_value: "省電力 (性能制限)",
          after_value: "標準バランス (自然ブースト)",
          delta_summary: "自然な自動ブーストへ調整",
          changed: true
        },
        {
          key: "temp",
          label: "古い一時ファイル・クラッシュ記録",
          before_value: "100.0 MiB (1 件)",
          after_value: "0.0 MiB (0 件)",
          delta_summary: "-100.0 MiB ごみ箱へ移動",
          changed: true
        }
      ]
    };

    const mockInvoke = async (cmd, _args) => {
      invoked.push(cmd);
      switch (cmd) {
        case "scan_system":
          return {
            hardware: hw,
            build_summary: {
              archetype: "amd_x3d_creator_rig",
              headline_ja: "AMD 3D V-Cache 配信・ゲーム向けデスクトップ",
              os_line_ja: "Windows 11 26H2 (Build 26300) / AC電源",
              cpu_line_ja: "AMD Ryzen 9 7950X3D 16-Core Processor (32スレッド)",
              gpu_line_ja: "NVIDIA GeForce RTX 4060 (8.0 GiB VRAM / HAGS: 無効)",
              memory_storage_line_ja: "メモリ 64.0 GiB / C: NVMe SSD (空き 784.2 GiB)",
              peripherals_line_ja: "USB音響・ASIO保護・ペンタブ・液タブ保護",
              natural_policy_ja: "標準バランスとゲームモードで自然な自動ブーストを引き出す。",
              security_note_ja: "Windows Defender・ポリシー領域非干渉 / 公式APIのみ",
              cleanup_action_count: 1,
              windows_default_action_count: 1,
              natural_build_action_count: 2,
              zero_uac_action_count: 3
            },
            preflight: "Clear",
            readiness: {
              level: "action_recommended",
              advisories: []
            },
            protection_badges: [
              {
                id: "security_harmony",
                rule_id: "PROTECT_WINDOWS_SECURITY_HARMONY",
                title: "Windows セキュリティ・Defender 非干渉保証",
                targets: "Microsoft Defender, SmartScreen, Policies領域",
                description: "セキュリティ機能やポリシー領域には一切触れない。"
              }
            ],
            cleanup_summary: {
              reclaimable_bytes: 104857600,
              protected_bytes: 88080384,
              safe_file_count: 1,
              protected_file_count: 1,
              entries: [
                {
                  path: "C:\\\\Users\\\\Creator\\\\AppData\\\\Local\\\\Temp\\\\old_installer.tmp",
                  size_bytes: 104857600,
                  age_hours: 120,
                  is_locked: false,
                  disposition: "SafeToRecycle"
                },
                {
                  path: "C:\\\\Users\\\\Creator\\\\AppData\\\\Local\\\\Temp\\\\rig_autosave.cmo3",
                  size_bytes: 88080384,
                  age_hours: 180,
                  is_locked: false,
                  disposition: { Protected: { rule: "PROTECTED_CREATOR_EXTENSION" } }
                }
              ]
            },
            last_committed_tx_id: null,
            latest_journal: null,
            journal_history: [],
            latest_comparison: null
          };
        case "preview_plan":
        case "preview_filtered_plan":
          return {
            preflight: "Clear",
            execution_plan: {
              protocol_version: 1,
              tx_id: "tx-smoke-preview",
              operations: planOps
            },
            skipped_reasons: ["モニターのカラープロファイル(ICC)は色味保護のため変更しない。"],
            requires_elevation: true
          };
        case "poll_live_telemetry":
          return {
            sampled_unix_ms: Date.now(),
            cpu_usage_permille: 142,
            total_ram_mb: 65536,
            used_ram_mb: 21504,
            available_ram_mb: 44032,
            memory_load_percent: 33,
            primary_disk_drive: "C",
            primary_disk_free_bytes: 842000000000,
            primary_disk_total_bytes: 2000000000000,
            on_battery: false,
            blocking_creator_apps: []
          };
        case "execute_one_click":
        case "execute_selected":
          return {
            tx_id: "tx-smoke-1",
            freed_bytes: 104857600,
            used_elevation: false,
            events: [],
            journal: null,
            comparison
          };
        case "rollback_last":
          return {
            tx_id: "tx-smoke-1",
            restored_count: 1,
            used_elevation: false,
            events: []
          };
        case "get_latest_journal":
          return null;
        case "list_journals":
          return [];
        case "get_latest_comparison":
          return null;
        default:
          throw new Error("Unexpected Tauri invoke command in ui-smoke: " + String(cmd));
      }
    };

    window.__LAMINAR_SMOKE_INVOKED__ = invoked;
    window.__TAURI_INTERNALS__ = { invoke: mockInvoke };
    // ui/app.js binds window.__TAURI__.core.invoke when withGlobalTauri is enabled.
    window.__TAURI__ = {
      core: {
        invoke: (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args)
      }
    };
  })();`;
}

async function evaluate(cdp, expression) {
  const res = await cdp.send("Runtime.evaluate", {
    expression,
    awaitPromise: true,
    returnByValue: true,
  });
  if (res.exceptionDetails) {
    throw new Error(
      `Runtime.evaluate exception: ${res.exceptionDetails.text || JSON.stringify(res.exceptionDetails)}`
    );
  }
  return res.result ? res.result.value : undefined;
}

async function main() {
  if (!fs.existsSync(CHROME_BIN)) {
    throw new Error(`Chrome binary not found at ${CHROME_BIN} (override via CHROME_BIN)`);
  }
  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), "laminar-ui-smoke-"));
  let server;
  let chromeProc;
  let cdp;

  try {
    const started = await startStaticServer(UI_DIR);
    server = started.server;
    const launched = await launchChrome(userDataDir);
    chromeProc = launched.proc;
    const wsUrl = await fetchPageWebSocketUrl(launched.port);
    cdp = await createCdpClient(wsUrl);

    const runtimeExceptions = [];
    const consoleErrors = [];
    const logErrors = [];

    cdp.on("Runtime.exceptionThrown", (params) => {
      const desc =
        params.exceptionDetails?.exception?.description ||
        params.exceptionDetails?.text ||
        JSON.stringify(params);
      runtimeExceptions.push(desc);
    });
    cdp.on("Runtime.consoleAPICalled", (params) => {
      if (params.type === "error") {
        const text = (params.args || []).map((a) => a.value ?? a.description ?? a.type).join(" ");
        consoleErrors.push(text);
      }
    });
    cdp.on("Log.entryAdded", (params) => {
      if (params.entry?.level === "error") {
        const suffix = params.entry.url ? ` (${params.entry.url})` : "";
        logErrors.push(`${params.entry.source}: ${params.entry.text}${suffix}`);
      }
    });

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Log.enable");

    await cdp.send("Page.addScriptToEvaluateOnNewDocument", {
      source: buildTauriMockScript(),
    });

    const loadPromise = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("Timed out waiting for Page.loadEventFired")), 15000);
      cdp.on("Page.loadEventFired", () => {
        clearTimeout(timer);
        resolve();
      });
    });

    await cdp.send("Page.navigate", { url: started.url });
    await loadPromise;

    const deadline = Date.now() + 10000;
    let ready = false;
    while (Date.now() < deadline) {
      ready = await evaluate(
        cdp,
        `(() => {
          const pill = document.getElementById("readiness-pill");
          const cpu = document.getElementById("metric-cpu-text");
          const inv = window.__LAMINAR_SMOKE_INVOKED__ || [];
          return Boolean(
            pill &&
            pill.textContent !== "診断中" &&
            cpu &&
            cpu.textContent !== "0.0%" &&
            inv.includes("scan_system") &&
            inv.includes("preview_filtered_plan") &&
            inv.includes("poll_live_telemetry")
          );
        })()`
      );
      if (ready) break;
      await new Promise((r) => setTimeout(r, 100));
    }
    assert.equal(ready, true, "Timed out waiting for Laminar UI initial Tauri IPC render");

    const snapshot = await evaluate(
      cdp,
      `(() => {
        const text = (id) => (document.getElementById(id)?.textContent || "").trim();
        const hidden = (id) => Boolean(document.getElementById(id)?.hidden);
        return {
          title: document.title,
          brandTitle: text("brand-title") || (document.querySelector(".brand-title")?.textContent || "").trim(),
          invoked: window.__LAMINAR_SMOKE_INVOKED__ || [],
          simBarHidden: hidden("standalone-sim-bar"),
          readinessPill: text("readiness-pill"),
          buildHeadline: text("build-headline"),
          specOs: text("spec-os-line"),
          specCpu: text("spec-cpu-line"),
          specGpu: text("spec-gpu-line"),
          specMemDisk: text("spec-mem-disk-line"),
          metricCpu: text("metric-cpu-text"),
          metricRam: text("metric-ram-text"),
          metricDisk: text("metric-disk-text"),
          metricLock: text("metric-lock-text"),
          sparklinePoints: document.getElementById("cpu-sparkline-line")?.getAttribute("points") || "",
          applyRecommendedText: text("btn-apply-recommended"),
          applyRecommendedDisabled: Boolean(document.getElementById("btn-apply-recommended")?.disabled),
          applyNoUacDisabled: Boolean(document.getElementById("btn-apply-no-uac")?.disabled),
          cleanupRows: document.querySelectorAll("#cleanup-files-tbody tr").length,
          winOpsCount: document.querySelectorAll("#win-ops-list .op-item").length,
          buildOpsCount: document.querySelectorAll("#build-ops-list .op-item").length,
          compareRows: document.querySelectorAll("#compare-rows-tbody tr").length,
          fenceBadges: document.querySelectorAll("#protection-badges-grid .fence-badge-card").length,
          fenceTestOutput: text("fence-test-output"),
          bannerHidden: hidden("status-banner"),
          bannerText: text("status-banner")
        };
      })()`
    );

    // Exercise tab switching to confirm panels toggle cleanly without runtime errors.
    const tabCheck = await evaluate(
      cdp,
      `(() => {
        const clickAndState = (btnId, panelId) => {
          document.getElementById(btnId).click();
          return !document.getElementById(panelId).hidden;
        };
        const compareVisible = clickAndState("tab-btn-compare", "panel-compare");
        const safetyVisible = clickAndState("tab-btn-safety", "panel-safety");
        const easyVisible = clickAndState("tab-btn-easy", "panel-easy");
        return { compareVisible, safetyVisible, easyVisible };
      })()`
    );

    assert.equal(runtimeExceptions.length, 0, `Runtime exceptions: ${runtimeExceptions.join(" | ")}`);
    assert.equal(consoleErrors.length, 0, `Console errors: ${consoleErrors.join(" | ")}`);
    assert.equal(logErrors.length, 0, `Browser log errors: ${logErrors.join(" | ")}`);

    assert.ok(snapshot.invoked.includes("scan_system"), "scan_system was not invoked");
    assert.ok(snapshot.invoked.includes("preview_filtered_plan"), "preview_filtered_plan was not invoked");
    assert.ok(snapshot.invoked.includes("poll_live_telemetry"), "poll_live_telemetry was not invoked");
    assert.equal(snapshot.simBarHidden, true, "standalone-sim-bar should stay hidden when Tauri mock is active");
    assert.equal(snapshot.brandTitle, "Laminar", "brand title mismatch");
    assert.equal(snapshot.bannerHidden, true, `unexpected error banner: ${snapshot.bannerText}`);
    assert.ok(snapshot.buildHeadline.includes("AMD 3D V-Cache"), `unexpected headline: ${snapshot.buildHeadline}`);
    assert.notEqual(snapshot.specOs, "確認中", "spec-os-line not populated");
    assert.notEqual(snapshot.specCpu, "確認中", "spec-cpu-line not populated");
    assert.notEqual(snapshot.specGpu, "確認中", "spec-gpu-line not populated");
    assert.notEqual(snapshot.specMemDisk, "確認中", "spec-mem-disk-line not populated");
    assert.equal(snapshot.metricCpu, "14.2%", `unexpected CPU metric: ${snapshot.metricCpu}`);
    assert.ok(snapshot.metricRam.includes("空き"), "metric-ram-text not populated");
    assert.ok(snapshot.metricDisk.includes("C:"), "metric-disk-text not populated");
    assert.ok(snapshot.sparklinePoints.length > 0, "sparkline points empty");
    assert.equal(snapshot.applyRecommendedDisabled, false, "apply-recommended button should be enabled");
    assert.equal(snapshot.applyNoUacDisabled, false, "apply-no-uac button should be enabled");
    assert.equal(snapshot.cleanupRows, 2, "expected 2 cleanup table rows");
    assert.equal(snapshot.winOpsCount, 1, "expected 1 windows default op");
    assert.equal(snapshot.buildOpsCount, 2, "expected 2 natural build ops");
    assert.ok(snapshot.compareRows >= 4, `expected compare rows >= 4, got ${snapshot.compareRows}`);
    assert.equal(snapshot.fenceBadges, 1, "expected 1 protection badge card");
    assert.ok(snapshot.fenceTestOutput.includes("自動保護"), `unexpected fence output: ${snapshot.fenceTestOutput}`);
    assert.deepEqual(tabCheck, { compareVisible: true, safetyVisible: true, easyVisible: true });

    console.log(
      `[laminar] ui-smoke: PASS (invoked=${snapshot.invoked.join(",")}, cleanup=${snapshot.cleanupRows}, winOps=${snapshot.winOpsCount}, buildOps=${snapshot.buildOpsCount}, compareRows=${snapshot.compareRows}, badges=${snapshot.fenceBadges})`
    );
  } finally {
    if (cdp) cdp.close();
    if (chromeProc && chromeProc.pid) {
      if (chromeProc.exitCode === null) {
        const exited = new Promise((resolve) => {
          chromeProc.once("exit", resolve);
          setTimeout(resolve, 2000).unref();
        });
        try {
          process.kill(-chromeProc.pid, "SIGKILL");
        } catch {
          try {
            chromeProc.kill("SIGKILL");
          } catch {
            // Process may have already exited.
          }
        }
        await exited;
      } else {
        try {
          process.kill(-chromeProc.pid, "SIGKILL");
        } catch {
          // Process group already gone.
        }
      }
    }
    if (server) {
      await new Promise((resolve) => server.close(resolve));
    }
    fs.rmSync(userDataDir, {
      recursive: true,
      force: true,
      maxRetries: 10,
      retryDelay: 100,
    });
  }
}

main().catch((err) => {
  console.error(`[laminar] ui-smoke: FAIL: ${err && err.stack ? err.stack : err}`);
  process.exit(1);
});
