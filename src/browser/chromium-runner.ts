import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { startDeliveryServer } from "./delivery-server.ts";
import type { DeliveryMode, DeliveryServerOptions } from "./delivery-server.ts";

interface CdpWebSocket {
  addEventListener: (type: string, listener: (ev: { data?: string }) => void) => void;
  send: (data: string) => void;
  close: () => void;
}

interface CdpWebSocketCtor {
  new (url: string): CdpWebSocket;
}

export interface ChromiumTrialResult {
  condition: string;
  deliveryMode: DeliveryMode;
  cacheState: "cold" | "warm";
  trialIndex: number;
  ok: boolean;
  error: string | null;
  exitCode: number;
  checksum: string | null;
  muldivCalls: number | null;
  muldivWasmCalls: number;
  doneMarkerSeen: boolean;
  firstResponseMs: number | null;
  guestDurationMs: number | null;
  totalPageMs: number | null;
  totalWallClockMs: number;
  eagerDllCount: number;
  serverTransfer: {
    requests: number;
    okCount: number;
    notFoundCount: number;
    bytesSent: number;
    filesServed: string[];
    filesNotFound: string[];
  };
  browserTransfer: {
    requests: number;
    encodedBytes: number;
    cachedRequests: number;
    failedRequests: number;
  };
  stdoutSnippet: string;
}

export interface NegativeTestResult {
  name: string;
  passed: boolean;
  expected: string;
  actual: string;
  http404Observed: boolean;
  details: Record<string, unknown>;
}

export interface BrowserEvalReport {
  schemaVersion: 1;
  kind: "chromium_execute_eval";
  timestamp: string;
  chromeBin: string;
  chromeVersion: string;
  executeOutDir: string;
  specializedDistDir: string;
  trials: ChromiumTrialResult[];
  summary: Record<
    string,
    {
      count: number;
      passCount: number;
      failCount: number;
      medianServerBytes: number;
      medianBrowserEncodedBytes: number;
      medianFirstResponseMs: number | null;
      medianGuestDurationMs: number | null;
      medianTotalWallClockMs: number;
      checksums: string[];
    }
  >;
  negativeTests: NegativeTestResult[];
  allPassed: boolean;
}

function findChromeBinary(explicitBin?: string): { bin: string; version: string } {
  const candidates = [
    explicitBin,
    process.env.WINECUTE_CHROME_BIN,
    "google-chrome",
    "google-chrome-stable",
    "chromium",
    "chromium-browser",
  ].filter((v): v is string => Boolean(v));

  for (const bin of candidates) {
    const res = spawnSync(bin, ["--version"], { encoding: "utf8" });
    if (res.status === 0 && res.stdout) {
      return { bin, version: res.stdout.trim() };
    }
  }
  throw new Error(`No Chromium/Chrome binary found (tried: ${candidates.join(", ")})`);
}

async function waitFor<T>(fn: () => Promise<T | null | undefined | false>, timeoutMs: number, intervalMs = 50): Promise<T> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    const val = await fn();
    if (val) return val;
    await new Promise((r) => setTimeout(r, intervalMs));
  }
  throw new Error(`Timed out after ${timeoutMs}ms`);
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 1 ? sorted[mid]! : (sorted[mid - 1]! + sorted[mid]!) / 2;
}

function parseProbeStdout(stdout: string): {
  checksum: string | null;
  muldivCalls: number | null;
  doneMarkerSeen: boolean;
} {
  const checksumMatch = stdout.match(/CHECKSUM=(0x[0-9a-fA-F]+)/);
  const muldivMatch = stdout.match(/MULDIV_CALLS=(\d+)/);
  const doneMarkerSeen = stdout.includes("WINECUTE_PROBE_DONE");
  return {
    checksum: checksumMatch ? checksumMatch[1]!.toLowerCase() : null,
    muldivCalls: muldivMatch ? Number(muldivMatch[1]) : null,
    doneMarkerSeen,
  };
}

interface CdpSession {
  send: (method: string, params?: Record<string, unknown>, sessionId?: string) => Promise<Record<string, unknown>>;
  onEvent: (handler: (method: string, params: Record<string, unknown>, sessionId?: string) => void) => void;
  close: () => void;
}

async function connectCdp(wsUrl: string): Promise<CdpSession> {
  const WebSocketImpl = (globalThis as unknown as { WebSocket?: CdpWebSocketCtor }).WebSocket;
  if (!WebSocketImpl) {
    throw new Error("Node 22 built-in globalThis.WebSocket is required for CDP");
  }
  const ws = new WebSocketImpl(wsUrl);
  await new Promise<void>((resolve, reject) => {
    ws.addEventListener("open", () => resolve());
    ws.addEventListener("error", () => reject(new Error(`CDP WebSocket error connecting to ${wsUrl}`)));
  });

  let nextId = 0;
  const pending = new Map<number, { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }>();
  const listeners: Array<(method: string, params: Record<string, unknown>, sessionId?: string) => void> = [];

  ws.addEventListener("message", (ev) => {
    const raw = typeof ev.data === "string" ? ev.data : String(ev.data ?? "");
    const msg = JSON.parse(raw) as {
      id?: number;
      method?: string;
      params?: Record<string, unknown>;
      sessionId?: string;
      result?: Record<string, unknown>;
      error?: { message?: string };
    };
    if (typeof msg.id === "number") {
      const p = pending.get(msg.id);
      if (p) {
        pending.delete(msg.id);
        if (msg.error) {
          p.reject(new Error(`CDP error: ${msg.error.message ?? JSON.stringify(msg.error)}`));
        } else {
          p.resolve(msg.result ?? {});
        }
      }
    } else if (msg.method) {
      for (const fn of listeners) {
        fn(msg.method, msg.params ?? {}, msg.sessionId);
      }
    }
  });

  return {
    send: (method, params, sessionId) =>
      new Promise((resolve, reject) => {
        const id = ++nextId;
        pending.set(id, { resolve, reject });
        const payload: Record<string, unknown> = { id, method };
        if (params) payload.params = params;
        if (sessionId) payload.sessionId = sessionId;
        ws.send(JSON.stringify(payload));
      }),
    onEvent: (fn) => {
      listeners.push(fn);
    },
    close: () => {
      try {
        ws.close();
      } catch {
        // ignore
      }
    },
  };
}

export async function runSingleChromiumTrial(params: {
  chromeBin: string;
  baseUrl: string;
  condition: string;
  deliveryMode: DeliveryMode;
  cacheState: "cold" | "warm";
  trialIndex: number;
  profileDir: string;
  timeoutMs?: number;
  summarizeServer: () => ChromiumTrialResult["serverTransfer"];
  resetServerLog: () => void;
}): Promise<ChromiumTrialResult> {
  const timeoutMs = params.timeoutMs ?? 90_000;
  params.resetServerLog();

  const wallStart = performance.now();
  const chrome = spawn(
    params.chromeBin,
    [
      "--headless=new",
      "--no-sandbox",
      "--disable-gpu",
      "--disable-dev-shm-usage",
      "--disable-background-networking",
      "--disable-default-apps",
      "--disable-extensions",
      "--no-first-run",
      "--remote-debugging-port=0",
      `--user-data-dir=${params.profileDir}`,
      "about:blank",
    ],
    { stdio: ["ignore", "pipe", "pipe"] },
  );

  let chromeStderr = "";
  chrome.stderr?.on("data", (d: Buffer) => {
    chromeStderr += d.toString("utf8");
  });

  let cdp: CdpSession | null = null;
  let browserRequests = 0;
  let browserEncodedBytes = 0;
  let browserCachedRequests = 0;
  let browserFailedRequests = 0;

  try {
    const activePortPath = path.join(params.profileDir, "DevToolsActivePort");
    const portInfo = await waitFor(async () => {
      if (!existsSync(activePortPath)) return null;
      const lines = readFileSync(activePortPath, "utf8").trim().split(/\r?\n/);
      if (lines.length >= 2 && lines[0] && lines[1]) {
        return { port: Number(lines[0]), wsPath: lines[1] };
      }
      return null;
    }, 15_000);

    const targetsRes = await fetch(`http://127.0.0.1:${portInfo.port}/json/list`);
    const targets = (await targetsRes.json()) as Array<{ type: string; webSocketDebuggerUrl?: string }>;
    const pageTarget = targets.find((t) => t.type === "page" && t.webSocketDebuggerUrl);
    if (!pageTarget?.webSocketDebuggerUrl) {
      throw new Error(`No inspectable Chromium page target found (stderr: ${chromeStderr.slice(0, 500)})`);
    }

    cdp = await connectCdp(pageTarget.webSocketDebuggerUrl);

    const attachedSessions = new Set<string>();
    cdp.onEvent((method, evParams) => {
      if (method === "Target.attachedToTarget") {
        const sid = evParams.sessionId as string | undefined;
        if (sid && !attachedSessions.has(sid)) {
          attachedSessions.add(sid);
          void cdp?.send("Network.enable", {}, sid).catch(() => {});
          void cdp?.send("Runtime.runIfWaitingForDebugger", {}, sid).catch(() => {});
        }
      } else if (method === "Network.requestWillBeSent") {
        browserRequests++;
      } else if (method === "Network.responseReceived") {
        const resp = evParams.response as { fromDiskCache?: boolean; status?: number } | undefined;
        if (resp?.fromDiskCache) {
          browserCachedRequests++;
        }
        if (typeof resp?.status === "number" && resp.status >= 400) {
          browserFailedRequests++;
        }
      } else if (method === "Network.loadingFinished") {
        const len = evParams.encodedDataLength;
        if (typeof len === "number" && len > 0) {
          browserEncodedBytes += len;
        }
      } else if (method === "Network.loadingFailed") {
        browserFailedRequests++;
      }
    });

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    if (params.cacheState === "cold") {
      await cdp.send("Network.setCacheDisabled", { cacheDisabled: true });
    } else {
      await cdp.send("Network.setCacheDisabled", { cacheDisabled: false });
    }
    await cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: false,
      flatten: true,
    });

    await cdp.send("Page.navigate", { url: `${params.baseUrl}/` });

    const pageResult = await waitFor<{
      ok: boolean;
      exitCode: number;
      error?: string;
      stdout: string;
      firstResponseMs: number | null;
      guestDurationMs: number | null;
      totalPageMs: number | null;
      eagerDllCount: number;
      muldivWasmCalls: number;
    }>(async () => {
      const evalRes = await cdp!.send("Runtime.evaluate", {
        expression: "window.__WINECUTE_RESULT__ ? JSON.stringify(window.__WINECUTE_RESULT__) : ''",
        returnByValue: true,
      });
      const val = (evalRes.result as { value?: string } | undefined)?.value;
      if (val && val.length > 0) {
        return JSON.parse(val);
      }
      return null;
    }, timeoutMs, 100);

    const totalWallClockMs = performance.now() - wallStart;
    const parsed = parseProbeStdout(pageResult.stdout ?? "");
    const serverTransfer = params.summarizeServer();
    const trialOk = Boolean(pageResult.ok && pageResult.exitCode === 0 && parsed.doneMarkerSeen);

    return {
      condition: params.condition,
      deliveryMode: params.deliveryMode,
      cacheState: params.cacheState,
      trialIndex: params.trialIndex,
      ok: trialOk,
      error: pageResult.error ?? (trialOk ? null : `exitCode=${pageResult.exitCode}, doneMarker=${parsed.doneMarkerSeen}`),
      exitCode: pageResult.exitCode,
      checksum: parsed.checksum,
      muldivCalls: parsed.muldivCalls,
      muldivWasmCalls: pageResult.muldivWasmCalls ?? 0,
      doneMarkerSeen: parsed.doneMarkerSeen,
      firstResponseMs: pageResult.firstResponseMs,
      guestDurationMs: pageResult.guestDurationMs,
      totalPageMs: pageResult.totalPageMs,
      totalWallClockMs,
      eagerDllCount: pageResult.eagerDllCount ?? 0,
      serverTransfer,
      browserTransfer: {
        requests: browserRequests,
        encodedBytes: browserEncodedBytes,
        cachedRequests: browserCachedRequests,
        failedRequests: browserFailedRequests,
      },
      stdoutSnippet: (pageResult.stdout ?? "").slice(0, 400),
    };
  } catch (err) {
    const totalWallClockMs = performance.now() - wallStart;
    return {
      condition: params.condition,
      deliveryMode: params.deliveryMode,
      cacheState: params.cacheState,
      trialIndex: params.trialIndex,
      ok: false,
      error: `${err instanceof Error ? err.message : String(err)} (chromeStderr=${chromeStderr.slice(0, 300)})`,
      exitCode: -1,
      checksum: null,
      muldivCalls: null,
      muldivWasmCalls: 0,
      doneMarkerSeen: false,
      firstResponseMs: null,
      guestDurationMs: null,
      totalPageMs: null,
      totalWallClockMs,
      eagerDllCount: 0,
      serverTransfer: params.summarizeServer(),
      browserTransfer: {
        requests: browserRequests,
        encodedBytes: browserEncodedBytes,
        cachedRequests: browserCachedRequests,
        failedRequests: browserFailedRequests,
      },
      stdoutSnippet: "",
    };
  } finally {
    cdp?.close();
    if (chrome.exitCode === null) {
      chrome.kill("SIGKILL");
      await new Promise<void>((r) => chrome.once("exit", () => r()));
    }
  }
}

export async function runBrowserEvalSuite(options: {
  executeOutDir: string;
  probeExePath: string;
  probeHelperDllPath: string;
  specializedDistDir: string;
  trialsCold?: number;
  trialsWarm?: number;
  chromeBin?: string;
  skipNegativeTests?: boolean;
}): Promise<BrowserEvalReport> {
  const { bin: chromeBin, version: chromeVersion } = findChromeBinary(options.chromeBin);
  const trialsCold = options.trialsCold ?? 3;
  const trialsWarm = options.trialsWarm ?? 3;
  const trials: ChromiumTrialResult[] = [];
  const negativeTests: NegativeTestResult[] = [];

  const runCondition = async (
    conditionName: string,
    mode: DeliveryMode,
    cacheState: "cold" | "warm",
    count: number,
  ): Promise<void> => {
    const server = await startDeliveryServer({
      mode,
      executeOutDir: options.executeOutDir,
      probeExePath: options.probeExePath,
      probeHelperDllPath: options.probeHelperDllPath,
      specializedDistDir: mode === "specialized" ? options.specializedDistDir : undefined,
      cacheControl: cacheState === "warm" ? "public, max-age=3600" : "no-store",
    });

    const sharedWarmProfile =
      cacheState === "warm" ? mkdtempSync(path.join(os.tmpdir(), `winecute-warm-${conditionName}-`)) : null;

    try {
      // Warmup navigation to populate Chromium HTTP disk cache before measuring warm trials
      if (cacheState === "warm" && sharedWarmProfile) {
        await runSingleChromiumTrial({
          chromeBin,
          baseUrl: server.baseUrl,
          condition: `${conditionName}_warmup`,
          deliveryMode: mode,
          cacheState: "warm",
          trialIndex: 0,
          profileDir: sharedWarmProfile,
          summarizeServer: server.summarizeTransfer,
          resetServerLog: server.resetTransferLog,
        });
      }

      for (let i = 1; i <= count; i++) {
        const profileDir =
          cacheState === "warm" && sharedWarmProfile
            ? sharedWarmProfile
            : mkdtempSync(path.join(os.tmpdir(), `winecute-cold-${conditionName}-${i}-`));
        try {
          const tr = await runSingleChromiumTrial({
            chromeBin,
            baseUrl: server.baseUrl,
            condition: conditionName,
            deliveryMode: mode,
            cacheState,
            trialIndex: i,
            profileDir,
            summarizeServer: server.summarizeTransfer,
            resetServerLog: server.resetTransferLog,
          });
          trials.push(tr);
        } finally {
          if (cacheState === "cold") {
            rmSync(profileDir, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
          }
        }
      }
    } finally {
      await server.close();
      if (sharedWarmProfile) {
        rmSync(sharedWarmProfile, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
      }
    }
  };

  // Condition A: Unmodified Execute full baseline (cold + warm)
  await runCondition("A_full_baseline", "full", "cold", trialsCold);
  if (trialsWarm > 0) {
    await runCondition("A_full_baseline", "full", "warm", trialsWarm);
  }

  // Condition B: winecute specialized manifest-only HTTP delivery (cold + warm)
  await runCondition("B_winecute_delivery", "specialized", "cold", trialsCold);
  if (trialsWarm > 0) {
    await runCondition("B_winecute_delivery", "specialized", "warm", trialsWarm);
  }

  // Section 6 Delivery Negative Tests
  if (!options.skipNegativeTests) {
    const runNegativeTrial = async (
      name: string,
      expected: string,
      serverOpts: DeliveryServerOptions,
      expectSuccess: boolean,
      extraCheck?: (baseUrl: string, trial: ChromiumTrialResult) => Promise<{ ok: boolean; detail: string; saw404: boolean }>,
    ): Promise<void> => {
      const server = await startDeliveryServer(serverOpts);
      const profileDir = mkdtempSync(path.join(os.tmpdir(), `winecute-neg-${name}-`));
      try {
        let extraSaw404 = false;
        let extraDetail = "";
        let extraOk = true;
        const trial = await runSingleChromiumTrial({
          chromeBin,
          baseUrl: server.baseUrl,
          condition: `NEG_${name}`,
          deliveryMode: serverOpts.mode,
          cacheState: "cold",
          trialIndex: 1,
          profileDir,
          summarizeServer: server.summarizeTransfer,
          resetServerLog: server.resetTransferLog,
        });
        if (extraCheck) {
          const chk = await extraCheck(server.baseUrl, trial);
          extraOk = chk.ok;
          extraDetail = chk.detail;
          extraSaw404 = chk.saw404;
        }
        const passed = expectSuccess ? trial.ok && extraOk : !trial.ok && extraOk;
        negativeTests.push({
          name,
          passed,
          expected,
          actual: `trial.ok=${trial.ok}, exitCode=${trial.exitCode}, error=${trial.error ?? "none"}${extraDetail ? `, ${extraDetail}` : ""}`,
          http404Observed: trial.serverTransfer.notFoundCount > 0 || extraSaw404,
          details: {
            filesNotFound: trial.serverTransfer.filesNotFound,
            checksum: trial.checksum,
            doneMarkerSeen: trial.doneMarkerSeen,
          },
        });
      } finally {
        await server.close();
        rmSync(profileDir, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
      }
    };

    // 1. Missing required runtime DLL (kernelbase.dll) -> HTTP 404 & fail (no silent fallback)
    await runNegativeTrial(
      "missing_required_kernelbase_dll",
      "HTTP 404 for kernelbase.dll and guest execution fails without fallback",
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        specializedDistDir: options.specializedDistDir,
        omitAssets: ["kernelbase.dll"],
      },
      false,
    );

    // 2. Missing required dynamic helper DLL (probe_helper.dll) -> HTTP 404 & fail
    await runNegativeTrial(
      "missing_required_probe_helper_dll",
      "HTTP 404 for probe_helper.dll and guest execution fails",
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        specializedDistDir: options.specializedDistDir,
        omitAssets: ["probe_helper.dll"],
      },
      false,
    );

    // 3. Corrupted DLL (SHA-256 mismatch) -> browser rejects with HASH_MISMATCH
    await runNegativeTrial(
      "corrupted_kernelbase_dll_hash_mismatch",
      "Browser detects SHA-256 mismatch on corrupted kernelbase.dll and fails",
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        specializedDistDir: options.specializedDistDir,
        corruptAsset: "kernelbase.dll",
      },
      false,
    );

    // 4. Corrupted manifest.v1.json -> browser rejects with INVALID_MANIFEST_JSON
    await runNegativeTrial(
      "corrupted_manifest_json",
      "Browser rejects corrupted manifest.v1.json and fails",
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        specializedDistDir: options.specializedDistDir,
        corruptManifest: true,
      },
      false,
    );

    // 5. Missing unused optional DLL (user32.dll) -> server strictly returns 404 AND probe.exe succeeds
    const baselineChecksum = trials.find((t) => t.condition === "A_full_baseline" && t.ok)?.checksum ?? null;
    await runNegativeTrial(
      "missing_unused_optional_dll_succeeds",
      "Excluded optional user32.dll returns HTTP 404 while probe.exe succeeds with identical CHECKSUM",
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        specializedDistDir: options.specializedDistDir,
      },
      true,
      async (baseUrl, trial) => {
        const res = await fetch(`${baseUrl}/assets/user32.dll`);
        const saw404 = res.status === 404;
        const checksumMatches = baselineChecksum ? trial.checksum === baselineChecksum : Boolean(trial.checksum);
        return {
          ok: saw404 && checksumMatches,
          saw404,
          detail: `user32Status=${res.status}, checksumMatchesBaseline=${checksumMatches}`,
        };
      },
    );
  }

  // Group summary by condition + cacheState
  const summary: BrowserEvalReport["summary"] = {};
  const keys = Array.from(new Set(trials.map((t) => `${t.condition}:${t.cacheState}`)));
  for (const key of keys) {
    const group = trials.filter((t) => `${t.condition}:${t.cacheState}` === key);
    const passed = group.filter((t) => t.ok);
    const firstResponses = passed.map((t) => t.firstResponseMs).filter((v): v is number => typeof v === "number");
    const guestDurations = passed.map((t) => t.guestDurationMs).filter((v): v is number => typeof v === "number");
    summary[key] = {
      count: group.length,
      passCount: passed.length,
      failCount: group.length - passed.length,
      medianServerBytes: median(group.map((t) => t.serverTransfer.bytesSent)),
      medianBrowserEncodedBytes: median(group.map((t) => t.browserTransfer.encodedBytes)),
      medianFirstResponseMs: firstResponses.length > 0 ? median(firstResponses) : null,
      medianGuestDurationMs: guestDurations.length > 0 ? median(guestDurations) : null,
      medianTotalWallClockMs: median(group.map((t) => t.totalWallClockMs)),
      checksums: Array.from(new Set(passed.map((t) => t.checksum).filter((v): v is string => Boolean(v)))),
    };
  }

  const allTrialsPassed = trials.length > 0 && trials.every((t) => t.ok);
  const allNegPassed = negativeTests.every((n) => n.passed);

  return {
    schemaVersion: 1,
    kind: "chromium_execute_eval",
    timestamp: new Date().toISOString(),
    chromeBin,
    chromeVersion,
    executeOutDir: path.resolve(options.executeOutDir),
    specializedDistDir: path.resolve(options.specializedDistDir),
    trials,
    summary,
    negativeTests,
    allPassed: allTrialsPassed && allNegPassed,
  };
}
