import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { sha256Bytes } from "../inventory/inventory.ts";
import type { DeliveryPlanV1 } from "../plan/planner.ts";
import { startDeliveryServer } from "./delivery-server.ts";
import type { AssetProvenanceRecord, DeliveryMode, DeliveryServerOptions } from "./delivery-server.ts";
import {
  judgeNegativeTest,
  judgeNormalTrial,
  judgePlannedSchedule,
  parseAndValidateProbeOutput,
} from "./eval-judge.ts";
import type {
  NegativeTestExpectation,
  NegativeTestJudgment,
  ReferenceOracle,
  StructuredFailure,
} from "./eval-judge.ts";

interface CdpWebSocket {
  addEventListener: (type: string, listener: (ev: { data?: string }) => void) => void;
  send: (data: string) => void;
  close: () => void;
}

interface CdpWebSocketCtor {
  new (url: string): CdpWebSocket;
}

export interface BrowserNetworkRecord {
  sessionId: string;
  requestId: string;
  url: string;
  status: number | null;
  fromDiskCache: boolean;
  encodedDataLength: number;
  failed: boolean;
}

export interface ChromiumTrialResult {
  trialId: string;
  condition: string;
  deliveryMode: DeliveryMode;
  cacheState: "cold" | "warm";
  branch: "a" | "b";
  trialIndex: number;
  ok: boolean;
  judgmentReasons: string[];
  failure: StructuredFailure | null;
  workerErrors: string[];
  exitCode: number;
  checksum: string | null;
  muldivCalls: number | null;
  muldivWasmCalls: number;
  doneMarkerSeen: boolean;
  deliveryPrepMs: number | null;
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
    fallbackToFullCount: number;
  };
  browserTransfer: {
    requests: number;
    encodedBytesWithHeaders: number;
    cachedRequests: number;
    failedRequests: number;
    reconciledWithServer: boolean;
    records: BrowserNetworkRecord[];
  };
  stdoutSnippet: string;
}

export interface BrowserEvalReport {
  schemaVersion: 2;
  kind: "chromium_execute_smoke_ab" | "chromium_execute_integrated_abcd";
  integratedPassEligible: boolean;
  timestamp: string;
  chromeBin: string;
  chromeVersion: string;
  executeOutDir: string;
  specializedDistDir: string;
  referenceOracles: Record<string, ReferenceOracle>;
  oracleErrors: string[];
  warmups: Array<{ key: string; ok: boolean; error: string | null; cachedRequestsOnNext?: number }>;
  provenance: AssetProvenanceRecord[];
  trials: ChromiumTrialResult[];
  summary: Record<
    string,
    {
      count: number;
      passCount: number;
      failCount: number;
      medianServerBodyBytes: number;
      medianBrowserEncodedBytes: number;
      medianCachedRequests: number;
      medianDeliveryPrepMs: number | null;
      medianFirstResponseMs: number | null;
      medianGuestDurationMs: number | null;
      medianTotalWallClockMs: number;
      checksums: string[];
    }
  >;
  negativeTests: NegativeTestJudgment[];
  scheduleReasons: string[];
  allPassed: boolean;
}

function safeRemoveDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
  } catch {
    // Best-effort temp profile cleanup; lingering Chromium sub-processes may release handles asynchronously.
  }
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

function findWineBinary(explicitBin?: string): string {
  const candidates = [
    explicitBin,
    process.env.WINECUTE_WINE_BIN,
    "wine64",
    "wine",
    "/usr/lib/wine/wine64",
  ].filter((v): v is string => Boolean(v));

  for (const bin of candidates) {
    const res = spawnSync(bin, ["--version"], { encoding: "utf8" });
    if (res.status === 0) {
      return bin;
    }
  }
  throw new Error(`No Wine binary found for reference oracle (tried: ${candidates.join(", ")})`);
}

export function runHostWineOracle(params: {
  pePath: string;
  seed: number;
  iterations: number;
  branch: "a" | "b";
  wineBin?: string;
}): ReferenceOracle {
  const wineBin = findWineBinary(params.wineBin);
  const absPe = path.resolve(params.pePath);
  const peSha256 = sha256Bytes(new Uint8Array(readFileSync(absPe)));
  const oracleTrialId = `oracle_${params.branch}`;
  const res = spawnSync(
    wineBin,
    [absPe, String(params.seed), String(params.iterations), params.branch, oracleTrialId],
    {
      cwd: path.dirname(absPe),
      env: { ...process.env, WINEDEBUG: "-all" },
      encoding: "utf8",
      timeout: 30_000,
    },
  );
  if (res.error) {
    throw new Error(`Host Wine oracle spawn error: ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(
      `Host Wine oracle failed for branch=${params.branch} (exit=${res.status}, stderr=${(res.stderr ?? "").slice(0, 300)})`,
    );
  }
  const parsed = parseAndValidateProbeOutput(res.stdout ?? "", oracleTrialId);
  if (!parsed.valid || !parsed.checksum || parsed.muldivCalls === null) {
    throw new Error(
      `Host Wine oracle output invalid for branch=${params.branch}: ${parsed.reasons.join(", ")}`,
    );
  }
  if (parsed.muldivCalls !== params.iterations) {
    throw new Error(
      `Host Wine oracle MulDiv count mismatch: expected=${params.iterations}, actual=${parsed.muldivCalls}`,
    );
  }
  return {
    inputKey: `${params.seed}:${params.iterations}:${params.branch}`,
    seed: params.seed,
    iterations: params.iterations,
    branch: params.branch,
    exitCode: 0,
    checksum: parsed.checksum,
    muldivCalls: parsed.muldivCalls,
    doneMarkerSeen: true,
    wineBin,
    peSha256,
  };
}

async function waitFor<T>(
  fn: () => Promise<T | null | undefined | false>,
  timeoutMs: number,
  intervalMs = 50,
): Promise<T> {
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
    const timer = setTimeout(() => reject(new Error(`CDP connect timeout: ${wsUrl}`)), 10_000);
    ws.addEventListener("open", () => {
      clearTimeout(timer);
      resolve();
    });
    ws.addEventListener("error", () => {
      clearTimeout(timer);
      reject(new Error(`CDP WebSocket error connecting to ${wsUrl}`));
    });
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
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`CDP method timeout: ${method}`));
        }, 15_000);
        pending.set(id, {
          resolve: (v) => {
            clearTimeout(timer);
            resolve(v);
          },
          reject: (e) => {
            clearTimeout(timer);
            reject(e);
          },
        });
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
  trialId: string;
  chromeBin: string;
  baseUrl: string;
  condition: string;
  deliveryMode: DeliveryMode;
  cacheState: "cold" | "warm";
  branch: "a" | "b";
  trialIndex: number;
  profileDir: string;
  oracle?: ReferenceOracle;
  expectedMuldivWasmCalls?: number;
  timeoutMs?: number;
  summarizeServer: () => ChromiumTrialResult["serverTransfer"];
  resetServerLog: () => void;
}): Promise<{ trial: ChromiumTrialResult; fullStdout: string }> {
  const timeoutMs = params.timeoutMs ?? 90_000;
  params.resetServerLog();

  // Remove stale DevToolsActivePort / Singleton files left behind in reused warm profiles after SIGKILL
  const activePortPath = path.join(params.profileDir, "DevToolsActivePort");
  for (const stale of ["DevToolsActivePort", "SingletonLock", "SingletonSocket", "SingletonCookie"]) {
    try {
      rmSync(path.join(params.profileDir, stale), { force: true });
    } catch {
      // ignore
    }
  }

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
    { stdio: ["ignore", "pipe", "pipe"], detached: process.platform !== "win32" },
  );

  let chromeStderr = "";
  chrome.stderr?.on("data", (d: Buffer) => {
    chromeStderr += d.toString("utf8");
  });

  let cdp: CdpSession | null = null;
  const networkRecords = new Map<string, BrowserNetworkRecord>();
  const cdpWorkerErrors: string[] = [];

  try {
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
    cdp.onEvent((method, evParams, sessionId) => {
      const sid = sessionId ?? "page";
      if (method === "Target.attachedToTarget") {
        const childSid = evParams.sessionId as string | undefined;
        if (childSid && !attachedSessions.has(childSid)) {
          attachedSessions.add(childSid);
          // Pause-before-start guarantees Network.enable completes before any worker fetch fires
          void (async () => {
            try {
              await cdp?.send("Network.enable", {}, childSid);
              await cdp?.send("Runtime.enable", {}, childSid);
              if (params.cacheState === "cold") {
                await cdp?.send("Network.setCacheDisabled", { cacheDisabled: true }, childSid);
              }
              await cdp?.send(
                "Target.setAutoAttach",
                { autoAttach: true, waitForDebuggerOnStart: true, flatten: true },
                childSid,
              );
            } catch {
              // worker may exit quickly
            } finally {
              await cdp?.send("Runtime.runIfWaitingForDebugger", {}, childSid).catch(() => {});
            }
          })();
        }
      } else if (method === "Runtime.exceptionThrown") {
        const details = evParams.exceptionDetails as { text?: string } | undefined;
        cdpWorkerErrors.push(`cdp_exception(${sid}):${details?.text ?? "unknown"}`);
      } else if (method === "Network.requestWillBeSent") {
        const reqId = String(evParams.requestId ?? "");
        const req = evParams.request as { url?: string } | undefined;
        const key = `${sid}:${reqId}`;
        if (!networkRecords.has(key)) {
          networkRecords.set(key, {
            sessionId: sid,
            requestId: reqId,
            url: req?.url ?? "",
            status: null,
            fromDiskCache: false,
            encodedDataLength: 0,
            failed: false,
          });
        }
      } else if (method === "Network.responseReceived") {
        const reqId = String(evParams.requestId ?? "");
        const resp = evParams.response as { url?: string; fromDiskCache?: boolean; status?: number } | undefined;
        const key = `${sid}:${reqId}`;
        const rec = networkRecords.get(key) ?? {
          sessionId: sid,
          requestId: reqId,
          url: resp?.url ?? "",
          status: null,
          fromDiskCache: false,
          encodedDataLength: 0,
          failed: false,
        };
        rec.status = typeof resp?.status === "number" ? resp.status : rec.status;
        rec.fromDiskCache = Boolean(resp?.fromDiskCache);
        if (rec.status !== null && rec.status >= 400) {
          rec.failed = true;
        }
        networkRecords.set(key, rec);
      } else if (method === "Network.loadingFinished") {
        const reqId = String(evParams.requestId ?? "");
        const len = evParams.encodedDataLength;
        const key = `${sid}:${reqId}`;
        const rec = networkRecords.get(key);
        if (rec && typeof len === "number" && len > 0) {
          rec.encodedDataLength += len;
        }
      } else if (method === "Network.loadingFailed") {
        const reqId = String(evParams.requestId ?? "");
        const key = `${sid}:${reqId}`;
        const rec = networkRecords.get(key);
        if (rec) rec.failed = true;
      }
    });

    await cdp.send("Page.enable");
    await cdp.send("Runtime.enable");
    await cdp.send("Network.enable");
    await cdp.send("Network.setCacheDisabled", { cacheDisabled: params.cacheState === "cold" });
    await cdp.send("Target.setAutoAttach", {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });

    await cdp.send("Page.navigate", { url: `${params.baseUrl}/` });

    const pageResult = await waitFor<{
      ok: boolean;
      exitCode: number;
      failure: StructuredFailure | null;
      workerErrors: string[];
      stdout: string;
      deliveryPrepMs: number | null;
      firstResponseMs: number | null;
      guestDurationMs: number | null;
      totalPageMs: number | null;
      eagerDllCount: number;
      muldivWasmCalls: number;
    }>(
      async () => {
        const evalRes = await cdp!.send("Runtime.evaluate", {
          expression: "window.__WINECUTE_RESULT__ ? JSON.stringify(window.__WINECUTE_RESULT__) : ''",
          returnByValue: true,
        });
        const val = (evalRes.result as { value?: string } | undefined)?.value;
        if (val && val.length > 0) {
          return JSON.parse(val);
        }
        return null;
      },
      timeoutMs,
      100,
    );

    const totalWallClockMs = performance.now() - wallStart;
    const serverTransfer = params.summarizeServer();
    const recordsList = Array.from(networkRecords.values()).filter((r) =>
      r.url.startsWith(params.baseUrl),
    );
    const encodedBytesWithHeaders = recordsList.reduce((acc, r) => acc + r.encodedDataLength, 0);
    const cachedRequests = recordsList.filter((r) => r.fromDiskCache).length;
    const failedRequests = recordsList.filter((r) => r.failed).length;
    const allWorkerErrors = [...(pageResult.workerErrors ?? []), ...cdpWorkerErrors];

    // Reconcile server vs browser: on cold runs, browser captures every HTTP request across page + workers
    // (note: Chromium CDP reports headers-only encodedDataLength for Worker main scripts such as server-worker.js,
    // so serverTransfer.bytesSent is the authoritative body-only transfer metric and browserTransfer provides
    // cross-check request count + disk-cache hit verification).
    const reconciledWithServer =
      params.cacheState === "warm"
        ? cachedRequests > 0 || recordsList.length >= serverTransfer.requests
        : recordsList.length >= serverTransfer.okCount && encodedBytesWithHeaders > 0;

    const judgment = judgeNormalTrial(
      {
        trialId: params.trialId,
        condition: params.condition,
        cacheState: params.cacheState,
        branch: params.branch,
        trialIndex: params.trialIndex,
        exitCode: pageResult.exitCode,
        timedOut: false,
        workerErrors: allWorkerErrors,
        stdout: pageResult.stdout ?? "",
        failure: pageResult.failure,
        firstResponseMs: pageResult.firstResponseMs,
        serverTransfer,
        muldivWasmCalls: pageResult.muldivWasmCalls ?? 0,
        expectedMuldivWasmCalls: params.expectedMuldivWasmCalls ?? 0,
      },
      params.oracle,
    );

    const trial: ChromiumTrialResult = {
      trialId: params.trialId,
      condition: params.condition,
      deliveryMode: params.deliveryMode,
      cacheState: params.cacheState,
      branch: params.branch,
      trialIndex: params.trialIndex,
      ok: judgment.ok,
      judgmentReasons: judgment.reasons,
      failure: pageResult.failure,
      workerErrors: allWorkerErrors,
      exitCode: pageResult.exitCode,
      checksum: judgment.parsed.checksum,
      muldivCalls: judgment.parsed.muldivCalls,
      muldivWasmCalls: pageResult.muldivWasmCalls ?? 0,
      doneMarkerSeen: judgment.parsed.doneMarkerCount === 1,
      deliveryPrepMs: pageResult.deliveryPrepMs,
      firstResponseMs: pageResult.firstResponseMs,
      guestDurationMs: pageResult.guestDurationMs,
      totalPageMs: pageResult.totalPageMs,
      totalWallClockMs,
      eagerDllCount: pageResult.eagerDllCount ?? 0,
      serverTransfer,
      browserTransfer: {
        requests: recordsList.length,
        encodedBytesWithHeaders,
        cachedRequests,
        failedRequests,
        reconciledWithServer,
        records: recordsList,
      },
      stdoutSnippet: (pageResult.stdout ?? "").slice(0, 500),
    };
    return { trial, fullStdout: pageResult.stdout ?? "" };
  } catch (err) {
    const totalWallClockMs = performance.now() - wallStart;
    const msg = err instanceof Error ? err.message : String(err);
    const isTimeout = msg.includes("Timed out");
    const failure: StructuredFailure = {
      phase: isTimeout ? "timeout" : "cdp",
      errorCode: isTimeout ? "TIMEOUT" : "CDP_ERROR",
      targetUrl: null,
      httpStatus: null,
      message: `${msg} (chromeStderr=${chromeStderr.slice(0, 300)})`,
    };
    const recordsList = Array.from(networkRecords.values()).filter((r) =>
      r.url.startsWith(params.baseUrl),
    );
    const trial: ChromiumTrialResult = {
      trialId: params.trialId,
      condition: params.condition,
      deliveryMode: params.deliveryMode,
      cacheState: params.cacheState,
      branch: params.branch,
      trialIndex: params.trialIndex,
      ok: false,
      judgmentReasons: [`${failure.phase}:${failure.errorCode}`],
      failure,
      workerErrors: cdpWorkerErrors,
      exitCode: -1,
      checksum: null,
      muldivCalls: null,
      muldivWasmCalls: 0,
      doneMarkerSeen: false,
      deliveryPrepMs: null,
      firstResponseMs: null,
      guestDurationMs: null,
      totalPageMs: null,
      totalWallClockMs,
      eagerDllCount: 0,
      serverTransfer: params.summarizeServer(),
      browserTransfer: {
        requests: recordsList.length,
        encodedBytesWithHeaders: recordsList.reduce((acc, r) => acc + r.encodedDataLength, 0),
        cachedRequests: recordsList.filter((r) => r.fromDiskCache).length,
        failedRequests: recordsList.filter((r) => r.failed).length,
        reconciledWithServer: false,
        records: recordsList,
      },
      stdoutSnippet: "",
    };
    return { trial, fullStdout: "" };
  } finally {
    cdp?.close();
    if (chrome.pid) {
      try {
        if (process.platform !== "win32") {
          process.kill(-chrome.pid, "SIGKILL");
        } else if (chrome.exitCode === null) {
          chrome.kill("SIGKILL");
        }
      } catch {
        if (chrome.exitCode === null) {
          try {
            chrome.kill("SIGKILL");
          } catch {
            // ignore
          }
        }
      }
      await Promise.race([
        new Promise<void>((r) => chrome.once("exit", () => r())),
        new Promise<void>((r) => setTimeout(r, 3000)),
      ]);
    }
  }
}

const REQUIRED_DELIVERY_NEGATIVE_TESTS = [
  "missing_required_kernelbase_dll",
  "missing_required_probe_helper_dll",
  "corrupted_kernelbase_dll_hash_mismatch",
  "corrupted_manifest_json",
  "missing_unused_optional_dll_succeeds",
  "branch_b_missing_dll_guest_loadlibrary_fail",
];

export async function runBrowserEvalSuite(options: {
  executeOutDir: string;
  probeExePath: string;
  probeHelperDllPath: string;
  probeBranchBDllPath?: string;
  specializedDistDir: string;
  planPath?: string;
  seed?: number;
  iterations?: number;
  trialsCold?: number;
  trialsWarm?: number;
  chromeBin?: string;
  wineBin?: string;
  skipNegativeTests?: boolean;
}): Promise<BrowserEvalReport> {
  const { bin: chromeBin, version: chromeVersion } = findChromeBinary(options.chromeBin);
  const seed = options.seed ?? 42;
  const iterations = options.iterations ?? 100000;
  const trialsCold = options.trialsCold ?? 3;
  const trialsWarm = options.trialsWarm ?? 3;

  // 1. Establish independent host Wine reference oracles for branch "a" and branch "b" BEFORE Chromium
  const referenceOracles: Record<string, ReferenceOracle> = {};
  const oracleErrors: string[] = [];
  for (const branch of ["a", "b"] as const) {
    try {
      const oracle = runHostWineOracle({
        pePath: options.probeExePath,
        seed,
        iterations,
        branch,
        wineBin: options.wineBin,
      });
      referenceOracles[oracle.inputKey] = oracle;
    } catch (err) {
      oracleErrors.push(err instanceof Error ? err.message : String(err));
    }
  }

  const oracleA = referenceOracles[`${seed}:${iterations}:a`];
  const oracleB = referenceOracles[`${seed}:${iterations}:b`];
  const oracleOk = oracleErrors.length === 0 && Boolean(oracleA) && Boolean(oracleB);

  const trials: ChromiumTrialResult[] = [];
  const warmups: BrowserEvalReport["warmups"] = [];
  const negativeTests: NegativeTestJudgment[] = [];
  let provenance: AssetProvenanceRecord[] = [];

  // Enumerate expected planned trials up front (P0-A)
  const expectedTrialKeys: string[] = [];
  for (const cond of ["A_upstream_execute_standard", "B_winecute_delivery"]) {
    for (let i = 1; i <= trialsCold; i++) {
      expectedTrialKeys.push(`${cond}:cold:a:${i}`);
    }
    for (let i = 1; i <= trialsWarm; i++) {
      expectedTrialKeys.push(`${cond}:warm:a:${i}`);
    }
  }

  // Stop immediately if independent host reference oracle failed
  if (!oracleOk) {
    const sched = judgePlannedSchedule({
      expectedTrialKeys,
      actualTrialKeys: [],
      trialPassFlags: [],
      warmups: [],
      requiredNegativeTestNames: REQUIRED_DELIVERY_NEGATIVE_TESTS,
      negativeTests: [],
      skipNegativeTests: Boolean(options.skipNegativeTests),
      isDiagnosticSubset: false,
      oracleOk: false,
    });
    return {
      schemaVersion: 2,
      kind: "chromium_execute_smoke_ab",
      integratedPassEligible: false,
      timestamp: new Date().toISOString(),
      chromeBin,
      chromeVersion,
      executeOutDir: path.resolve(options.executeOutDir),
      specializedDistDir: path.resolve(options.specializedDistDir),
      referenceOracles,
      oracleErrors,
      warmups,
      provenance,
      trials,
      summary: {},
      negativeTests,
      scheduleReasons: sched.reasons,
      allPassed: false,
    };
  }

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
      probeBranchBDllPath: options.probeBranchBDllPath,
      specializedDistDir: mode === "specialized" ? options.specializedDistDir : undefined,
      cacheControl: cacheState === "warm" ? "public, max-age=3600" : "no-store",
    });

    if (mode === "specialized" && provenance.length === 0) {
      provenance = server.getProvenance();
    }

    const sharedWarmProfile =
      cacheState === "warm" ? mkdtempSync(path.join(os.tmpdir(), `winecute-warm-${conditionName}-`)) : null;

    try {
      if (cacheState === "warm" && sharedWarmProfile) {
        const warmupId = `warmup_${conditionName}`;
        server.setTrialInput({ trialId: warmupId, seed, iterations, branch: "a" });
        const { trial: warmRes } = await runSingleChromiumTrial({
          trialId: warmupId,
          chromeBin,
          baseUrl: server.baseUrl,
          condition: `${conditionName}_warmup`,
          deliveryMode: mode,
          cacheState: "warm",
          branch: "a",
          trialIndex: 0,
          profileDir: sharedWarmProfile,
          oracle: oracleA,
          summarizeServer: server.summarizeTransfer,
          resetServerLog: server.resetTransferLog,
        });
        warmups.push({
          key: `${conditionName}:warm`,
          ok: warmRes.ok,
          error: warmRes.ok ? null : warmRes.judgmentReasons.join("; "),
        });
        if (!warmRes.ok) {
          // Never reuse a failed warmup cache
          return;
        }
      }

      for (let i = 1; i <= count; i++) {
        const trialId = `${conditionName}_${cacheState}_a_${i}`;
        server.setTrialInput({ trialId, seed, iterations, branch: "a" });
        const profileDir =
          cacheState === "warm" && sharedWarmProfile
            ? sharedWarmProfile
            : mkdtempSync(path.join(os.tmpdir(), `winecute-cold-${conditionName}-${i}-`));
        try {
          const { trial } = await runSingleChromiumTrial({
            trialId,
            chromeBin,
            baseUrl: server.baseUrl,
            condition: conditionName,
            deliveryMode: mode,
            cacheState,
            branch: "a",
            trialIndex: i,
            profileDir,
            oracle: oracleA,
            summarizeServer: server.summarizeTransfer,
            resetServerLog: server.resetTransferLog,
          });
          trials.push(trial);
        } finally {
          if (cacheState === "cold") {
            safeRemoveDir(profileDir);
          }
        }
      }
    } finally {
      await server.close();
      if (sharedWarmProfile) {
        safeRemoveDir(sharedWarmProfile);
      }
    }
  };

  await runCondition("A_upstream_execute_standard", "full", "cold", trialsCold);
  if (trialsWarm > 0) {
    await runCondition("A_upstream_execute_standard", "full", "warm", trialsWarm);
  }
  await runCondition("B_winecute_delivery", "specialized", "cold", trialsCold);
  if (trialsWarm > 0) {
    await runCondition("B_winecute_delivery", "specialized", "warm", trialsWarm);
  }

  const conditionAPassed =
    trials.some((t) => t.condition === "A_upstream_execute_standard") &&
    trials.filter((t) => t.condition === "A_upstream_execute_standard").every((t) => t.ok);

  // Check excluded DLLs in plan if planPath provided
  const excludedInPlanSet = new Set<string>();
  if (options.planPath && existsSync(options.planPath)) {
    const plan = JSON.parse(readFileSync(options.planPath, "utf8")) as DeliveryPlanV1;
    for (const f of plan.files) {
      if (f.loadPhase === "excluded") {
        excludedInPlanSet.add(f.relativePath.toLowerCase());
      }
    }
  } else {
    // Fallback check against manifest.v1.json: d3d9.dll is not in packed manifest
    const manifestPath = path.join(options.specializedDistDir, "manifest.v1.json");
    if (existsSync(manifestPath)) {
      const m = JSON.parse(readFileSync(manifestPath, "utf8")) as { files: Array<{ relativePath: string }> };
      const present = new Set(m.files.map((f) => f.relativePath.toLowerCase()));
      if (!present.has("d3d9.dll")) {
        excludedInPlanSet.add("d3d9.dll");
      }
    }
  }

  // Section 6 & Round 3 P0-B / P1 Negative Tests
  if (!options.skipNegativeTests) {
    const runNegativeCase = async (
      spec: NegativeTestExpectation,
      serverOpts: DeliveryServerOptions,
      branch: "a" | "b",
      extra?: {
        diagnosticUrl?: string;
        oracleForSuccess?: ReferenceOracle;
        branchASucceeded?: boolean;
        branchBSucceededOnNormal?: boolean;
      },
    ): Promise<void> => {
      const trialId = `neg_${spec.name}`;
      const server = await startDeliveryServer({
        ...serverOpts,
        trialInput: { trialId, seed, iterations, branch },
      });
      const profileDir = mkdtempSync(path.join(os.tmpdir(), `winecute-neg-${spec.name}-`));
      try {
        const { trial, fullStdout } = await runSingleChromiumTrial({
          trialId,
          chromeBin,
          baseUrl: server.baseUrl,
          condition: `NEG_${spec.name}`,
          deliveryMode: serverOpts.mode,
          cacheState: "cold",
          branch,
          trialIndex: 1,
          profileDir,
          oracle: extra?.oracleForSuccess,
          summarizeServer: server.summarizeTransfer,
          resetServerLog: server.resetTransferLog,
        });

        let diagnosticProbeStatus: number | null = null;
        let diagnosticProbePolicy: string | null = null;
        if (extra?.diagnosticUrl) {
          // Issue diagnostic 404 probe AFTER guest trial completes so it is excluded from guest transfer bytes
          const res = await fetch(`${server.baseUrl}${extra.diagnosticUrl}`);
          diagnosticProbeStatus = res.status;
          diagnosticProbePolicy = res.headers.get("x-winecute-policy");
        }

        const judged = judgeNegativeTest(spec, {
          trialId,
          trialOk: trial.ok,
          exitCode: trial.exitCode,
          stdout: fullStdout,
          failure: trial.failure,
          serverNotFoundUrls: trial.serverTransfer.filesNotFound,
          server200Urls: trial.serverTransfer.filesServed,
          conditionAPassed,
          excludedInPlan: spec.requireExcludedInPlan
            ? excludedInPlanSet.has(spec.requireExcludedInPlan.toLowerCase())
            : undefined,
          diagnosticProbeStatus,
          diagnosticProbePolicy,
          branchASucceeded: extra?.branchASucceeded,
          branchBSucceededOnNormal: extra?.branchBSucceededOnNormal,
        });
        negativeTests.push(judged);
      } finally {
        await server.close();
        safeRemoveDir(profileDir);
      }
    };

    // 1. Missing required kernelbase.dll -> 404 on /assets/kernelbase.dll, delivery rejected before launch
    await runNegativeCase(
      {
        name: "missing_required_kernelbase_dll",
        expectSuccess: false,
        expectedPhase: "asset_fetch",
        expectedErrorCode: "HTTP_404",
        expectedTargetUrl: "/assets/kernelbase.dll",
        expectedHttpStatus: 404,
        requireConditionAPassed: true,
      },
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        omitAssets: ["kernelbase.dll"],
      },
      "a",
    );

    // 2. Missing required probe_helper.dll from HTTP delivery -> 404 on /probe_helper.dll
    await runNegativeCase(
      {
        name: "missing_required_probe_helper_dll",
        expectSuccess: false,
        expectedPhase: "asset_fetch",
        expectedErrorCode: "HTTP_404",
        expectedTargetUrl: "/probe_helper.dll",
        expectedHttpStatus: 404,
      },
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        omitAssets: ["probe_helper.dll"],
      },
      "a",
    );

    // 3. Corrupted kernelbase.dll -> HTTP 200 + HASH_MISMATCH (404 MUST fail)
    await runNegativeCase(
      {
        name: "corrupted_kernelbase_dll_hash_mismatch",
        expectSuccess: false,
        expectedPhase: "hash_verify",
        expectedErrorCode: "HASH_MISMATCH",
        expectedTargetUrl: "/assets/kernelbase.dll",
        expectedHttpStatus: 200,
      },
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        corruptAsset: "kernelbase.dll",
      },
      "a",
    );

    // 4. Corrupted manifest.v1.json -> HTTP 200 + INVALID_MANIFEST_JSON
    await runNegativeCase(
      {
        name: "corrupted_manifest_json",
        expectSuccess: false,
        expectedPhase: "manifest_parse",
        expectedErrorCode: "INVALID_MANIFEST_JSON",
        expectedTargetUrl: "/manifest.v1.json",
        expectedHttpStatus: 200,
      },
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        corruptManifest: true,
      },
      "a",
    );

    // 5. Excluded optional DLL (d3d9.dll) -> separate diagnostic 404 + normal guest matches oracleA
    await runNegativeCase(
      {
        name: "missing_unused_optional_dll_succeeds",
        expectSuccess: true,
        requireExcludedInPlan: "d3d9.dll",
        requireDiagnostic404Url: "/assets/d3d9.dll",
      },
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
      },
      "a",
      {
        diagnosticUrl: "/assets/d3d9.dll",
        oracleForSuccess: oracleA,
      },
    );

    // 6. P1 Branch-B-only DLL guest LoadLibrary test:
    //    (a) Omit probe_branch_b.dll from guest FS ONLY -> branch "a" succeeds (control)
    //    (b) Normal Condition B with probe_branch_b.dll present -> branch "b" succeeds matching oracleB
    //    (c) Omit probe_branch_b.dll from guest FS ONLY -> branch "b" fails inside guest (exit 6 + LoadLibrary error)
    let branchASucceeded = false;
    let branchBSucceededOnNormal = false;
    {
      // Control 6a: branch a with probe_branch_b.dll omitted from guest FS
      const srvA = await startDeliveryServer({
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        omitFromGuestFs: ["probe_branch_b.dll"],
        trialInput: { trialId: "ctrl_branch_a_no_b_dll", seed, iterations, branch: "a" },
      });
      const profA = mkdtempSync(path.join(os.tmpdir(), "winecute-ctrl-a-"));
      try {
        const { trial: tA } = await runSingleChromiumTrial({
          trialId: "ctrl_branch_a_no_b_dll",
          chromeBin,
          baseUrl: srvA.baseUrl,
          condition: "CTRL_branch_a",
          deliveryMode: "specialized",
          cacheState: "cold",
          branch: "a",
          trialIndex: 1,
          profileDir: profA,
          oracle: oracleA,
          summarizeServer: srvA.summarizeTransfer,
          resetServerLog: srvA.resetTransferLog,
        });
        branchASucceeded = tA.ok;
      } finally {
        await srvA.close();
        safeRemoveDir(profA);
      }

      // Control 6b: branch b with probe_branch_b.dll present
      const srvB = await startDeliveryServer({
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        trialInput: { trialId: "ctrl_branch_b_normal", seed, iterations, branch: "b" },
      });
      const profB = mkdtempSync(path.join(os.tmpdir(), "winecute-ctrl-b-"));
      try {
        const { trial: tB } = await runSingleChromiumTrial({
          trialId: "ctrl_branch_b_normal",
          chromeBin,
          baseUrl: srvB.baseUrl,
          condition: "CTRL_branch_b",
          deliveryMode: "specialized",
          cacheState: "cold",
          branch: "b",
          trialIndex: 1,
          profileDir: profB,
          oracle: oracleB,
          summarizeServer: srvB.summarizeTransfer,
          resetServerLog: srvB.resetTransferLog,
        });
        branchBSucceededOnNormal = tB.ok;
      } finally {
        await srvB.close();
        safeRemoveDir(profB);
      }
    }

    await runNegativeCase(
      {
        name: "branch_b_missing_dll_guest_loadlibrary_fail",
        expectSuccess: false,
        expectedPhase: "guest_exec",
        expectedErrorCode: "GUEST_LOADLIBRARY_FAILED",
        expectedGuestExitCode: 6,
        expectedGuestOutputSubstring: "ERROR: failed to load probe_branch_b.dll",
      },
      {
        mode: "specialized",
        executeOutDir: options.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: options.specializedDistDir,
        omitFromGuestFs: ["probe_branch_b.dll"],
      },
      "b",
      { branchASucceeded, branchBSucceededOnNormal },
    );
  }

  // Group summary
  const summary: BrowserEvalReport["summary"] = {};
  const keys = Array.from(new Set(trials.map((t) => `${t.condition}:${t.cacheState}`)));
  for (const key of keys) {
    const group = trials.filter((t) => `${t.condition}:${t.cacheState}` === key);
    const passed = group.filter((t) => t.ok);
    const preps = passed.map((t) => t.deliveryPrepMs).filter((v): v is number => typeof v === "number");
    const firstResponses = passed.map((t) => t.firstResponseMs).filter((v): v is number => typeof v === "number");
    const guestDurations = passed.map((t) => t.guestDurationMs).filter((v): v is number => typeof v === "number");
    summary[key] = {
      count: group.length,
      passCount: passed.length,
      failCount: group.length - passed.length,
      medianServerBodyBytes: median(group.map((t) => t.serverTransfer.bytesSent)),
      medianBrowserEncodedBytes: median(group.map((t) => t.browserTransfer.encodedBytesWithHeaders)),
      medianCachedRequests: median(group.map((t) => t.browserTransfer.cachedRequests)),
      medianDeliveryPrepMs: preps.length > 0 ? median(preps) : null,
      medianFirstResponseMs: firstResponses.length > 0 ? median(firstResponses) : null,
      medianGuestDurationMs: guestDurations.length > 0 ? median(guestDurations) : null,
      medianTotalWallClockMs: median(group.map((t) => t.totalWallClockMs)),
      checksums: Array.from(new Set(passed.map((t) => t.checksum).filter((v): v is string => Boolean(v)))),
    };
  }

  const sched = judgePlannedSchedule({
    expectedTrialKeys,
    actualTrialKeys: trials.map((t) => `${t.condition}:${t.cacheState}:${t.branch}:${t.trialIndex}`),
    trialPassFlags: trials.map((t) => t.ok),
    warmups,
    requiredNegativeTestNames: REQUIRED_DELIVERY_NEGATIVE_TESTS,
    negativeTests,
    skipNegativeTests: Boolean(options.skipNegativeTests),
    isDiagnosticSubset: trialsCold < 1,
    oracleOk,
  });

  return {
    schemaVersion: 2,
    kind: "chromium_execute_smoke_ab",
    integratedPassEligible: sched.integratedPassEligible,
    timestamp: new Date().toISOString(),
    chromeBin,
    chromeVersion,
    executeOutDir: path.resolve(options.executeOutDir),
    specializedDistDir: path.resolve(options.specializedDistDir),
    referenceOracles,
    oracleErrors,
    warmups,
    provenance,
    trials,
    summary,
    negativeTests,
    scheduleReasons: sched.reasons,
    allPassed: sched.allPassed,
  };
}
