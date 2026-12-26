import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { sha256Bytes } from "../inventory/inventory.ts";
import type { DeliveryPlanV1 } from "../plan/planner.ts";
import { startDeliveryServer, Win32PrelaunchVerifyError } from "./delivery-server.ts";
import type {
  AssetProvenanceRecord,
  DeliveryMode,
  DeliveryServerOptions,
  RunningDeliveryServer,
  ServerTransferSummary,
} from "./delivery-server.ts";
import {
  buildTestOnlyFaultDeltaMulDivWasm,
  buildTestOnlySingleCallPerturbMulDivWasm,
  computeExpectedProbeAChecksum,
} from "./test-wasm.ts";
export {
  buildTestOnlyFaultDeltaMulDivWasm,
  buildTestOnlySingleCallPerturbMulDivWasm,
  computeExpectedProbeAChecksum,
};

const PROBE_ABI_MULDIV_CALLS = 10;
import {
  judgeNegativeTest,
  judgeNormalTrial,
  judgePerformanceValidity,
  judgePlannedSchedule,
  parseAndValidateProbeOutput,
} from "./eval-judge.ts";
import type {
  NegativeTestExpectation,
  NegativeTestJudgment,
  PerfVerdict,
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

export type ExecuteVariant =
  | "unmodified"
  | "patched_hook_disabled"
  | "patched_hook_enabled"
  | "patched_hook_direct";

export interface BrowserNetworkRecord {
  sessionId: string;
  requestId: string;
  url: string;
  status: number | null;
  fromDiskCache: boolean;
  encodedDataLength: number;
  finished: boolean;
  failed: boolean;
  errorText: string | null;
  contentEncoding: string | null;
  completedAtEpochMs: number | null;
}

export interface TransferWindowSnapshot {
  serverFinishedRequests: number;
  serverFinishedBytes: number;
  cdpCompletedRequests: number;
  cdpEncodedBytes: number;
}

export interface TrialTransferWindows {
  atFirstResponse: TransferWindowSnapshot;
  atGuestExit: TransferWindowSnapshot & {
    inFlightAtGuestExitCount: number;
    inFlightAtGuestExitUrls: string[];
  };
  afterNetworkSettle: TransferWindowSnapshot & {
    serverPlannedBytes: number;
    serverAbortedBytes: number;
    variableControlBytes: number;
    fixedAssetFinishedBytes: number;
    lateAsyncUrls: string[];
    asyncPulmuUrls: string[];
    asyncPulmuBytes: number;
  };
}

export interface EffectComparisonEntry {
  fromCondition: string;
  toCondition: string;
  cacheState: "cold" | "warm";
  effectKind:
    | "delivery"
    | "replacement"
    | "combined"
    | "patch_overhead_control"
    | "fastpath_vs_old"
    | "fastpath_vs_wine";
  serverFinishedByteDelta: number;
  fixedAssetByteDelta: number;
  variableControlByteDelta: number;
  asyncPulmuByteDelta: number;
  guestDurationMsDelta: number | null;
  wallClockMsDelta: number;
  urlsOnlyInFrom: string[];
  urlsOnlyInTo: string[];
  note: string;
}

export interface ChromiumTrialResult {
  trialId: string;
  condition: string;
  executeVariant: ExecuteVariant;
  deliveryMode: DeliveryMode;
  cacheState: "cold" | "warm";
  branch: "a" | "b";
  trialIndex: number;
  ok: boolean;
  judgmentReasons: string[];
  perfVerdict: PerfVerdict;
  perfInvalidReasons: string[];
  failure: StructuredFailure | null;
  workerErrors: string[];
  exitCode: number;
  checksum: string | null;
  muldivCalls: number | null;
  muldivWasmCalls: number;
  fixtureMulDivCalls: number;
  internalMulDivCalls: number;
  attemptedMulDivCalls: number;
  handledMulDivCalls: number;
  committedMulDivCalls: number;
  failedMulDivCalls: number;
  delegatedMulDivCalls: number;
  hookBound: boolean;
  doneMarkerSeen: boolean;
  deliveryPrepMs: number | null;
  firstResponseMs: number | null;
  guestDurationMs: number | null;
  totalPageMs: number | null;
  totalWallClockMs: number;
  networkSettleWaitMs: number;
  networkSettledMs: number;
  eagerDllCount: number;
  serverTransfer: ServerTransferSummary;
  transferWindows: TrialTransferWindows;
  browserTransfer: {
    requests: number;
    encodedBytesWithHeaders: number;
    cachedRequests: number;
    failedRequests: number;
    reconciledWithServer: boolean;
    unexplainedDeltaUrls: string[];
    records: BrowserNetworkRecord[];
  };
  stdoutSnippet: string;
}

export interface ConditionSummaryStats {
  executeVariant: ExecuteVariant;
  count: number;
  passCount: number;
  failCount: number;
  validPerfCount: number;
  invalidPerfCount: number;
  medianServerBodyBytes: number;
  iqrServerBodyBytes: number;
  medianFixedAssetFinishedBytes: number;
  medianAsyncPulmuBytes: number;
  medianBrowserEncodedBytes: number;
  medianCachedRequests: number;
  medianDeliveryPrepMs: number | null;
  iqrDeliveryPrepMs: number | null;
  medianFirstResponseMs: number | null;
  iqrFirstResponseMs: number | null;
  medianGuestDurationMs: number | null;
  iqrGuestDurationMs: number | null;
  medianTotalWallClockMs: number;
  iqrTotalWallClockMs: number;
  medianNetworkSettledMs: number;
  medianFixtureMulDivCalls: number;
  medianInternalMulDivCalls: number;
  checksums: string[];
}

export interface ArtifactIdentifiers {
  win32MbtCommit: string | null;
  win32WasmSha256: string | null;
  win32CapabilitiesSha256: string | null;
  executePatchSha256: string | null;
  probeExeSha256: string;
  probeHelperDllSha256: string;
  probeBranchBDllSha256: string | null;
  faultProbeExeSha256: string | null;
  postCommitFaultProbeExeSha256: string | null;
  processWasmSha256: string | null;
}

export interface DiagnosticSweepPoint {
  condition: string;
  executeVariant: ExecuteVariant;
  iterations: number;
  expectedMulDivCalls: number;
  trials: number;
  passCount: number;
  medianDeliveryPrepMs: number | null;
  medianFirstResponseMs: number | null;
  medianGuestDurationMs: number | null;
  medianTotalWallClockMs: number;
  guestLoopOverZeroMs: number | null;
  nsPerCall: number | null;
}

export interface BrowserEvalDiagnostics {
  note: string;
  iterationSweep: DiagnosticSweepPoint[];
  stageBreakdownSummary: Array<{
    condition: string;
    cacheState: "cold" | "warm";
    medianDeliveryPrepMs: number | null;
    medianStartupToFirstResponseMs: number | null;
    medianGuestDurationMs: number | null;
    medianTotalWallClockMs: number;
  }>;
}

export interface BrowserEvalReport {
  schemaVersion: 3;
  kind: "chromium_execute_smoke_ab" | "chromium_execute_integrated_abcd";
  integratedPassEligible: boolean;
  timestamp: string;
  chromeBin: string;
  chromeVersion: string;
  executeOutDir: string;
  unmodifiedExecuteOutDir: string | null;
  specializedDistDir: string;
  artifactIdentifiers: ArtifactIdentifiers;
  referenceOracles: Record<string, ReferenceOracle>;
  oracleErrors: string[];
  warmups: Array<{ key: string; ok: boolean; error: string | null; cachedRequestsOnNext?: number }>;
  provenance: AssetProvenanceRecord[];
  trials: ChromiumTrialResult[];
  summary: Record<string, ConditionSummaryStats>;
  effectDecomposition: EffectComparisonEntry[];
  diagnostics?: BrowserEvalDiagnostics;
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
  const expectedOracleCalls = params.iterations + PROBE_ABI_MULDIV_CALLS;
  if (parsed.muldivCalls !== expectedOracleCalls) {
    throw new Error(
      `Host Wine oracle MulDiv count mismatch: expected=${expectedOracleCalls}, actual=${parsed.muldivCalls}`,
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

function quantile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  if (sorted.length === 1) return sorted[0]!;
  const idx = (sorted.length - 1) * p;
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const frac = idx - lo;
  return sorted[lo]! * (1 - frac) + sorted[hi]! * frac;
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return quantile(sorted, 0.5);
}

function iqr(values: number[]): number {
  if (values.length < 2) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  return quantile(sorted, 0.75) - quantile(sorted, 0.25);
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
  executeVariant?: ExecuteVariant;
  deliveryMode: DeliveryMode;
  cacheState: "cold" | "warm";
  branch: "a" | "b";
  trialIndex: number;
  profileDir: string;
  oracle?: ReferenceOracle;
  warmupOk?: boolean;
  expectedMuldivWasmCalls?: number;
  expectHookBound?: boolean;
  timeoutMs?: number;
  summarizeServer: (trialId?: string) => ServerTransferSummary;
  resetServerLog: () => void;
}): Promise<{ trial: ChromiumTrialResult; fullStdout: string }> {
  const timeoutMs = params.timeoutMs ?? 90_000;
  const executeVariant: ExecuteVariant = params.executeVariant ?? "patched_hook_disabled";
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
            finished: false,
            failed: false,
            errorText: null,
            contentEncoding: null,
            completedAtEpochMs: null,
          });
        }
      } else if (method === "Network.responseReceived") {
        const reqId = String(evParams.requestId ?? "");
        const resp = evParams.response as
          | { url?: string; fromDiskCache?: boolean; status?: number; headers?: Record<string, string> }
          | undefined;
        const key = `${sid}:${reqId}`;
        const rec = networkRecords.get(key) ?? {
          sessionId: sid,
          requestId: reqId,
          url: resp?.url ?? "",
          status: null,
          fromDiskCache: false,
          encodedDataLength: 0,
          finished: false,
          failed: false,
          errorText: null,
          contentEncoding: null,
          completedAtEpochMs: null,
        };
        rec.status = typeof resp?.status === "number" ? resp.status : rec.status;
        rec.fromDiskCache = Boolean(resp?.fromDiskCache);
        if (resp?.headers) {
          for (const [hk, hv] of Object.entries(resp.headers)) {
            if (hk.toLowerCase() === "content-encoding") {
              rec.contentEncoding = hv;
              break;
            }
          }
        }
        if (rec.status !== null && rec.status >= 400) {
          rec.failed = true;
        }
        networkRecords.set(key, rec);
      } else if (method === "Network.loadingFinished") {
        const reqId = String(evParams.requestId ?? "");
        const len = evParams.encodedDataLength;
        const key = `${sid}:${reqId}`;
        const rec = networkRecords.get(key);
        if (rec) {
          rec.finished = true;
          rec.completedAtEpochMs = Date.now();
          if (typeof len === "number" && len > 0) {
            rec.encodedDataLength += len;
          }
        }
      } else if (method === "Network.loadingFailed") {
        const reqId = String(evParams.requestId ?? "");
        const key = `${sid}:${reqId}`;
        const rec = networkRecords.get(key);
        if (rec) {
          rec.failed = true;
          rec.errorText = typeof evParams.errorText === "string" ? evParams.errorText : "loadingFailed";
          rec.completedAtEpochMs = Date.now();
        }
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
      firstResponseEpochMs?: number | null;
      guestDurationMs: number | null;
      guestExitEpochMs?: number | null;
      totalPageMs: number | null;
      eagerDllCount: number;
      muldivWasmCalls: number;
      fixtureMulDivCalls?: number;
      internalMulDivCalls?: number;
      win32MbtStats?: {
        fixtureMulDivCalls?: number;
        internalMulDivCalls?: number;
        attempted?: number;
        handled?: number;
        committed?: number;
        failed?: number;
        delegated?: number;
        hookBound?: boolean;
      };
      hookBound?: boolean;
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

    // Capture guest completion wall-clock BEFORE network settle wait so settle wait is never mixed into speedup metrics
    const totalWallClockMs = performance.now() - wallStart;
    const guestExitEpochMs = pageResult.guestExitEpochMs ?? Date.now();
    const firstResponseEpochMs = pageResult.firstResponseEpochMs ?? null;

    const serverAtGuestExit = params.summarizeServer(params.trialId);
    const inFlightAtGuestExitUrls = Array.from(
      new Set([
        ...serverAtGuestExit.filesInFlight,
        ...Array.from(networkRecords.values())
          .filter((r) => r.url.startsWith(params.baseUrl) && !r.finished && !r.failed && !r.fromDiskCache)
          .map((r) => new URL(r.url).pathname),
      ]),
    );

    // Bounded network settle window (separated from guestDurationMs and totalWallClockMs)
    const settleStart = performance.now();
    const settleDeadline = settleStart + 400;
    let quietTicks = 0;
    while (performance.now() < settleDeadline) {
      const snap = params.summarizeServer(params.trialId);
      const cdpInFlight = Array.from(networkRecords.values()).some(
        (r) => r.url.startsWith(params.baseUrl) && !r.finished && !r.failed && !r.fromDiskCache,
      );
      if (snap.inFlightCount === 0 && !cdpInFlight) {
        quietTicks++;
        if (quietTicks >= 2) break;
      } else {
        quietTicks = 0;
      }
      await new Promise((r) => setTimeout(r, 40));
    }
    const networkSettleWaitMs = performance.now() - settleStart;
    const networkSettledMs = performance.now() - wallStart;

    const serverTransfer = params.summarizeServer(params.trialId);
    const recordsList = Array.from(networkRecords.values()).filter((r) =>
      r.url.startsWith(params.baseUrl),
    );
    const encodedBytesWithHeaders = recordsList.reduce((acc, r) => acc + r.encodedDataLength, 0);
    const cachedRequests = recordsList.filter((r) => r.fromDiskCache).length;
    const failedRequests = recordsList.filter((r) => r.failed).length;
    const allWorkerErrors = [...(pageResult.workerErrors ?? []), ...cdpWorkerErrors];
    const statsObj = pageResult.win32MbtStats;
    const fixtureMulDivCalls =
      statsObj?.fixtureMulDivCalls ?? pageResult.fixtureMulDivCalls ?? pageResult.muldivWasmCalls ?? 0;
    const internalMulDivCalls = statsObj?.internalMulDivCalls ?? pageResult.internalMulDivCalls ?? 0;
    const attemptedMulDivCalls = statsObj?.attempted ?? fixtureMulDivCalls + internalMulDivCalls;
    const handledMulDivCalls = statsObj?.handled ?? fixtureMulDivCalls + internalMulDivCalls;
    const committedMulDivCalls = statsObj?.committed ?? handledMulDivCalls;
    const failedMulDivCalls = statsObj?.failed ?? 0;
    const delegatedMulDivCalls = statsObj?.delegated ?? 0;
    const hookBound = Boolean(statsObj?.hookBound ?? pageResult.hookBound);

    const windowAt = (cutoffEpochMs: number | null): TransferWindowSnapshot => {
      if (cutoffEpochMs === null) {
        return { serverFinishedRequests: 0, serverFinishedBytes: 0, cdpCompletedRequests: 0, cdpEncodedBytes: 0 };
      }
      const srv = serverTransfer.records.filter(
        (r) => r.status === 200 && r.completed && r.finishedAtEpochMs !== null && r.finishedAtEpochMs <= cutoffEpochMs,
      );
      const cdpDone = recordsList.filter(
        (r) => r.completedAtEpochMs !== null && r.completedAtEpochMs <= cutoffEpochMs,
      );
      return {
        serverFinishedRequests: srv.length,
        serverFinishedBytes: srv.reduce((a, r) => a + r.finishedBodyBytes, 0),
        cdpCompletedRequests: cdpDone.length,
        cdpEncodedBytes: cdpDone.reduce((a, r) => a + r.encodedDataLength, 0),
      };
    };

    const lateAsyncUrls = serverTransfer.records
      .filter((r) => r.status === 200 && (r.acceptedAtEpochMs > guestExitEpochMs || (r.finishedAtEpochMs !== null && r.finishedAtEpochMs > guestExitEpochMs)))
      .map((r) => r.url);
    const asyncPulmuRecords = serverTransfer.records.filter(
      (r) => r.status === 200 && r.completed && /^\/assets\/pulmu-.*\.bin$/i.test(r.url),
    );
    const transferWindows: TrialTransferWindows = {
      atFirstResponse: windowAt(firstResponseEpochMs),
      atGuestExit: {
        ...windowAt(guestExitEpochMs),
        inFlightAtGuestExitCount: inFlightAtGuestExitUrls.length,
        inFlightAtGuestExitUrls,
      },
      afterNetworkSettle: {
        serverFinishedRequests: serverTransfer.records.filter((r) => r.status === 200 && r.completed).length,
        serverFinishedBytes: serverTransfer.finishedBodyBytes,
        cdpCompletedRequests: recordsList.filter((r) => r.finished || r.fromDiskCache).length,
        cdpEncodedBytes: encodedBytesWithHeaders,
        serverPlannedBytes: serverTransfer.plannedBodyBytes,
        serverAbortedBytes: serverTransfer.abortedBodyBytes,
        variableControlBytes: serverTransfer.variableControlBytes,
        fixedAssetFinishedBytes: serverTransfer.fixedAssetFinishedBytes,
        lateAsyncUrls,
        asyncPulmuUrls: asyncPulmuRecords.map((r) => r.url),
        asyncPulmuBytes: asyncPulmuRecords.reduce((a, r) => a + r.finishedBodyBytes, 0),
      },
    };

    const cdpPathSet = new Set(
      recordsList.map((r) => {
        try {
          return new URL(r.url).pathname;
        } catch {
          return r.url;
        }
      }),
    );
    const unexplainedDeltaUrls =
      params.cacheState === "cold"
        ? serverTransfer.records
            .filter((r) => r.status === 200 && r.completed && r.url !== "/favicon.ico" && !cdpPathSet.has(r.url))
            .map((r) => r.url)
        : [];

    const reconciledWithServer =
      params.cacheState === "warm"
        ? cachedRequests > 0 || recordsList.length >= serverTransfer.requests
        : recordsList.length >= serverTransfer.okCount && encodedBytesWithHeaders > 0 && unexplainedDeltaUrls.length === 0;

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
        muldivWasmCalls: fixtureMulDivCalls,
        expectedMuldivWasmCalls: params.expectedMuldivWasmCalls ?? 0,
        internalMulDivCalls,
        hookBound,
        expectHookBound: params.expectHookBound,
      },
      params.oracle,
    );

    const perfCheck = judgePerformanceValidity({
      trialOk: judgment.ok,
      warmupOk: params.warmupOk ?? true,
      firstResponseMs: pageResult.firstResponseMs,
      guestDurationMs: pageResult.guestDurationMs,
      abortedRequiredCount: serverTransfer.abortedCount,
      crossTrialBleedCount: serverTransfer.crossTrialBleedCount,
      reconciledWithServer,
      unexplainedDeltaUrls,
    });

    const trial: ChromiumTrialResult = {
      trialId: params.trialId,
      condition: params.condition,
      executeVariant,
      deliveryMode: params.deliveryMode,
      cacheState: params.cacheState,
      branch: params.branch,
      trialIndex: params.trialIndex,
      ok: judgment.ok,
      judgmentReasons: judgment.reasons,
      perfVerdict: perfCheck.perfVerdict,
      perfInvalidReasons: perfCheck.reasons,
      failure: pageResult.failure,
      workerErrors: allWorkerErrors,
      exitCode: pageResult.exitCode,
      checksum: judgment.parsed.checksum,
      muldivCalls: judgment.parsed.muldivCalls,
      muldivWasmCalls: fixtureMulDivCalls,
      fixtureMulDivCalls,
      internalMulDivCalls,
      attemptedMulDivCalls,
      handledMulDivCalls,
      committedMulDivCalls,
      failedMulDivCalls,
      delegatedMulDivCalls,
      hookBound,
      doneMarkerSeen: judgment.parsed.doneMarkerCount === 1,
      deliveryPrepMs: pageResult.deliveryPrepMs,
      firstResponseMs: pageResult.firstResponseMs,
      guestDurationMs: pageResult.guestDurationMs,
      totalPageMs: pageResult.totalPageMs,
      totalWallClockMs,
      networkSettleWaitMs,
      networkSettledMs,
      eagerDllCount: pageResult.eagerDllCount ?? 0,
      serverTransfer,
      transferWindows,
      browserTransfer: {
        requests: recordsList.length,
        encodedBytesWithHeaders,
        cachedRequests,
        failedRequests,
        reconciledWithServer,
        unexplainedDeltaUrls,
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
    const serverTransfer = params.summarizeServer(params.trialId);
    const emptyWin: TransferWindowSnapshot = {
      serverFinishedRequests: 0,
      serverFinishedBytes: 0,
      cdpCompletedRequests: 0,
      cdpEncodedBytes: 0,
    };
    const trial: ChromiumTrialResult = {
      trialId: params.trialId,
      condition: params.condition,
      executeVariant,
      deliveryMode: params.deliveryMode,
      cacheState: params.cacheState,
      branch: params.branch,
      trialIndex: params.trialIndex,
      ok: false,
      judgmentReasons: [`${failure.phase}:${failure.errorCode}`],
      perfVerdict: "INVALID",
      perfInvalidReasons: [`${failure.phase}:${failure.errorCode}`],
      failure,
      workerErrors: cdpWorkerErrors,
      exitCode: -1,
      checksum: null,
      muldivCalls: null,
      muldivWasmCalls: 0,
      fixtureMulDivCalls: 0,
      internalMulDivCalls: 0,
      attemptedMulDivCalls: 0,
      handledMulDivCalls: 0,
      committedMulDivCalls: 0,
      failedMulDivCalls: 0,
      delegatedMulDivCalls: 0,
      hookBound: false,
      doneMarkerSeen: false,
      deliveryPrepMs: null,
      firstResponseMs: null,
      guestDurationMs: null,
      totalPageMs: null,
      totalWallClockMs,
      networkSettleWaitMs: 0,
      networkSettledMs: totalWallClockMs,
      eagerDllCount: 0,
      serverTransfer,
      transferWindows: {
        atFirstResponse: emptyWin,
        atGuestExit: { ...emptyWin, inFlightAtGuestExitCount: 0, inFlightAtGuestExitUrls: [] },
        afterNetworkSettle: {
          ...emptyWin,
          serverPlannedBytes: serverTransfer.plannedBodyBytes,
          serverAbortedBytes: serverTransfer.abortedBodyBytes,
          variableControlBytes: serverTransfer.variableControlBytes,
          fixedAssetFinishedBytes: serverTransfer.fixedAssetFinishedBytes,
          lateAsyncUrls: [],
          asyncPulmuUrls: [],
          asyncPulmuBytes: 0,
        },
      },
      browserTransfer: {
        requests: recordsList.length,
        encodedBytesWithHeaders: recordsList.reduce((acc, r) => acc + r.encodedDataLength, 0),
        cachedRequests: recordsList.filter((r) => r.fromDiskCache).length,
        failedRequests: recordsList.filter((r) => r.failed).length,
        reconciledWithServer: false,
        unexplainedDeltaUrls: [],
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

const REQUIRED_WIN32_NEGATIVE_TESTS = [
  "win32_disconnected_hook_fails_despite_matching_checksum",
  "win32_fault_delta_wasm_changes_guest_checksum",
  "win32_single_call_perturb_exact_checksum",
  "win32_direct_single_call_perturb_exact_checksum",
  "win32_wasm_sha256_mismatch_rejects_before_launch",
  "win32_build_record_disk_swap_rejects_before_launch",
  "win32_precommit_fault_zero_delegations",
  "win32_postcommit_fault_no_fallback",
];

interface ConditionSpec {
  name: string;
  mode: DeliveryMode;
  executeVariant: ExecuteVariant;
  executeOutDir: string;
  enableWin32MbtMulDiv: boolean;
  enableWin32MbtMulDivDirect?: boolean;
  expectedMuldivWasmCalls: number;
  expectHookBound: boolean;
}

export async function runBrowserEvalSuite(options: {
  executeOutDir: string;
  unmodifiedExecuteOutDir?: string;
  probeExePath: string;
  probeHelperDllPath: string;
  probeBranchBDllPath?: string;
  faultProbeExePath?: string;
  postCommitFaultProbeExePath?: string;
  specializedDistDir: string;
  planPath?: string;
  win32WasmPath?: string;
  win32CapabilitiesPath?: string;
  win32BuildRecordPath?: string;
  seed?: number;
  iterations?: number;
  trialsCold?: number;
  trialsWarm?: number;
  chromeBin?: string;
  wineBin?: string;
  skipNegativeTests?: boolean;
  runDiagnostics?: boolean;
}): Promise<BrowserEvalReport> {
  const { bin: chromeBin, version: chromeVersion } = findChromeBinary(options.chromeBin);
  const seed = options.seed ?? 42;
  const iterations = options.iterations ?? 100000;
  const expectedTotalMulDivCalls = iterations + PROBE_ABI_MULDIV_CALLS;
  const isIntegratedAbcd = Boolean(options.win32WasmPath && options.win32CapabilitiesPath);
  const trialsCold = options.trialsCold ?? (isIntegratedAbcd ? 5 : 3);
  const trialsWarm = options.trialsWarm ?? (isIntegratedAbcd ? 5 : 3);

  let expectedWin32WasmSha256: string | undefined;
  let buildRecordCommit: string | null = null;
  if (options.win32BuildRecordPath && existsSync(options.win32BuildRecordPath)) {
    const rec = JSON.parse(readFileSync(options.win32BuildRecordPath, "utf8")) as {
      wasmSha256?: string;
      commitSha?: string;
    };
    if (typeof rec.wasmSha256 === "string" && /^[0-9a-f]{64}$/i.test(rec.wasmSha256)) {
      expectedWin32WasmSha256 = rec.wasmSha256.toLowerCase();
    }
    if (typeof rec.commitSha === "string") {
      buildRecordCommit = rec.commitSha;
    }
  }

  const hashIfExists = (p?: string): string | null =>
    p && existsSync(p) ? sha256Bytes(new Uint8Array(readFileSync(path.resolve(p)))) : null;
  const patchFilePath = path.resolve("patches", "execute-win32-mbt-muldiv.patch");
  const artifactIdentifiers: ArtifactIdentifiers = {
    win32MbtCommit: buildRecordCommit,
    win32WasmSha256: hashIfExists(options.win32WasmPath),
    win32CapabilitiesSha256: hashIfExists(options.win32CapabilitiesPath),
    executePatchSha256: hashIfExists(patchFilePath),
    probeExeSha256: sha256Bytes(new Uint8Array(readFileSync(path.resolve(options.probeExePath)))),
    probeHelperDllSha256: sha256Bytes(new Uint8Array(readFileSync(path.resolve(options.probeHelperDllPath)))),
    probeBranchBDllSha256: hashIfExists(options.probeBranchBDllPath),
    faultProbeExeSha256: hashIfExists(options.faultProbeExePath),
    postCommitFaultProbeExeSha256: hashIfExists(options.postCommitFaultProbeExePath),
    processWasmSha256: hashIfExists(path.join(options.executeOutDir, "assets", "process.wasm")),
  };

  const conditions: ConditionSpec[] = [];
  if (options.unmodifiedExecuteOutDir && existsSync(options.unmodifiedExecuteOutDir)) {
    conditions.push({
      name: "A0_unmodified_execute_control",
      mode: "full",
      executeVariant: "unmodified",
      executeOutDir: options.unmodifiedExecuteOutDir,
      enableWin32MbtMulDiv: false,
      expectedMuldivWasmCalls: 0,
      expectHookBound: false,
    });
  }
  conditions.push(
    {
      name: "A_upstream_execute_standard",
      mode: "full",
      executeVariant: "patched_hook_disabled",
      executeOutDir: options.executeOutDir,
      enableWin32MbtMulDiv: false,
      expectedMuldivWasmCalls: 0,
      expectHookBound: false,
    },
    {
      name: "B_winecute_delivery",
      mode: "specialized",
      executeVariant: "patched_hook_disabled",
      executeOutDir: options.executeOutDir,
      enableWin32MbtMulDiv: false,
      expectedMuldivWasmCalls: 0,
      expectHookBound: false,
    },
  );
  if (isIntegratedAbcd) {
    conditions.push(
      {
        name: "C_upstream_execute_plus_win32_mbt",
        mode: "full",
        executeVariant: "patched_hook_enabled",
        executeOutDir: options.executeOutDir,
        enableWin32MbtMulDiv: true,
        enableWin32MbtMulDivDirect: false,
        expectedMuldivWasmCalls: expectedTotalMulDivCalls,
        expectHookBound: true,
      },
      {
        name: "D_winecute_delivery_plus_win32_mbt",
        mode: "specialized",
        executeVariant: "patched_hook_enabled",
        executeOutDir: options.executeOutDir,
        enableWin32MbtMulDiv: true,
        enableWin32MbtMulDivDirect: false,
        expectedMuldivWasmCalls: expectedTotalMulDivCalls,
        expectHookBound: true,
      },
      {
        name: "E_upstream_execute_plus_win32_mbt_direct",
        mode: "full",
        executeVariant: "patched_hook_direct",
        executeOutDir: options.executeOutDir,
        enableWin32MbtMulDiv: true,
        enableWin32MbtMulDivDirect: true,
        expectedMuldivWasmCalls: expectedTotalMulDivCalls,
        expectHookBound: true,
      },
      {
        name: "F_winecute_delivery_plus_win32_mbt_direct",
        mode: "specialized",
        executeVariant: "patched_hook_direct",
        executeOutDir: options.executeOutDir,
        enableWin32MbtMulDiv: true,
        enableWin32MbtMulDivDirect: true,
        expectedMuldivWasmCalls: expectedTotalMulDivCalls,
        expectHookBound: true,
      },
    );
  }

  const requiredNegativeTests = isIntegratedAbcd
    ? [...REQUIRED_DELIVERY_NEGATIVE_TESTS, ...REQUIRED_WIN32_NEGATIVE_TESTS]
    : REQUIRED_DELIVERY_NEGATIVE_TESTS;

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
  for (const cond of conditions) {
    for (let i = 1; i <= trialsCold; i++) {
      expectedTrialKeys.push(`${cond.name}:cold:a:${i}`);
    }
    for (let i = 1; i <= trialsWarm; i++) {
      expectedTrialKeys.push(`${cond.name}:warm:a:${i}`);
    }
  }

  const reportKind = isIntegratedAbcd ? "chromium_execute_integrated_abcd" : "chromium_execute_smoke_ab";

  // Stop immediately if independent host reference oracle failed
  if (!oracleOk) {
    const sched = judgePlannedSchedule({
      expectedTrialKeys,
      actualTrialKeys: [],
      trialPassFlags: [],
      warmups: [],
      requiredNegativeTestNames: requiredNegativeTests,
      negativeTests: [],
      skipNegativeTests: Boolean(options.skipNegativeTests),
      isDiagnosticSubset: true,
      oracleOk: false,
    });
    return {
      schemaVersion: 3,
      kind: reportKind,
      integratedPassEligible: false,
      timestamp: new Date().toISOString(),
      chromeBin,
      chromeVersion,
      executeOutDir: path.resolve(options.executeOutDir),
      unmodifiedExecuteOutDir: options.unmodifiedExecuteOutDir
        ? path.resolve(options.unmodifiedExecuteOutDir)
        : null,
      specializedDistDir: path.resolve(options.specializedDistDir),
      artifactIdentifiers,
      referenceOracles,
      oracleErrors,
      warmups,
      provenance,
      trials,
      summary: {},
      effectDecomposition: [],
      negativeTests,
      scheduleReasons: sched.reasons,
      allPassed: false,
    };
  }

  // 2. Interleaved Cold Trials across all conditions (rotated order per round)
  if (trialsCold > 0) {
    const coldServers = new Map<string, RunningDeliveryServer>();
    try {
      for (const cond of conditions) {
        const srv = await startDeliveryServer({
          mode: cond.mode,
          executeOutDir: cond.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: cond.mode === "specialized" ? options.specializedDistDir : undefined,
          win32WasmPath: cond.enableWin32MbtMulDiv ? options.win32WasmPath : undefined,
          expectedWin32WasmSha256: cond.enableWin32MbtMulDiv ? expectedWin32WasmSha256 : undefined,
          win32CapabilitiesPath: cond.enableWin32MbtMulDiv ? options.win32CapabilitiesPath : undefined,
          enableWin32MbtMulDiv: cond.enableWin32MbtMulDiv,
          enableWin32MbtMulDivDirect: Boolean(cond.enableWin32MbtMulDivDirect),
          cacheControl: "no-store",
        });
        coldServers.set(cond.name, srv);
        if (
          (isIntegratedAbcd && cond.name === "D_winecute_delivery_plus_win32_mbt") ||
          (!isIntegratedAbcd && cond.mode === "specialized")
        ) {
          provenance = srv.getProvenance();
        }
      }

      for (let round = 1; round <= trialsCold; round++) {
        for (let offset = 0; offset < conditions.length; offset++) {
          const cond = conditions[(round - 1 + offset) % conditions.length]!;
          const srv = coldServers.get(cond.name)!;
          const trialId = `${cond.name}_cold_a_${round}`;
          srv.setTrialInput({ trialId, seed, iterations, branch: "a" });
          const profileDir = mkdtempSync(path.join(os.tmpdir(), `winecute-cold-${cond.name}-${round}-`));
          try {
            const { trial } = await runSingleChromiumTrial({
              trialId,
              chromeBin,
              baseUrl: srv.baseUrl,
              condition: cond.name,
              executeVariant: cond.executeVariant,
              deliveryMode: cond.mode,
              cacheState: "cold",
              branch: "a",
              trialIndex: round,
              profileDir,
              oracle: oracleA,
              warmupOk: true,
              expectedMuldivWasmCalls: cond.expectedMuldivWasmCalls,
              expectHookBound: cond.expectHookBound,
              summarizeServer: srv.summarizeTransfer,
              resetServerLog: srv.resetTransferLog,
            });
            trials.push(trial);
          } finally {
            safeRemoveDir(profileDir);
          }
        }
      }
    } finally {
      for (const srv of coldServers.values()) {
        await srv.close();
      }
    }
  }

  // 3. Interleaved Warm Trials across all conditions (isolated persistent profile per condition)
  if (trialsWarm > 0) {
    const warmServers = new Map<string, RunningDeliveryServer>();
    const warmProfiles = new Map<string, string>();
    const warmupPassed = new Map<string, boolean>();
    try {
      for (const cond of conditions) {
        const srv = await startDeliveryServer({
          mode: cond.mode,
          executeOutDir: cond.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: cond.mode === "specialized" ? options.specializedDistDir : undefined,
          win32WasmPath: cond.enableWin32MbtMulDiv ? options.win32WasmPath : undefined,
          expectedWin32WasmSha256: cond.enableWin32MbtMulDiv ? expectedWin32WasmSha256 : undefined,
          win32CapabilitiesPath: cond.enableWin32MbtMulDiv ? options.win32CapabilitiesPath : undefined,
          enableWin32MbtMulDiv: cond.enableWin32MbtMulDiv,
          enableWin32MbtMulDivDirect: Boolean(cond.enableWin32MbtMulDivDirect),
          cacheControl: "public, max-age=3600",
        });
        const prof = mkdtempSync(path.join(os.tmpdir(), `winecute-warm-${cond.name}-`));
        warmServers.set(cond.name, srv);
        warmProfiles.set(cond.name, prof);

        const warmupId = `warmup_${cond.name}`;
        srv.setTrialInput({ trialId: warmupId, seed, iterations, branch: "a" });
        const { trial: warmRes } = await runSingleChromiumTrial({
          trialId: warmupId,
          chromeBin,
          baseUrl: srv.baseUrl,
          condition: `${cond.name}_warmup`,
          executeVariant: cond.executeVariant,
          deliveryMode: cond.mode,
          cacheState: "warm",
          branch: "a",
          trialIndex: 0,
          profileDir: prof,
          oracle: oracleA,
          warmupOk: true,
          expectedMuldivWasmCalls: cond.expectedMuldivWasmCalls,
          expectHookBound: cond.expectHookBound,
          summarizeServer: srv.summarizeTransfer,
          resetServerLog: srv.resetTransferLog,
        });
        warmupPassed.set(cond.name, warmRes.ok);
        warmups.push({
          key: `${cond.name}:warm`,
          ok: warmRes.ok,
          error: warmRes.ok ? null : warmRes.judgmentReasons.join("; "),
        });
      }

      for (let round = 1; round <= trialsWarm; round++) {
        for (let offset = 0; offset < conditions.length; offset++) {
          const cond = conditions[(round - 1 + offset) % conditions.length]!;
          if (!warmupPassed.get(cond.name)) {
            continue;
          }
          const srv = warmServers.get(cond.name)!;
          const prof = warmProfiles.get(cond.name)!;
          const trialId = `${cond.name}_warm_a_${round}`;
          srv.setTrialInput({ trialId, seed, iterations, branch: "a" });
          const { trial } = await runSingleChromiumTrial({
            trialId,
            chromeBin,
            baseUrl: srv.baseUrl,
            condition: cond.name,
            executeVariant: cond.executeVariant,
            deliveryMode: cond.mode,
            cacheState: "warm",
            branch: "a",
            trialIndex: round,
            profileDir: prof,
            oracle: oracleA,
            warmupOk: warmupPassed.get(cond.name) ?? false,
            expectedMuldivWasmCalls: cond.expectedMuldivWasmCalls,
            expectHookBound: cond.expectHookBound,
            summarizeServer: srv.summarizeTransfer,
            resetServerLog: srv.resetTransferLog,
          });
          trials.push(trial);
        }
      }
    } finally {
      for (const srv of warmServers.values()) {
        await srv.close();
      }
      for (const prof of warmProfiles.values()) {
        safeRemoveDir(prof);
      }
    }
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
    const manifestPath = path.join(options.specializedDistDir, "manifest.v1.json");
    if (existsSync(manifestPath)) {
      const m = JSON.parse(readFileSync(manifestPath, "utf8")) as { files: Array<{ relativePath: string }> };
      const present = new Set(m.files.map((f) => f.relativePath.toLowerCase()));
      if (!present.has("d3d9.dll")) {
        excludedInPlanSet.add("d3d9.dll");
      }
    }
  }

  // 4. Negative Tests (6 delivery/branch + 4 Win32 Wasm replacement in integrated-abcd mode)
  if (!options.skipNegativeTests) {
    const runNegativeCase = async (
      spec: NegativeTestExpectation,
      serverOpts: DeliveryServerOptions,
      branch: "a" | "b",
      extra?: {
        diagnosticUrl?: string;
        oracleForTrial?: ReferenceOracle;
        expectedMuldivWasmCalls?: number;
        expectHookBound?: boolean;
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
          oracle: extra?.oracleForTrial,
          expectedMuldivWasmCalls: extra?.expectedMuldivWasmCalls,
          expectHookBound: extra?.expectHookBound,
          summarizeServer: server.summarizeTransfer,
          resetServerLog: server.resetTransferLog,
        });

        let diagnosticProbeStatus: number | null = null;
        let diagnosticProbePolicy: string | null = null;
        if (extra?.diagnosticUrl) {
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
          fixtureMulDivCalls: trial.fixtureMulDivCalls,
          internalMulDivCalls: trial.internalMulDivCalls,
          attemptedMulDivCalls: trial.attemptedMulDivCalls,
          handledMulDivCalls: trial.handledMulDivCalls,
          committedMulDivCalls: trial.committedMulDivCalls,
          failedMulDivCalls: trial.failedMulDivCalls,
          delegatedMulDivCalls: trial.delegatedMulDivCalls,
          actualChecksum: trial.checksum,
          hookBound: trial.hookBound,
          normalTrialReasons: trial.judgmentReasons,
        });
        negativeTests.push(judged);
      } finally {
        await server.close();
        safeRemoveDir(profileDir);
      }
    };

    // 1. Missing required kernelbase.dll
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

    // 2. Missing required probe_helper.dll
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

    // 3. Corrupted kernelbase.dll -> HTTP 200 + HASH_MISMATCH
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
        oracleForTrial: oracleA,
      },
    );

    // 6. Branch-B-only DLL guest LoadLibrary test
    let branchASucceeded = false;
    let branchBSucceededOnNormal = false;
    {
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

    // Section 5 Win32 Wasm Replacement Negative Tests (only in integrated-abcd mode)
    if (isIntegratedAbcd) {
      // 7. Disconnected hook -> guest succeeds with matching checksum, 0 replaced calls -> MUST FAIL
      await runNegativeCase(
        {
          name: "win32_disconnected_hook_fails_despite_matching_checksum",
          expectSuccess: false,
          expectedExactFixtureMulDivCalls: 0,
          expectedMaxTotalMulDivCalls: 0,
          requireNormalTrialReasonPrefix: "MULDIV_WASM_CALLS_MISMATCH",
        },
        {
          mode: "specialized",
          executeOutDir: options.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: options.specializedDistDir,
          enableWin32MbtMulDiv: false,
        },
        "a",
        {
          oracleForTrial: oracleA,
          expectedMuldivWasmCalls: expectedTotalMulDivCalls,
          expectHookBound: true,
        },
      );

      // 8. Test-only all-calls XOR+1 Wasm binary -> guest CHECKSUM changes -> MUST FAIL
      const allCallsFaultWasm = buildTestOnlyFaultDeltaMulDivWasm();
      await runNegativeCase(
        {
          name: "win32_fault_delta_wasm_changes_guest_checksum",
          expectSuccess: false,
          expectedExactFixtureMulDivCalls: expectedTotalMulDivCalls,
          expectedExactCommitted: expectedTotalMulDivCalls,
          expectedExactDelegated: 0,
          requireHookBound: true,
          requireNormalTrialReasonPrefix: "CHECKSUM_MISMATCH",
        },
        {
          mode: "specialized",
          executeOutDir: options.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: options.specializedDistDir,
          win32WasmBytesOverride: allCallsFaultWasm,
          testOnlyExpectedWin32WasmSha256: sha256Bytes(allCallsFaultWasm),
          win32CapabilitiesPath: options.win32CapabilitiesPath,
          enableWin32MbtMulDiv: true,
        },
        "a",
        {
          oracleForTrial: oracleA,
          expectedMuldivWasmCalls: expectedTotalMulDivCalls,
          expectHookBound: true,
        },
      );

      // 11. Single-call +1 fault-delta Wasm (target count=1 at iteration 1) -> exact independently computed CHECKSUM -> original verdict FAIL
      const singlePerturbExpected = computeExpectedProbeAChecksum({
        seed,
        iterations,
        perturbAtIteration: 1,
        perturbDelta: 1,
      });
      const [tA, tB, tC] = singlePerturbExpected.targetTuple!;
      const singlePerturbWasm = buildTestOnlySingleCallPerturbMulDivWasm(tA, tB, tC);
      await runNegativeCase(
        {
          name: "win32_single_call_perturb_exact_checksum",
          expectSuccess: false,
          expectedExactFixtureMulDivCalls: expectedTotalMulDivCalls,
          expectedExactCommitted: expectedTotalMulDivCalls,
          expectedExactDelegated: 0,
          expectedExactChecksum: singlePerturbExpected.checksum,
          requireHookBound: true,
          requireNormalTrialReasonPrefix: "CHECKSUM_MISMATCH",
        },
        {
          mode: "specialized",
          executeOutDir: options.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: options.specializedDistDir,
          win32WasmBytesOverride: singlePerturbWasm,
          testOnlyExpectedWin32WasmSha256: sha256Bytes(singlePerturbWasm),
          win32CapabilitiesPath: options.win32CapabilitiesPath,
          enableWin32MbtMulDiv: true,
        },
        "a",
        {
          oracleForTrial: oracleA,
          expectedMuldivWasmCalls: expectedTotalMulDivCalls,
          expectHookBound: true,
        },
      );

      // 11b / 14. Single-call +1 perturb on Wasm-to-Wasm direct fast-path -> proves direct path genuinely calls real Wasm export
      await runNegativeCase(
        {
          name: "win32_direct_single_call_perturb_exact_checksum",
          expectSuccess: false,
          expectedExactFixtureMulDivCalls: expectedTotalMulDivCalls,
          expectedExactCommitted: expectedTotalMulDivCalls,
          expectedExactDelegated: 0,
          expectedExactChecksum: singlePerturbExpected.checksum,
          requireHookBound: true,
          requireNormalTrialReasonPrefix: "CHECKSUM_MISMATCH",
        },
        {
          mode: "specialized",
          executeOutDir: options.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: options.specializedDistDir,
          win32WasmBytesOverride: singlePerturbWasm,
          testOnlyExpectedWin32WasmSha256: sha256Bytes(singlePerturbWasm),
          win32CapabilitiesPath: options.win32CapabilitiesPath,
          enableWin32MbtMulDiv: true,
          enableWin32MbtMulDivDirect: true,
        },
        "a",
        {
          oracleForTrial: oracleA,
          expectedMuldivWasmCalls: expectedTotalMulDivCalls,
          expectHookBound: true,
        },
      );

      // 9. Corrupted win32_mbt.wasm SHA-256 mismatch (in-transit) -> rejected before launch (0 calls)
      await runNegativeCase(
        {
          name: "win32_wasm_sha256_mismatch_rejects_before_launch",
          expectSuccess: false,
          expectedPhase: "hash_verify",
          expectedErrorCode: "HASH_MISMATCH",
          expectedTargetUrl: "/win32_mbt.wasm",
          expectedHttpStatus: 200,
          expectedExactFixtureMulDivCalls: 0,
          expectedMaxTotalMulDivCalls: 0,
          expectedExactCommitted: 0,
        },
        {
          mode: "specialized",
          executeOutDir: options.executeOutDir,
          probeExePath: options.probeExePath,
          probeHelperDllPath: options.probeHelperDllPath,
          probeBranchBDllPath: options.probeBranchBDllPath,
          specializedDistDir: options.specializedDistDir,
          win32WasmPath: options.win32WasmPath,
          expectedWin32WasmSha256,
          win32CapabilitiesPath: options.win32CapabilitiesPath,
          enableWin32MbtMulDiv: true,
          corruptAsset: "win32_mbt.wasm",
        },
        "a",
      );

      // 12. Same-ABI swapped Wasm on disk vs independent build record SHA-256 -> rejected BEFORE launch
      {
        const swapDir = mkdtempSync(path.join(os.tmpdir(), "winecute-disk-swap-"));
        const swapWasmPath = path.join(swapDir, "swapped_same_abi.wasm");
        writeFileSync(swapWasmPath, allCallsFaultWasm);
        const buildSha = expectedWin32WasmSha256 ?? artifactIdentifiers.win32WasmSha256 ?? "";
        let caughtFailure: StructuredFailure | null = null;
        try {
          const srv = await startDeliveryServer({
            mode: "specialized",
            executeOutDir: options.executeOutDir,
            probeExePath: options.probeExePath,
            probeHelperDllPath: options.probeHelperDllPath,
            probeBranchBDllPath: options.probeBranchBDllPath,
            specializedDistDir: options.specializedDistDir,
            win32WasmPath: swapWasmPath,
            expectedWin32WasmSha256: buildSha,
            win32CapabilitiesPath: options.win32CapabilitiesPath,
            enableWin32MbtMulDiv: true,
          });
          await srv.close();
        } catch (err) {
          if (err instanceof Win32PrelaunchVerifyError) {
            caughtFailure = {
              phase: err.phase,
              errorCode: err.errorCode,
              targetUrl: err.targetUrl,
              httpStatus: null,
              message: err.message,
            };
          } else {
            caughtFailure = {
              phase: "setup",
              errorCode: "UNEXPECTED_PRELAUNCH_ERROR",
              targetUrl: null,
              httpStatus: null,
              message: err instanceof Error ? err.message : String(err),
            };
          }
        } finally {
          safeRemoveDir(swapDir);
        }
        negativeTests.push(
          judgeNegativeTest(
            {
              name: "win32_build_record_disk_swap_rejects_before_launch",
              expectSuccess: false,
              expectedPhase: "prelaunch_verify",
              expectedErrorCode: "WIN32_WASM_BUILD_RECORD_MISMATCH",
              expectedTargetUrl: "/win32_mbt.wasm",
              expectedExactFixtureMulDivCalls: 0,
              expectedMaxTotalMulDivCalls: 0,
              expectedExactCommitted: 0,
            },
            {
              trialId: "neg_win32_build_record_disk_swap_rejects_before_launch",
              trialOk: caughtFailure === null,
              exitCode: caughtFailure === null ? 0 : -1,
              stdout: "",
              failure: caughtFailure,
              serverNotFoundUrls: [],
              server200Urls: [],
              fixtureMulDivCalls: 0,
              internalMulDivCalls: 0,
              committedMulDivCalls: 0,
              delegatedMulDivCalls: 0,
            },
          ),
        );
      }

      // 10. Pre-commit fault (RSP=0x1000 jump into kernelbase.dll!MulDiv) -> access violation + 0 committed/delegated
      if (options.faultProbeExePath && existsSync(options.faultProbeExePath)) {
        await runNegativeCase(
          {
            name: "win32_precommit_fault_zero_delegations",
            expectSuccess: false,
            expectedPhase: "guest_exec",
            expectedGuestExitCodeNonZero: true,
            expectedGuestOutputSubstring: "WINECUTE_FAULT_PROBE_START",
            forbidGuestOutputSubstring: "WINECUTE_FAULT_PROBE_UNEXPECTED_RETURN",
            expectedExactFixtureMulDivCalls: 0,
            expectedMaxTotalMulDivCalls: 0,
            expectedExactCommitted: 0,
            expectedExactDelegated: 0,
            requireHookBound: true,
          },
          {
            mode: "specialized",
            executeOutDir: options.executeOutDir,
            probeExePath: options.faultProbeExePath,
            probeHelperDllPath: options.probeHelperDllPath,
            probeBranchBDllPath: options.probeBranchBDllPath,
            specializedDistDir: options.specializedDistDir,
            win32WasmPath: options.win32WasmPath,
            expectedWin32WasmSha256,
            win32CapabilitiesPath: options.win32CapabilitiesPath,
            enableWin32MbtMulDiv: true,
          },
          "a",
        );
      } else {
        negativeTests.push({
          name: "win32_precommit_fault_zero_delegations",
          passed: false,
          reasons: ["MISSING_FAULT_PROBE_EXE"],
          phase: "setup",
          errorCode: "MISSING_FAULT_PROBE_EXE",
          targetUrl: null,
          httpStatus: null,
          trialId: "neg_win32_precommit_fault_zero_delegations",
        });
      }

      // 13. Post-commit fault (valid RSP, unmapped return address 0x1000) -> committed=1, delegated=0, non-zero exit (no fallback)
      if (options.postCommitFaultProbeExePath && existsSync(options.postCommitFaultProbeExePath)) {
        await runNegativeCase(
          {
            name: "win32_postcommit_fault_no_fallback",
            expectSuccess: false,
            expectedPhase: "guest_exec",
            expectedGuestExitCodeNonZero: true,
            expectedGuestOutputSubstring: "WINECUTE_POSTCOMMIT_FAULT_START",
            forbidGuestOutputSubstring: "WINECUTE_POSTCOMMIT_FAULT_UNEXPECTED_RETURN",
            expectedExactCommitted: 1,
            expectedExactDelegated: 0,
            requireHookBound: true,
          },
          {
            mode: "specialized",
            executeOutDir: options.executeOutDir,
            probeExePath: options.postCommitFaultProbeExePath,
            probeHelperDllPath: options.probeHelperDllPath,
            probeBranchBDllPath: options.probeBranchBDllPath,
            specializedDistDir: options.specializedDistDir,
            win32WasmPath: options.win32WasmPath,
            expectedWin32WasmSha256,
            win32CapabilitiesPath: options.win32CapabilitiesPath,
            enableWin32MbtMulDiv: true,
          },
          "a",
        );
      } else {
        negativeTests.push({
          name: "win32_postcommit_fault_no_fallback",
          passed: false,
          reasons: ["MISSING_POSTCOMMIT_FAULT_PROBE_EXE"],
          phase: "setup",
          errorCode: "MISSING_POSTCOMMIT_FAULT_PROBE_EXE",
          targetUrl: null,
          httpStatus: null,
          trialId: "neg_win32_postcommit_fault_no_fallback",
        });
      }
    }
  }

  // 5. Group summary with Median + IQR + fail counts + perf validity
  const summary: BrowserEvalReport["summary"] = {};
  const keys = Array.from(new Set(trials.map((t) => `${t.condition}:${t.cacheState}`)));
  for (const key of keys) {
    const group = trials.filter((t) => `${t.condition}:${t.cacheState}` === key);
    const passed = group.filter((t) => t.ok);
    const validPerf = group.filter((t) => t.perfVerdict === "VALID");
    const preps = passed.map((t) => t.deliveryPrepMs).filter((v): v is number => typeof v === "number");
    const firstResponses = passed.map((t) => t.firstResponseMs).filter((v): v is number => typeof v === "number");
    const guestDurations = passed.map((t) => t.guestDurationMs).filter((v): v is number => typeof v === "number");
    const wallClocks = group.map((t) => t.totalWallClockMs);
    const settledTimes = group.map((t) => t.networkSettledMs);
    const serverBytes = group.map((t) => t.serverTransfer.finishedBodyBytes);
    const fixedAssetBytes = group.map((t) => t.serverTransfer.fixedAssetFinishedBytes);
    const asyncPulmuBytes = group.map((t) => t.transferWindows.afterNetworkSettle.asyncPulmuBytes);
    summary[key] = {
      executeVariant: group[0]!.executeVariant,
      count: group.length,
      passCount: passed.length,
      failCount: group.length - passed.length,
      validPerfCount: validPerf.length,
      invalidPerfCount: group.length - validPerf.length,
      medianServerBodyBytes: median(serverBytes),
      iqrServerBodyBytes: iqr(serverBytes),
      medianFixedAssetFinishedBytes: median(fixedAssetBytes),
      medianAsyncPulmuBytes: median(asyncPulmuBytes),
      medianBrowserEncodedBytes: median(group.map((t) => t.browserTransfer.encodedBytesWithHeaders)),
      medianCachedRequests: median(group.map((t) => t.browserTransfer.cachedRequests)),
      medianDeliveryPrepMs: preps.length > 0 ? median(preps) : null,
      iqrDeliveryPrepMs: preps.length > 0 ? iqr(preps) : null,
      medianFirstResponseMs: firstResponses.length > 0 ? median(firstResponses) : null,
      iqrFirstResponseMs: firstResponses.length > 0 ? iqr(firstResponses) : null,
      medianGuestDurationMs: guestDurations.length > 0 ? median(guestDurations) : null,
      iqrGuestDurationMs: guestDurations.length > 0 ? iqr(guestDurations) : null,
      medianTotalWallClockMs: median(wallClocks),
      iqrTotalWallClockMs: iqr(wallClocks),
      medianNetworkSettledMs: median(settledTimes),
      medianFixtureMulDivCalls: median(group.map((t) => t.fixtureMulDivCalls)),
      medianInternalMulDivCalls: median(group.map((t) => t.internalMulDivCalls)),
      checksums: Array.from(new Set(passed.map((t) => t.checksum).filter((v): v is string => Boolean(v)))),
    };
  }

  // 5b. Effect decomposition (delivery A->B & C->D, replacement A->C & B->D, combined A->D, patch control A0->A)
  const effectDecomposition: EffectComparisonEntry[] = [];
  const addEffect = (
    fromCondition: string,
    toCondition: string,
    cacheState: "cold" | "warm",
    effectKind: EffectComparisonEntry["effectKind"],
    note: string,
  ): void => {
    const fromKey = `${fromCondition}:${cacheState}`;
    const toKey = `${toCondition}:${cacheState}`;
    const sFrom = summary[fromKey];
    const sTo = summary[toKey];
    if (!sFrom || !sTo) return;
    const fromTrials = trials.filter((t) => t.condition === fromCondition && t.cacheState === cacheState);
    const toTrials = trials.filter((t) => t.condition === toCondition && t.cacheState === cacheState);
    const fromUrls = new Set(fromTrials.flatMap((t) => t.serverTransfer.filesServed));
    const toUrls = new Set(toTrials.flatMap((t) => t.serverTransfer.filesServed));
    const fromVar = median(fromTrials.map((t) => t.serverTransfer.variableControlBytes));
    const toVar = median(toTrials.map((t) => t.serverTransfer.variableControlBytes));
    effectDecomposition.push({
      fromCondition,
      toCondition,
      cacheState,
      effectKind,
      serverFinishedByteDelta: sTo.medianServerBodyBytes - sFrom.medianServerBodyBytes,
      fixedAssetByteDelta: sTo.medianFixedAssetFinishedBytes - sFrom.medianFixedAssetFinishedBytes,
      variableControlByteDelta: toVar - fromVar,
      asyncPulmuByteDelta: sTo.medianAsyncPulmuBytes - sFrom.medianAsyncPulmuBytes,
      guestDurationMsDelta:
        sFrom.medianGuestDurationMs !== null && sTo.medianGuestDurationMs !== null
          ? sTo.medianGuestDurationMs - sFrom.medianGuestDurationMs
          : null,
      wallClockMsDelta: sTo.medianTotalWallClockMs - sFrom.medianTotalWallClockMs,
      urlsOnlyInFrom: Array.from(fromUrls).filter((u) => !toUrls.has(u)).sort(),
      urlsOnlyInTo: Array.from(toUrls).filter((u) => !fromUrls.has(u)).sort(),
      note,
    });
  };
  for (const cs of ["cold", "warm"] as const) {
    addEffect(
      "A0_unmodified_execute_control",
      "A_upstream_execute_standard",
      cs,
      "patch_overhead_control",
      "Unmodified disjukr/execute vs patched-with-hook-disabled baseline",
    );
    addEffect(
      "A_upstream_execute_standard",
      "B_winecute_delivery",
      cs,
      "delivery",
      "Delivery specialization effect (replacement OFF)",
    );
    addEffect(
      "C_upstream_execute_plus_win32_mbt",
      "D_winecute_delivery_plus_win32_mbt",
      cs,
      "delivery",
      "Delivery specialization effect (replacement ON)",
    );
    addEffect(
      "A_upstream_execute_standard",
      "C_upstream_execute_plus_win32_mbt",
      cs,
      "replacement",
      "Win32 MulDiv Wasm replacement effect (standard delivery)",
    );
    addEffect(
      "B_winecute_delivery",
      "D_winecute_delivery_plus_win32_mbt",
      cs,
      "replacement",
      "Win32 MulDiv Wasm replacement effect (specialized delivery)",
    );
    addEffect(
      "A_upstream_execute_standard",
      "D_winecute_delivery_plus_win32_mbt",
      cs,
      "combined",
      "Combined delivery + replacement effect (NOT delivery-only)",
    );
    addEffect(
      "C_upstream_execute_plus_win32_mbt",
      "E_upstream_execute_plus_win32_mbt_direct",
      cs,
      "fastpath_vs_old",
      "Direct Wasm-to-Wasm fastpath vs JS trampoline (standard delivery)",
    );
    addEffect(
      "D_winecute_delivery_plus_win32_mbt",
      "F_winecute_delivery_plus_win32_mbt_direct",
      cs,
      "fastpath_vs_old",
      "Direct Wasm-to-Wasm fastpath vs JS trampoline (specialized delivery)",
    );
    addEffect(
      "A_upstream_execute_standard",
      "E_upstream_execute_plus_win32_mbt_direct",
      cs,
      "fastpath_vs_wine",
      "Direct Wasm-to-Wasm fastpath vs original Wine MulDiv (standard delivery)",
    );
    addEffect(
      "B_winecute_delivery",
      "F_winecute_delivery_plus_win32_mbt_direct",
      cs,
      "fastpath_vs_wine",
      "Direct Wasm-to-Wasm fastpath vs original Wine MulDiv (specialized delivery)",
    );
    addEffect(
      "E_upstream_execute_plus_win32_mbt_direct",
      "F_winecute_delivery_plus_win32_mbt_direct",
      cs,
      "delivery",
      "Delivery specialization effect (direct fastpath ON)",
    );
    addEffect(
      "A_upstream_execute_standard",
      "F_winecute_delivery_plus_win32_mbt_direct",
      cs,
      "combined",
      "Combined delivery + direct fastpath effect vs A",
    );
  }

  // 5c. Optional diagnostic-only stage breakdown & N-scaling sweep (never mixed into main benchmark trials)
  let diagnostics: BrowserEvalDiagnostics | undefined;
  if (options.runDiagnostics && isIntegratedAbcd) {
    const sweepIterations = [0, 1000, 10000, 100000, 500000];
    const sweepConditions = conditions.filter(
      (c) =>
        c.name === "A_upstream_execute_standard" ||
        c.name === "C_upstream_execute_plus_win32_mbt" ||
        c.name === "E_upstream_execute_plus_win32_mbt_direct",
    );
    const sweepOracles = new Map<number, ReferenceOracle>();
    for (const n of sweepIterations) {
      sweepOracles.set(
        n,
        runHostWineOracle({
          pePath: options.probeExePath,
          seed,
          iterations: n,
          branch: "a",
          wineBin: options.wineBin,
        }),
      );
    }

    const iterationSweep: DiagnosticSweepPoint[] = [];
    for (const cond of sweepConditions) {
      const srv = await startDeliveryServer({
        mode: cond.mode,
        executeOutDir: cond.executeOutDir,
        probeExePath: options.probeExePath,
        probeHelperDllPath: options.probeHelperDllPath,
        probeBranchBDllPath: options.probeBranchBDllPath,
        specializedDistDir: cond.mode === "specialized" ? options.specializedDistDir : undefined,
        win32WasmPath: cond.enableWin32MbtMulDiv ? options.win32WasmPath : undefined,
        expectedWin32WasmSha256: cond.enableWin32MbtMulDiv ? expectedWin32WasmSha256 : undefined,
        win32CapabilitiesPath: cond.enableWin32MbtMulDiv ? options.win32CapabilitiesPath : undefined,
        enableWin32MbtMulDiv: cond.enableWin32MbtMulDiv,
        enableWin32MbtMulDivDirect: Boolean(cond.enableWin32MbtMulDivDirect),
        cacheControl: "public, max-age=3600",
      });
      const prof = mkdtempSync(path.join(os.tmpdir(), `winecute-diag-sweep-${cond.name}-`));
      try {
        // Warmup once
        srv.setTrialInput({ trialId: `diag_warmup_${cond.name}`, seed, iterations: 1000, branch: "a" });
        await runSingleChromiumTrial({
          trialId: `diag_warmup_${cond.name}`,
          chromeBin,
          baseUrl: srv.baseUrl,
          condition: `DIAG_WARMUP_${cond.name}`,
          executeVariant: cond.executeVariant,
          deliveryMode: cond.mode,
          cacheState: "warm",
          branch: "a",
          trialIndex: 0,
          profileDir: prof,
          oracle: sweepOracles.get(1000),
          warmupOk: true,
          expectedMuldivWasmCalls: cond.enableWin32MbtMulDiv ? 1000 + PROBE_ABI_MULDIV_CALLS : 0,
          expectHookBound: cond.expectHookBound,
          summarizeServer: srv.summarizeTransfer,
          resetServerLog: srv.resetTransferLog,
        });

        let baselineZeroGuestMs: number | null = null;
        for (const n of sweepIterations) {
          const expectedCalls = cond.enableWin32MbtMulDiv ? n + PROBE_ABI_MULDIV_CALLS : 0;
          const subTrials: ChromiumTrialResult[] = [];
          for (let k = 1; k <= 2; k++) {
            const tid = `diag_${cond.name}_N${n}_${k}`;
            srv.setTrialInput({ trialId: tid, seed, iterations: n, branch: "a" });
            const { trial } = await runSingleChromiumTrial({
              trialId: tid,
              chromeBin,
              baseUrl: srv.baseUrl,
              condition: `DIAG_${cond.name}`,
              executeVariant: cond.executeVariant,
              deliveryMode: cond.mode,
              cacheState: "warm",
              branch: "a",
              trialIndex: k,
              profileDir: prof,
              oracle: sweepOracles.get(n),
              warmupOk: true,
              expectedMuldivWasmCalls: expectedCalls,
              expectHookBound: cond.expectHookBound,
              summarizeServer: srv.summarizeTransfer,
              resetServerLog: srv.resetTransferLog,
            });
            subTrials.push(trial);
          }
          const passed = subTrials.filter((t) => t.ok);
          const preps = passed.map((t) => t.deliveryPrepMs).filter((v): v is number => typeof v === "number");
          const firsts = passed.map((t) => t.firstResponseMs).filter((v): v is number => typeof v === "number");
          const guests = passed.map((t) => t.guestDurationMs).filter((v): v is number => typeof v === "number");
          const medGuest = guests.length > 0 ? median(guests) : null;
          if (n === 0) {
            baselineZeroGuestMs = medGuest;
          }
          const guestLoopOverZeroMs =
            medGuest !== null && baselineZeroGuestMs !== null ? medGuest - baselineZeroGuestMs : null;
          const nsPerCall =
            n > 0 && guestLoopOverZeroMs !== null ? (guestLoopOverZeroMs * 1_000_000) / n : null;
          iterationSweep.push({
            condition: cond.name,
            executeVariant: cond.executeVariant,
            iterations: n,
            expectedMulDivCalls: n + PROBE_ABI_MULDIV_CALLS,
            trials: subTrials.length,
            passCount: passed.length,
            medianDeliveryPrepMs: preps.length > 0 ? median(preps) : null,
            medianFirstResponseMs: firsts.length > 0 ? median(firsts) : null,
            medianGuestDurationMs: medGuest,
            medianTotalWallClockMs: median(subTrials.map((t) => t.totalWallClockMs)),
            guestLoopOverZeroMs,
            nsPerCall,
          });
        }
      } finally {
        await srv.close();
        safeRemoveDir(prof);
      }
    }

    const stageBreakdownSummary = Object.entries(summary).map(([key, st]) => {
      const idx = key.lastIndexOf(":");
      const condition = key.slice(0, idx);
      const cacheState = key.slice(idx + 1) as "cold" | "warm";
      const startupToFirst =
        st.medianDeliveryPrepMs !== null && st.medianFirstResponseMs !== null
          ? st.medianFirstResponseMs - st.medianDeliveryPrepMs
          : null;
      return {
        condition,
        cacheState,
        medianDeliveryPrepMs: st.medianDeliveryPrepMs,
        medianStartupToFirstResponseMs: startupToFirst,
        medianGuestDurationMs: st.medianGuestDurationMs,
        medianTotalWallClockMs: st.medianTotalWallClockMs,
      };
    });

    diagnostics = {
      note: "Diagnostic-only N-scaling sweep (warm, 2 trials/point, zero per-call timers) and benchmark stage breakdown",
      iterationSweep,
      stageBreakdownSummary,
    };
  }

  const sched = judgePlannedSchedule({
    expectedTrialKeys,
    actualTrialKeys: trials.map((t) => `${t.condition}:${t.cacheState}:${t.branch}:${t.trialIndex}`),
    trialPassFlags: trials.map((t) => t.ok),
    warmups,
    requiredNegativeTestNames: requiredNegativeTests,
    negativeTests,
    skipNegativeTests: Boolean(options.skipNegativeTests),
    isDiagnosticSubset: isIntegratedAbcd ? trialsCold < 5 || trialsWarm < 5 : trialsCold < 1,
    oracleOk,
  });

  return {
    schemaVersion: 3,
    kind: reportKind,
    integratedPassEligible: sched.integratedPassEligible,
    timestamp: new Date().toISOString(),
    chromeBin,
    chromeVersion,
    executeOutDir: path.resolve(options.executeOutDir),
    unmodifiedExecuteOutDir: options.unmodifiedExecuteOutDir
      ? path.resolve(options.unmodifiedExecuteOutDir)
      : null,
    specializedDistDir: path.resolve(options.specializedDistDir),
    artifactIdentifiers,
    referenceOracles,
    oracleErrors,
    warmups,
    provenance,
    trials,
    summary,
    effectDecomposition,
    ...(diagnostics ? { diagnostics } : {}),
    negativeTests,
    scheduleReasons: sched.reasons,
    allPassed: sched.allPassed,
  };
}
