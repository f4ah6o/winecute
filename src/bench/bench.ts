import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { sha256Bytes } from "../inventory/inventory.ts";
import { SpecializedDeliveryAdapter } from "../verify/verifier.ts";
import { Win32WasmBridge } from "../win32/bridge.ts";

export type BenchConditionId = "A" | "B" | "C" | "D";

/**
 * Isolated non-Chromium diagnostic modes.
 * By contract, diagnostic modes CANNOT emit an integrated PASS verdict or
 * guest-originated replacement call counts.
 */
export type DiagnosticMode = "native-wine-reference" | "wasm-replay" | "delivery-simulation";

export interface DiagnosticTrial {
  diagnosticMode: DiagnosticMode;
  condition: BenchConditionId;
  mode: "cold" | "warm";
  trialIndex: number;
  peSha256: string;
  exitCode: number | null;
  checksum: string | null;
  doneMarker: boolean;
  timedOut: boolean;
  /** Adapter/bridge setup time only (explicitly NOT guest firstResponseMs). */
  adapterSetupMs: number;
  /** Guest firstResponseMs is N/A in non-browser diagnostics. */
  firstResponseMs: null;
  durationMs: number;
  simulatedTransferBytes: number;
  fallbackToFullCount: number;
  /** Always null in diagnostic mode so replay cannot masquerade as guest replacement. */
  guestReplacedApiCalls: null;
  hostReplayMulDivCalls: number | null;
  diagnosticOk: boolean;
  failReason: string | null;
}

export interface DiagnosticReport {
  schemaVersion: 2;
  kind: "diagnostic";
  diagnosticMode: DiagnosticMode;
  integratedPassEligible: false;
  note: string;
  fixture: string;
  peSha256: string;
  expectedChecksum: string | null;
  win32MbtCommit: string | null;
  win32WasmSha256: string | null;
  win32WasmBytes: number | null;
  trials: DiagnosticTrial[];
}

export interface IntegratedTrial {
  trialId: string;
  condition: BenchConditionId;
  mode: "cold" | "warm";
  trialIndex: number;
  peSha256: string;
  exitCode: number | null;
  checksum: string | null;
  firstGuestMarkerReceived: boolean;
  doneMarker: boolean;
  timedOut: boolean;
  /** Wall-clock ms from launch request to first guest marker (never pre-launch setup). */
  firstResponseMs: number | null;
  /** Adapter/bridge setup time reported separately from guest execution. */
  adapterSetupMs: number;
  /** Real end-to-end wall-clock duration until guest completion (never sums host replay). */
  workloadDurationMs: number;
  /** Actual bytes transferred until first guest response. */
  initialTransferBytes: number;
  /** Actual bytes transferred until guest completion. */
  totalTransferBytes: number;
  fallbackToFullCount: number;
  /** Guest-originated MulDiv calls actually handled by MoonBit Wasm in-process. */
  replacedApiCalls: number;
  delegatedApiCalls: number;
  unsupportedApiCalls: number;
  status: "PASS" | "FAIL";
  failReason: string | null;
}

export interface IntegratedConditionSummary {
  condition: BenchConditionId;
  mode: "cold" | "warm";
  trials: number;
  passCount: number;
  failCount: number;
  medianFirstResponseMs: number | null;
  iqrFirstResponseMs: number | null;
  medianWorkloadMs: number;
  iqrWorkloadMs: number;
  medianInitialTransferBytes: number;
  medianTotalTransferBytes: number;
  totalReplacedApiCalls: number;
  totalDelegatedApiCalls: number;
  totalUnsupportedApiCalls: number;
  totalFallbackCount: number;
}

export function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
}

export function iqr(values: number[]): number {
  if (values.length < 4) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const q1 = sorted[Math.floor(sorted.length * 0.25)]!;
  const q3 = sorted[Math.floor(sorted.length * 0.75)]!;
  return q3 - q1;
}

export function summarizeIntegratedTrials(
  conditions: BenchConditionId[],
  trials: IntegratedTrial[],
): IntegratedConditionSummary[] {
  const summaries: IntegratedConditionSummary[] = [];
  const modes: Array<"cold" | "warm"> = ["cold", "warm"];
  for (const condition of conditions) {
    for (const mode of modes) {
      const subset = trials.filter((tr) => tr.condition === condition && tr.mode === mode);
      const frValues = subset.map((s) => s.firstResponseMs).filter((v): v is number => v !== null);
      summaries.push({
        condition,
        mode,
        trials: subset.length,
        passCount: subset.filter((s) => s.status === "PASS").length,
        failCount: subset.filter((s) => s.status === "FAIL").length,
        medianFirstResponseMs: frValues.length > 0 ? Number(median(frValues).toFixed(3)) : null,
        iqrFirstResponseMs: frValues.length >= 4 ? Number(iqr(frValues).toFixed(3)) : null,
        medianWorkloadMs: Number(median(subset.map((s) => s.workloadDurationMs)).toFixed(3)),
        iqrWorkloadMs: Number(iqr(subset.map((s) => s.workloadDurationMs)).toFixed(3)),
        medianInitialTransferBytes: median(subset.map((s) => s.initialTransferBytes)),
        medianTotalTransferBytes: median(subset.map((s) => s.totalTransferBytes)),
        totalReplacedApiCalls: subset.reduce((acc, s) => acc + s.replacedApiCalls, 0),
        totalDelegatedApiCalls: subset.reduce((acc, s) => acc + s.delegatedApiCalls, 0),
        totalUnsupportedApiCalls: subset.reduce((acc, s) => acc + s.unsupportedApiCalls, 0),
        totalFallbackCount: subset.reduce((acc, s) => acc + s.fallbackToFullCount, 0),
      });
    }
  }
  return summaries;
}

export interface DiagnosticConfig {
  diagnosticMode: DiagnosticMode;
  fixtureName: string;
  pePath: string;
  fullRuntimeDir?: string;
  specializedDistDir?: string;
  trialsPerMode: number;
  wineBin?: string;
  peArgs?: string[];
  win32WasmPath?: string;
  win32CapabilitiesPath?: string;
  win32MbtCommit?: string;
  enabledWin32Capabilities?: string[];
}

export function runNativeWineReference(
  pePath: string,
  peArgs: string[],
  wineBin = "wine64",
): {
  exitCode: number | null;
  timedOut: boolean;
  durationMs: number;
  checksum: string | null;
  doneMarker: boolean;
  mulDivCalls: number;
} {
  const t0 = performance.now();
  const res = spawnSync(wineBin, [path.resolve(pePath), ...peArgs], {
    cwd: path.dirname(path.resolve(pePath)),
    env: { ...process.env, WINEDEBUG: "-all" },
    encoding: "utf8",
    timeout: 30_000,
  });
  const durationMs = performance.now() - t0;
  const stdout = res.stdout ?? "";
  const checksumMatch = stdout.match(/CHECKSUM=(0x[0-9a-fA-F]+)/);
  const callsMatch = stdout.match(/MULDIV_CALLS=(\d+)/);
  const doneMarker = stdout.includes("WINECUTE_PROBE_DONE");
  return {
    exitCode: res.status,
    timedOut: res.signal === "SIGTERM" || res.error?.message.includes("ETIMEDOUT") === true,
    durationMs,
    checksum: checksumMatch?.[1] ?? null,
    doneMarker,
    mulDivCalls: callsMatch ? Number(callsMatch[1]) : 0,
  };
}

/**
 * Runs a single isolated diagnostic mode (`native-wine-reference`, `wasm-replay`,
 * or `delivery-simulation`). Never combines Wine execution + Wasm replay times
 * and never emits integrated PASS or guest-originated replacement counts.
 */
export async function runDiagnosticSuite(config: DiagnosticConfig): Promise<DiagnosticReport> {
  const wineBin = config.wineBin ?? "wine64";
  const peArgs = config.peArgs ?? ["42", "200000", "a"];
  const seed = Number(peArgs[0] ?? "42");
  const iterations = Number(peArgs[1] ?? "200000");
  const branch: "a" | "b" = peArgs[2] === "b" ? "b" : "a";
  const peSha256 = sha256Bytes(new Uint8Array(readFileSync(config.pePath)));
  const enabledCaps = config.enabledWin32Capabilities ?? ["win32.kernel32.MulDiv.v1"];

  let win32WasmSha256: string | null = null;
  let win32WasmBytes: number | null = null;
  let expectedChecksum: string | null = null;
  const trials: DiagnosticTrial[] = [];

  if (config.diagnosticMode === "native-wine-reference") {
    for (let t = 0; t < config.trialsPerMode; t++) {
      const run = runNativeWineReference(config.pePath, peArgs, wineBin);
      if (expectedChecksum === null && run.checksum) {
        expectedChecksum = run.checksum;
      }
      const ok = !run.timedOut && run.exitCode === 0 && run.doneMarker && run.checksum === expectedChecksum;
      trials.push({
        diagnosticMode: "native-wine-reference",
        condition: "A",
        mode: t === 0 ? "cold" : "warm",
        trialIndex: t,
        peSha256,
        exitCode: run.exitCode,
        checksum: run.checksum,
        doneMarker: run.doneMarker,
        timedOut: run.timedOut,
        adapterSetupMs: 0,
        firstResponseMs: null,
        durationMs: Number(run.durationMs.toFixed(3)),
        simulatedTransferBytes: 0,
        fallbackToFullCount: 0,
        guestReplacedApiCalls: null,
        hostReplayMulDivCalls: null,
        diagnosticOk: ok,
        failReason: ok ? null : `wine_reference_failed(exit=${run.exitCode},done=${run.doneMarker})`,
      });
    }
  } else if (config.diagnosticMode === "wasm-replay") {
    if (!config.win32WasmPath || !config.win32CapabilitiesPath) {
      throw new Error("wasm-replay diagnostic requires --win32-wasm and --win32-capabilities");
    }
    const tSetup0 = performance.now();
    const bridge = await Win32WasmBridge.load(
      config.win32WasmPath,
      config.win32CapabilitiesPath,
      enabledCaps,
    );
    const setupMs = performance.now() - tSetup0;
    win32WasmSha256 = bridge.wasmSha256;
    win32WasmBytes = bridge.wasmBytes;

    for (let t = 0; t < config.trialsPerMode; t++) {
      const replay = bridge.executeProbeWorkload(seed, iterations, branch);
      if (expectedChecksum === null) {
        expectedChecksum = replay.checksum;
      }
      const ok = replay.checksum === expectedChecksum && replay.mulDivCalls === iterations;
      trials.push({
        diagnosticMode: "wasm-replay",
        condition: "C",
        mode: t === 0 ? "cold" : "warm",
        trialIndex: t,
        peSha256,
        exitCode: 0,
        checksum: replay.checksum,
        doneMarker: true,
        timedOut: false,
        adapterSetupMs: t === 0 ? Number(setupMs.toFixed(3)) : 0,
        firstResponseMs: null,
        durationMs: Number(replay.wasmDispatchMs.toFixed(3)),
        simulatedTransferBytes: t === 0 ? bridge.wasmBytes : 0,
        fallbackToFullCount: 0,
        guestReplacedApiCalls: null,
        hostReplayMulDivCalls: replay.mulDivCalls,
        diagnosticOk: ok,
        failReason: ok ? null : "wasm_replay_mismatch",
      });
    }
  } else {
    if (!config.fullRuntimeDir || !config.specializedDistDir) {
      throw new Error("delivery-simulation diagnostic requires --runtime-full and --runtime-spec");
    }
    for (const cond of ["A", "B"] as const) {
      const isSpec = cond === "B";
      for (let t = 0; t < config.trialsPerMode; t++) {
        const t0 = performance.now();
        const adapter = isSpec
          ? new SpecializedDeliveryAdapter(config.specializedDistDir, config.fullRuntimeDir)
          : new SpecializedDeliveryAdapter(config.fullRuntimeDir, null);
        if (isSpec) {
          adapter.prefetchEager();
        } else {
          adapter.prefetchAll();
        }
        const setupMs = performance.now() - t0;
        const stats = adapter.getStats();
        const ok = !isSpec || stats.fallbackToFullCount === 0;
        trials.push({
          diagnosticMode: "delivery-simulation",
          condition: cond,
          mode: "cold",
          trialIndex: t,
          peSha256,
          exitCode: null,
          checksum: null,
          doneMarker: false,
          timedOut: false,
          adapterSetupMs: Number(setupMs.toFixed(3)),
          firstResponseMs: null,
          durationMs: Number(setupMs.toFixed(3)),
          simulatedTransferBytes: stats.initialTransferBytes,
          fallbackToFullCount: stats.fallbackToFullCount,
          guestReplacedApiCalls: null,
          hostReplayMulDivCalls: null,
          diagnosticOk: ok,
          failReason: ok ? null : `unexpected_fallback(${stats.fallbackToFullCount})`,
        });
      }
    }
  }

  return {
    schemaVersion: 2,
    kind: "diagnostic",
    diagnosticMode: config.diagnosticMode,
    integratedPassEligible: false,
    note: "Isolated diagnostic only; cannot be used as integrated Chromium PASS or guest replacement proof.",
    fixture: config.fixtureName,
    peSha256,
    expectedChecksum,
    win32MbtCommit: config.win32MbtCommit ?? null,
    win32WasmSha256,
    win32WasmBytes,
    trials,
  };
}
