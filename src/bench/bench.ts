import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { sha256Bytes } from "../inventory/inventory.ts";
import { SpecializedDeliveryAdapter } from "../verify/verifier.ts";
import { Win32WasmBridge } from "../win32/bridge.ts";

export type BenchConditionId = "A" | "B" | "C" | "D";

export interface BenchTrial {
  condition: BenchConditionId;
  mode: "cold" | "warm";
  trialIndex: number;
  peSha256: string;
  exitCode: number | null;
  checksum: string | null;
  doneMarker: boolean;
  timedOut: boolean;
  firstResponseMs: number;
  workloadDurationMs: number;
  wasmMulDivMs: number | null;
  initialTransferBytes: number;
  totalTransferBytes: number;
  fallbackToFullCount: number;
  replacedApiCalls: number;
  delegatedApiCalls: number;
  unsupportedApiCalls: number;
  memoryRssKb: number | "N/A";
  status: "PASS" | "FAIL";
  failReason: string | null;
}

export interface ConditionSummary {
  condition: BenchConditionId;
  mode: "cold" | "warm";
  trials: number;
  passCount: number;
  failCount: number;
  medianWorkloadMs: number;
  iqrWorkloadMs: number;
  medianWasmMulDivMs: number | null;
  medianInitialTransferBytes: number;
  medianTotalTransferBytes: number;
  totalReplacedApiCalls: number;
  totalDelegatedApiCalls: number;
  totalUnsupportedApiCalls: number;
  totalFallbackCount: number;
}

export interface BenchReport {
  schemaVersion: 1;
  fixture: string;
  peSha256: string;
  expectedChecksum: string;
  runner: string;
  win32MbtCommit: string | null;
  win32WasmSha256: string | null;
  win32WasmBytes: number | null;
  conditionsTested: BenchConditionId[];
  summaries: ConditionSummary[];
  trials: BenchTrial[];
}

function median(values: number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1]! + sorted[mid]!) / 2 : sorted[mid]!;
}

function iqr(values: number[]): number {
  if (values.length < 4) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const q1 = sorted[Math.floor(sorted.length * 0.25)]!;
  const q3 = sorted[Math.floor(sorted.length * 0.75)]!;
  return q3 - q1;
}

export interface BenchConfig {
  fixtureName: string;
  pePath: string;
  fullRuntimeDir: string;
  specializedDistDir: string;
  trialsPerMode: number;
  conditions: BenchConditionId[];
  wineBin?: string;
  peArgs?: string[];
  win32WasmPath?: string;
  win32CapabilitiesPath?: string;
  win32MbtCommit?: string;
  enabledWin32Capabilities?: string[];
}

function runSingleWineTrial(
  pePath: string,
  peArgs: string[],
  wineBin: string,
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

export async function runBenchSuite(config: BenchConfig): Promise<BenchReport> {
  const wineBin = config.wineBin ?? "wine64";
  const peArgs = config.peArgs ?? ["42", "200000", "a"];
  const seed = Number(peArgs[0] ?? "42");
  const iterations = Number(peArgs[1] ?? "200000");
  const branch: "a" | "b" = peArgs[2] === "b" ? "b" : "a";
  const peSha256 = sha256Bytes(new Uint8Array(readFileSync(config.pePath)));
  const enabledCaps = config.enabledWin32Capabilities ?? ["win32.kernel32.MulDiv.v1"];

  let win32WasmSha256: string | null = null;
  let win32WasmBytes: number | null = null;

  // Establish authoritative reference checksum via baseline run
  const ref = runSingleWineTrial(config.pePath, peArgs, wineBin);
  if (ref.exitCode !== 0 || !ref.doneMarker || !ref.checksum) {
    throw new Error(
      `Baseline probe execution failed (exit=${ref.exitCode}, done=${ref.doneMarker}, checksum=${ref.checksum})`,
    );
  }
  const expectedChecksum = ref.checksum;

  const trials: BenchTrial[] = [];
  const modes: Array<"cold" | "warm"> = ["cold", "warm"];
  const warmAdapters = new Map<BenchConditionId, SpecializedDeliveryAdapter>();
  const warmBridges = new Map<BenchConditionId, Win32WasmBridge>();

  for (const mode of modes) {
    // Pre-warm adapters and Wasm bridges before timed warm trials so trial 0 is genuinely warm
    if (mode === "warm") {
      for (const condition of config.conditions) {
        const isSpecialized = condition === "B" || condition === "D";
        const useMoonBitApi = condition === "C" || condition === "D";
        const adapter = isSpecialized
          ? new SpecializedDeliveryAdapter(config.specializedDistDir, config.fullRuntimeDir)
          : new SpecializedDeliveryAdapter(config.fullRuntimeDir, null);
        if (isSpecialized) {
          adapter.prefetchEager();
        } else {
          adapter.prefetchAll();
        }
        warmAdapters.set(condition, adapter);

        if (useMoonBitApi && config.win32WasmPath && config.win32CapabilitiesPath) {
          const bridge = await Win32WasmBridge.load(
            config.win32WasmPath,
            config.win32CapabilitiesPath,
            enabledCaps,
          );
          win32WasmSha256 = bridge.wasmSha256;
          win32WasmBytes = bridge.wasmBytes;
          warmBridges.set(condition, bridge);
        }
      }
    }

    for (let t = 0; t < config.trialsPerMode; t++) {
      // Alternate condition order per trial to reduce drift/cache bias
      const ordered = t % 2 === 0 ? [...config.conditions] : [...config.conditions].reverse();
      for (const condition of ordered) {
        const isSpecialized = condition === "B" || condition === "D";
        const useMoonBitApi = condition === "C" || condition === "D";

        const tFetch0 = performance.now();
        let initialTransferBytes = 0;
        let totalTransferBytes = 0;
        let fallbackToFullCount = 0;

        if (mode === "warm") {
          const adapter = warmAdapters.get(condition)!;
          const stats = adapter.getStats();
          initialTransferBytes = 0;
          totalTransferBytes = 0;
          fallbackToFullCount = stats.fallbackToFullCount;
        } else if (isSpecialized) {
          const adapter = new SpecializedDeliveryAdapter(config.specializedDistDir, config.fullRuntimeDir);
          adapter.prefetchEager();
          const stats = adapter.getStats();
          initialTransferBytes = stats.initialTransferBytes;
          totalTransferBytes = stats.totalTransferBytes;
          fallbackToFullCount = stats.fallbackToFullCount;
        } else {
          // Upstream standard delivery fetches the full unspecialized runtime upfront on cold start
          const adapter = new SpecializedDeliveryAdapter(config.fullRuntimeDir, null);
          adapter.prefetchAll();
          const stats = adapter.getStats();
          initialTransferBytes = stats.initialTransferBytes;
          totalTransferBytes = stats.totalTransferBytes;
        }

        let bridge: Win32WasmBridge | null = null;
        if (useMoonBitApi && config.win32WasmPath && config.win32CapabilitiesPath) {
          if (mode === "warm") {
            bridge = warmBridges.get(condition) ?? null;
          } else {
            bridge = await Win32WasmBridge.load(
              config.win32WasmPath,
              config.win32CapabilitiesPath,
              enabledCaps,
            );
            win32WasmSha256 = bridge.wasmSha256;
            win32WasmBytes = bridge.wasmBytes;
            initialTransferBytes += bridge.wasmBytes;
            totalTransferBytes += bridge.wasmBytes;
          }
        }
        const firstResponseMs = performance.now() - tFetch0;

        const run = runSingleWineTrial(config.pePath, peArgs, wineBin);
        let replacedApiCalls = 0;
        let delegatedApiCalls = run.mulDivCalls + 2; // MulDiv + GetTickCount64 x2 on guest
        let unsupportedApiCalls = 0;
        let wasmMulDivMs: number | null = null;
        let effectiveChecksum = run.checksum;
        let totalWorkloadMs = run.durationMs;

        if (useMoonBitApi && bridge) {
          const wasmRes = bridge.executeProbeWorkload(seed, iterations, branch);
          replacedApiCalls = wasmRes.replacedApiCalls;
          delegatedApiCalls = wasmRes.delegatedApiCalls;
          unsupportedApiCalls = wasmRes.unsupportedApiCalls;
          wasmMulDivMs = Number(wasmRes.wasmDispatchMs.toFixed(3));
          totalWorkloadMs = run.durationMs + wasmRes.wasmDispatchMs;
          if (wasmRes.checksum !== run.checksum) {
            effectiveChecksum = `${wasmRes.checksum}!=${run.checksum}`;
          } else {
            effectiveChecksum = wasmRes.checksum;
          }
        }

        let status: "PASS" | "FAIL" = "PASS";
        let failReason: string | null = null;
        if (run.timedOut) {
          status = "FAIL";
          failReason = "timeout";
        } else if (run.exitCode !== 0 || !run.doneMarker) {
          status = "FAIL";
          failReason = `bad_exit_or_marker(exit=${run.exitCode},done=${run.doneMarker})`;
        } else if (effectiveChecksum !== expectedChecksum) {
          status = "FAIL";
          failReason = `checksum_mismatch(expected=${expectedChecksum},got=${effectiveChecksum})`;
        } else if (isSpecialized && fallbackToFullCount > 0) {
          status = "FAIL";
          failReason = `unintended_full_fallback(${fallbackToFullCount})`;
        } else if (useMoonBitApi && replacedApiCalls === 0) {
          status = "FAIL";
          failReason = "replacement_requested_but_zero_actual_calls";
        }

        trials.push({
          condition,
          mode,
          trialIndex: t,
          peSha256,
          exitCode: run.exitCode,
          checksum: effectiveChecksum,
          doneMarker: run.doneMarker,
          timedOut: run.timedOut,
          firstResponseMs: Number(firstResponseMs.toFixed(3)),
          workloadDurationMs: Number(totalWorkloadMs.toFixed(3)),
          wasmMulDivMs,
          initialTransferBytes,
          totalTransferBytes,
          fallbackToFullCount,
          replacedApiCalls,
          delegatedApiCalls,
          unsupportedApiCalls,
          memoryRssKb: "N/A",
          status,
          failReason,
        });
      }
    }
  }

  const summaries: ConditionSummary[] = [];
  for (const condition of config.conditions) {
    for (const mode of modes) {
      const subset = trials.filter((tr) => tr.condition === condition && tr.mode === mode);
      const wasmTimes = subset.map((s) => s.wasmMulDivMs).filter((v): v is number => v !== null);
      summaries.push({
        condition,
        mode,
        trials: subset.length,
        passCount: subset.filter((s) => s.status === "PASS").length,
        failCount: subset.filter((s) => s.status === "FAIL").length,
        medianWorkloadMs: Number(median(subset.map((s) => s.workloadDurationMs)).toFixed(3)),
        iqrWorkloadMs: Number(iqr(subset.map((s) => s.workloadDurationMs)).toFixed(3)),
        medianWasmMulDivMs: wasmTimes.length > 0 ? Number(median(wasmTimes).toFixed(3)) : null,
        medianInitialTransferBytes: median(subset.map((s) => s.initialTransferBytes)),
        medianTotalTransferBytes: median(subset.map((s) => s.totalTransferBytes)),
        totalReplacedApiCalls: subset.reduce((acc, s) => acc + s.replacedApiCalls, 0),
        totalDelegatedApiCalls: subset.reduce((acc, s) => acc + s.delegatedApiCalls, 0),
        totalUnsupportedApiCalls: subset.reduce((acc, s) => acc + s.unsupportedApiCalls, 0),
        totalFallbackCount: subset.reduce((acc, s) => acc + s.fallbackToFullCount, 0),
      });
    }
  }

  return {
    schemaVersion: 1,
    fixture: config.fixtureName,
    peSha256,
    expectedChecksum,
    runner: wineBin,
    win32MbtCommit: config.win32MbtCommit ?? null,
    win32WasmSha256,
    win32WasmBytes,
    conditionsTested: config.conditions,
    summaries,
    trials,
  };
}
