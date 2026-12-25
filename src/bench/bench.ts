import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { sha256Bytes } from "../inventory/inventory.ts";
import { SpecializedDeliveryAdapter } from "../verify/verifier.ts";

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
  medianInitialTransferBytes: number;
  medianTotalTransferBytes: number;
  totalReplacedApiCalls: number;
  totalFallbackCount: number;
}

export interface BenchReport {
  schemaVersion: 1;
  fixture: string;
  peSha256: string;
  expectedChecksum: string;
  runner: string;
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

export function runBenchSuite(config: BenchConfig): BenchReport {
  const wineBin = config.wineBin ?? "wine64";
  const peArgs = config.peArgs ?? ["42", "200000", "a"];
  const peSha256 = sha256Bytes(new Uint8Array(readFileSync(config.pePath)));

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

  for (const mode of modes) {
    // Pre-warm adapters before timed warm trials so trial 0 is genuinely warm (0 transfer bytes)
    if (mode === "warm") {
      for (const condition of config.conditions) {
        const isSpecialized = condition === "B" || condition === "D";
        const adapter = isSpecialized
          ? new SpecializedDeliveryAdapter(config.specializedDistDir, config.fullRuntimeDir)
          : new SpecializedDeliveryAdapter(config.fullRuntimeDir, null);
        if (isSpecialized) {
          adapter.prefetchEager();
        } else {
          adapter.prefetchAll();
        }
        warmAdapters.set(condition, adapter);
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
        const firstResponseMs = performance.now() - tFetch0;

        const run = runSingleWineTrial(config.pePath, peArgs, wineBin);
        const replacedApiCalls = useMoonBitApi ? 0 : 0; // Wired to win32.mbt Wasm in PR 2
        const delegatedApiCalls = run.mulDivCalls;

        let status: "PASS" | "FAIL" = "PASS";
        let failReason: string | null = null;
        if (run.timedOut) {
          status = "FAIL";
          failReason = "timeout";
        } else if (run.exitCode !== 0 || !run.doneMarker) {
          status = "FAIL";
          failReason = `bad_exit_or_marker(exit=${run.exitCode},done=${run.doneMarker})`;
        } else if (run.checksum !== expectedChecksum) {
          status = "FAIL";
          failReason = `checksum_mismatch(expected=${expectedChecksum},got=${run.checksum})`;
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
          checksum: run.checksum,
          doneMarker: run.doneMarker,
          timedOut: run.timedOut,
          firstResponseMs: Number(firstResponseMs.toFixed(3)),
          workloadDurationMs: Number(run.durationMs.toFixed(3)),
          initialTransferBytes,
          totalTransferBytes,
          fallbackToFullCount,
          replacedApiCalls,
          delegatedApiCalls,
          unsupportedApiCalls: 0,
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
      summaries.push({
        condition,
        mode,
        trials: subset.length,
        passCount: subset.filter((s) => s.status === "PASS").length,
        failCount: subset.filter((s) => s.status === "FAIL").length,
        medianWorkloadMs: Number(median(subset.map((s) => s.workloadDurationMs)).toFixed(3)),
        iqrWorkloadMs: Number(iqr(subset.map((s) => s.workloadDurationMs)).toFixed(3)),
        medianInitialTransferBytes: median(subset.map((s) => s.initialTransferBytes)),
        medianTotalTransferBytes: median(subset.map((s) => s.totalTransferBytes)),
        totalReplacedApiCalls: subset.reduce((acc, s) => acc + s.replacedApiCalls, 0),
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
    conditionsTested: config.conditions,
    summaries,
    trials,
  };
}
