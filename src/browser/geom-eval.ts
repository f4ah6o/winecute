import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { sha256Bytes } from "../inventory/inventory.ts";
import { startDeliveryServer } from "./delivery-server.ts";
import type { DeliveryMode, RunningDeliveryServer } from "./delivery-server.ts";
import {
  buildTestOnlySingleCallPerturbMulDivWasm,
  findChromeBinary,
  findWineBinary,
  runSingleChromiumTrial,
} from "./chromium-runner.ts";
import type { ChromiumTrialResult, ExecuteVariant } from "./chromium-runner.ts";
import { judgeNegativeTest, parseAndValidateProbeOutput } from "./eval-judge.ts";
import type { NegativeTestJudgment, ReferenceOracle } from "./eval-judge.ts";
import { computePairedEffectDecomposition, summarizeConditionGroups } from "./eval-stats.ts";
import type {
  ConditionSummaryStatsV4,
  EffectPairSpec,
  PairedEffectComparisonEntry,
} from "./eval-stats.ts";

export const GEOM_START_MARKER_PREFIX = "WINECUTE_GEOM_START";
export const GEOM_DONE_MARKER = "WINECUTE_GEOM_DONE";

export interface GeomSummaryLine {
  mode: "low" | "high";
  entities: number;
  visible: number;
  clipped: number;
  directCalls: number;
  indirectCalls: number;
}

export interface GeomReferenceOracle extends ReferenceOracle {
  preset: "low" | "high" | "restart_check";
  geomSummary: GeomSummaryLine;
}

export interface GeomPresetEvalResult {
  preset: "low" | "high";
  seed: number;
  entities: number;
  branch: "a" | "b";
  oracle: GeomReferenceOracle;
  warmups: Array<{ key: string; ok: boolean; error: string | null }>;
  trials: ChromiumTrialResult[];
  summary: Record<string, ConditionSummaryStatsV4>;
  effectDecomposition: PairedEffectComparisonEntry[];
  allPassed: boolean;
}

export interface GeomEvalReport {
  schemaVersion: 1;
  kind: "chromium_geom_fixture_eval";
  timestamp: string;
  chromeBin: string;
  chromeVersion: string;
  executeOutDir: string;
  specializedDistDir: string;
  geomExeSha256: string;
  win32WasmSha256: string;
  scopeDisclaimer: string;
  presets: Record<"low" | "high", GeomPresetEvalResult>;
  regressionAndNegativeTests: NegativeTestJudgment[];
  allPassed: boolean;
}

const GEOM_SUMMARY_RE =
  /^GEOM_SUMMARY MODE=(low|high) ENTITIES=(\d+) VISIBLE=(\d+) CLIPPED=(\d+) DIRECT_CALLS=(\d+) INDIRECT_CALLS=(\d+)$/;

export function parseGeomSummary(stdout: string): GeomSummaryLine | null {
  const lines = stdout
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim());
  const matches: GeomSummaryLine[] = [];
  for (const line of lines) {
    const m = line.match(GEOM_SUMMARY_RE);
    if (m) {
      matches.push({
        mode: m[1] as "low" | "high",
        entities: Number(m[2]),
        visible: Number(m[3]),
        clipped: Number(m[4]),
        directCalls: Number(m[5]),
        indirectCalls: Number(m[6]),
      });
    }
  }
  return matches.length === 1 ? matches[0]! : null;
}

export function validateGeomSummaryAgainstOracle(
  stdout: string,
  expected: GeomSummaryLine,
): string[] {
  const lines = stdout
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim());
  const summaryLines = lines.filter((l) => l.startsWith("GEOM_SUMMARY"));
  if (summaryLines.length === 0) return ["MISSING_GEOM_SUMMARY"];
  if (summaryLines.length > 1) return [`DUPLICATE_GEOM_SUMMARY:${summaryLines.length}`];
  const parsed = parseGeomSummary(stdout);
  if (!parsed) return [`MALFORMED_GEOM_SUMMARY:${summaryLines[0]}`];
  const reasons: string[] = [];
  if (parsed.mode !== expected.mode) {
    reasons.push(`GEOM_SUMMARY_MODE_MISMATCH:expected=${expected.mode}:actual=${parsed.mode}`);
  }
  if (parsed.entities !== expected.entities) {
    reasons.push(
      `GEOM_SUMMARY_ENTITIES_MISMATCH:expected=${expected.entities}:actual=${parsed.entities}`,
    );
  }
  if (parsed.visible !== expected.visible) {
    reasons.push(
      `GEOM_SUMMARY_VISIBLE_MISMATCH:expected=${expected.visible}:actual=${parsed.visible}`,
    );
  }
  if (parsed.clipped !== expected.clipped) {
    reasons.push(
      `GEOM_SUMMARY_CLIPPED_MISMATCH:expected=${expected.clipped}:actual=${parsed.clipped}`,
    );
  }
  if (parsed.directCalls !== expected.directCalls) {
    reasons.push(
      `GEOM_SUMMARY_DIRECT_CALLS_MISMATCH:expected=${expected.directCalls}:actual=${parsed.directCalls}`,
    );
  }
  if (parsed.indirectCalls !== expected.indirectCalls) {
    reasons.push(
      `GEOM_SUMMARY_INDIRECT_CALLS_MISMATCH:expected=${expected.indirectCalls}:actual=${parsed.indirectCalls}`,
    );
  }
  return reasons;
}

function applyGeomSummaryJudgment(
  trial: ChromiumTrialResult,
  fullStdout: string,
  expected: GeomSummaryLine,
): void {
  const geomReasons = validateGeomSummaryAgainstOracle(fullStdout, expected);
  if (geomReasons.length > 0) {
    trial.ok = false;
    trial.judgmentReasons.push(...geomReasons);
    trial.perfVerdict = "INVALID";
    if (!trial.perfInvalidReasons.includes("FUNCTIONAL_TRIAL_FAILED")) {
      trial.perfInvalidReasons.push("FUNCTIONAL_TRIAL_FAILED");
    }
  }
}

export const GEOM_EFFECT_PAIRS: ReadonlyArray<EffectPairSpec> = [
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "B_winecute_delivery",
    effectKind: "delivery",
    note: "Delivery specialization effect on geom.exe (replacement OFF)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_wine",
    note: "kwemu-entry Wasm dispatch (G) vs original Wine (A) on geom.exe (full delivery)",
  },
  {
    fromCondition: "B_winecute_delivery",
    toCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_wine",
    note: "kwemu-entry Wasm dispatch (H) vs original Wine (B) on geom.exe (specialized delivery)",
  },
  {
    fromCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    toCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    effectKind: "delivery",
    note: "Delivery specialization effect on geom.exe (kwemu-entry ON)",
  },
  {
    fromCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    toCondition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    effectKind: "startup_opt_vs_nontrap",
    note: "Startup pipeline opt (I) vs kwemu-entry (G) on geom.exe (full delivery)",
  },
  {
    fromCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    toCondition: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    effectKind: "startup_opt_vs_nontrap",
    note: "Startup pipeline opt (J) vs kwemu-entry (H) on geom.exe (specialized delivery)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    effectKind: "nontrap_opt_vs_wine",
    note: "Candidate I vs original Wine A on geom.exe (full delivery)",
  },
  {
    fromCondition: "B_winecute_delivery",
    toCondition: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    effectKind: "nontrap_opt_vs_wine",
    note: "Candidate J vs original Wine B on geom.exe (specialized delivery)",
  },
  {
    fromCondition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    toCondition: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    effectKind: "delivery",
    note: "Delivery specialization effect on geom.exe (kwemu-entry + startupOpt)",
  },
];

function safeRemoveDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
  } catch {
    // best-effort temp cleanup
  }
}

export function runHostWineGeomOracle(params: {
  pePath: string;
  preset: "low" | "high" | "restart_check";
  seed: number;
  entities: number;
  branch: "a" | "b";
  wineBin?: string;
}): GeomReferenceOracle {
  const wineBin = findWineBinary(params.wineBin);
  const absPe = path.resolve(params.pePath);
  const peSha256 = sha256Bytes(new Uint8Array(readFileSync(absPe)));
  const oracleTrialId = `geom_oracle_${params.preset}`;
  const res = spawnSync(
    wineBin,
    [absPe, String(params.seed), String(params.entities), params.branch, oracleTrialId],
    {
      cwd: path.dirname(absPe),
      env: { ...process.env, WINEDEBUG: "-all" },
      encoding: "utf8",
      timeout: 30_000,
    },
  );
  if (res.error) {
    throw new Error(`Host Wine geom oracle spawn error: ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(
      `Host Wine geom oracle failed for preset=${params.preset} (exit=${res.status}, stderr=${(res.stderr ?? "").slice(0, 300)})`,
    );
  }
  const stdout = res.stdout ?? "";
  const parsed = parseAndValidateProbeOutput(stdout, oracleTrialId, {
    startMarkerPrefix: GEOM_START_MARKER_PREFIX,
    doneMarker: GEOM_DONE_MARKER,
  });
  const geomSummary = parseGeomSummary(stdout);
  if (!parsed.valid || !parsed.checksum || parsed.muldivCalls === null || !geomSummary) {
    throw new Error(
      `Host Wine geom oracle invalid for preset=${params.preset}: ${parsed.reasons.join(", ")}`,
    );
  }
  if (geomSummary.directCalls + geomSummary.indirectCalls !== parsed.muldivCalls) {
    throw new Error(
      `Host Wine geom oracle direct+indirect mismatch: ${geomSummary.directCalls}+${geomSummary.indirectCalls} != ${parsed.muldivCalls}`,
    );
  }
  if (geomSummary.indirectCalls === 0 || geomSummary.clipped === 0) {
    throw new Error(
      `Host Wine geom oracle missing indirect/clipped activity: indirect=${geomSummary.indirectCalls}, clipped=${geomSummary.clipped}`,
    );
  }
  return {
    preset: params.preset,
    inputKey: `${params.seed}:${params.entities}:${params.branch}`,
    seed: params.seed,
    iterations: params.entities,
    branch: params.branch,
    exitCode: 0,
    checksum: parsed.checksum,
    muldivCalls: parsed.muldivCalls,
    doneMarkerSeen: true,
    wineBin,
    peSha256,
    geomSummary,
  };
}

interface GeomConditionSpec {
  name: string;
  mode: DeliveryMode;
  executeVariant: ExecuteVariant;
  enableWin32MbtMulDiv: boolean;
  enableWin32MbtMulDivNonTrap: boolean;
  enableStartupOpt: boolean;
  expectHookBound: boolean;
  expectNonTrap: boolean;
}

const GEOM_CONDITIONS: ReadonlyArray<GeomConditionSpec> = [
  {
    name: "A_upstream_execute_standard",
    mode: "full",
    executeVariant: "patched_hook_disabled",
    enableWin32MbtMulDiv: false,
    enableWin32MbtMulDivNonTrap: false,
    enableStartupOpt: false,
    expectHookBound: false,
    expectNonTrap: false,
  },
  {
    name: "B_winecute_delivery",
    mode: "specialized",
    executeVariant: "patched_hook_disabled",
    enableWin32MbtMulDiv: false,
    enableWin32MbtMulDivNonTrap: false,
    enableStartupOpt: false,
    expectHookBound: false,
    expectNonTrap: false,
  },
  {
    name: "G_upstream_execute_plus_win32_mbt_nontrap",
    mode: "full",
    executeVariant: "patched_hook_nontrap",
    enableWin32MbtMulDiv: true,
    enableWin32MbtMulDivNonTrap: true,
    enableStartupOpt: false,
    expectHookBound: true,
    expectNonTrap: true,
  },
  {
    name: "H_winecute_delivery_plus_win32_mbt_nontrap",
    mode: "specialized",
    executeVariant: "patched_hook_nontrap",
    enableWin32MbtMulDiv: true,
    enableWin32MbtMulDivNonTrap: true,
    enableStartupOpt: false,
    expectHookBound: true,
    expectNonTrap: true,
  },
  {
    name: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    mode: "full",
    executeVariant: "patched_hook_nontrap_opt",
    enableWin32MbtMulDiv: true,
    enableWin32MbtMulDivNonTrap: true,
    enableStartupOpt: true,
    expectHookBound: true,
    expectNonTrap: true,
  },
  {
    name: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    mode: "specialized",
    executeVariant: "patched_hook_nontrap_opt",
    enableWin32MbtMulDiv: true,
    enableWin32MbtMulDivNonTrap: true,
    enableStartupOpt: true,
    expectHookBound: true,
    expectNonTrap: true,
  },
];

export async function runGeomEvalSuite(options: {
  executeOutDir: string;
  geomExePath: string;
  specializedDistDir: string;
  win32WasmPath: string;
  win32CapabilitiesPath: string;
  win32BuildRecordPath?: string;
  trialsCold?: number;
  trialsWarm?: number;
  chromeBin?: string;
  wineBin?: string;
}): Promise<GeomEvalReport> {
  const { bin: chromeBin, version: chromeVersion } = findChromeBinary(options.chromeBin);
  const trialsCold = options.trialsCold ?? 5;
  const trialsWarm = options.trialsWarm ?? 5;
  const geomExeSha256 = sha256Bytes(new Uint8Array(readFileSync(path.resolve(options.geomExePath))));
  const win32WasmSha256 = sha256Bytes(new Uint8Array(readFileSync(path.resolve(options.win32WasmPath))));

  let expectedWin32WasmSha256: string | undefined = win32WasmSha256;
  if (options.win32BuildRecordPath && existsSync(options.win32BuildRecordPath)) {
    const rec = JSON.parse(readFileSync(options.win32BuildRecordPath, "utf8")) as {
      wasmSha256?: string;
    };
    if (typeof rec.wasmSha256 === "string" && /^[0-9a-f]{64}$/i.test(rec.wasmSha256)) {
      expectedWin32WasmSha256 = rec.wasmSha256.toLowerCase();
    }
  }

  const presetSpecs: ReadonlyArray<{
    preset: "low" | "high";
    seed: number;
    entities: number;
    branch: "a" | "b";
  }> = [
    { preset: "low", seed: 1337, entities: 1500, branch: "a" },
    { preset: "high", seed: 1337, entities: 20000, branch: "b" },
  ];

  const presetResults = {} as Record<"low" | "high", GeomPresetEvalResult>;

  for (const ps of presetSpecs) {
    const oracle = runHostWineGeomOracle({
      pePath: options.geomExePath,
      preset: ps.preset,
      seed: ps.seed,
      entities: ps.entities,
      branch: ps.branch,
      wineBin: options.wineBin,
    });

    const trials: ChromiumTrialResult[] = [];
    const warmups: Array<{ key: string; ok: boolean; error: string | null }> = [];

    // Cold trials (order-balanced across A/B/G/H/I/J with alternating direction per round)
    if (trialsCold > 0) {
      const coldServers = new Map<string, RunningDeliveryServer>();
      try {
        for (const cond of GEOM_CONDITIONS) {
          const srv = await startDeliveryServer({
            mode: cond.mode,
            executeOutDir: options.executeOutDir,
            probeExePath: options.geomExePath,
            startMarkerPrefix: GEOM_START_MARKER_PREFIX,
            specializedDistDir: cond.mode === "specialized" ? options.specializedDistDir : undefined,
            win32WasmPath: cond.enableWin32MbtMulDiv ? options.win32WasmPath : undefined,
            expectedWin32WasmSha256: cond.enableWin32MbtMulDiv ? expectedWin32WasmSha256 : undefined,
            win32CapabilitiesPath: cond.enableWin32MbtMulDiv ? options.win32CapabilitiesPath : undefined,
            enableWin32MbtMulDiv: cond.enableWin32MbtMulDiv,
            enableWin32MbtMulDivNonTrap: cond.enableWin32MbtMulDivNonTrap,
            enableStartupOpt: cond.enableStartupOpt,
            cacheControl: "no-store",
          });
          coldServers.set(cond.name, srv);
        }

        for (let round = 1; round <= trialsCold; round++) {
          const ordered = GEOM_CONDITIONS.map(
            (_, offset) => GEOM_CONDITIONS[(round - 1 + offset) % GEOM_CONDITIONS.length]!,
          );
          if (round % 2 === 0) ordered.reverse();
          for (const cond of ordered) {
            const srv = coldServers.get(cond.name)!;
            const trialId = `geom_${ps.preset}_${cond.name}_cold_${round}`;
            srv.setTrialInput({
              trialId,
              seed: ps.seed,
              iterations: ps.entities,
              branch: ps.branch,
            });
            const profileDir = mkdtempSync(
              path.join(os.tmpdir(), `winecute-geom-cold-${ps.preset}-${cond.name}-${round}-`),
            );
            try {
              const { trial, fullStdout } = await runSingleChromiumTrial({
                trialId,
                chromeBin,
                baseUrl: srv.baseUrl,
                condition: cond.name,
                executeVariant: cond.executeVariant,
                deliveryMode: cond.mode,
                cacheState: "cold",
                branch: ps.branch,
                trialIndex: round,
                profileDir,
                oracle,
                warmupOk: true,
                expectedMuldivWasmCalls: cond.enableWin32MbtMulDiv ? oracle.muldivCalls : 0,
                expectHookBound: cond.expectHookBound,
                expectNonTrap: cond.expectNonTrap,
                enableStartupOpt: cond.enableStartupOpt,
                startMarkerPrefix: GEOM_START_MARKER_PREFIX,
                doneMarker: GEOM_DONE_MARKER,
                summarizeServer: srv.summarizeTransfer,
                resetServerLog: srv.resetTransferLog,
              });
              applyGeomSummaryJudgment(trial, fullStdout, oracle.geomSummary);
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

    // Warm trials (isolated persistent profile per condition, order-balanced)
    if (trialsWarm > 0) {
      const warmServers = new Map<string, RunningDeliveryServer>();
      const warmProfiles = new Map<string, string>();
      const warmupOkMap = new Map<string, boolean>();
      try {
        for (const cond of GEOM_CONDITIONS) {
          const srv = await startDeliveryServer({
            mode: cond.mode,
            executeOutDir: options.executeOutDir,
            probeExePath: options.geomExePath,
            startMarkerPrefix: GEOM_START_MARKER_PREFIX,
            specializedDistDir: cond.mode === "specialized" ? options.specializedDistDir : undefined,
            win32WasmPath: cond.enableWin32MbtMulDiv ? options.win32WasmPath : undefined,
            expectedWin32WasmSha256: cond.enableWin32MbtMulDiv ? expectedWin32WasmSha256 : undefined,
            win32CapabilitiesPath: cond.enableWin32MbtMulDiv ? options.win32CapabilitiesPath : undefined,
            enableWin32MbtMulDiv: cond.enableWin32MbtMulDiv,
            enableWin32MbtMulDivNonTrap: cond.enableWin32MbtMulDivNonTrap,
            enableStartupOpt: cond.enableStartupOpt,
            cacheControl: "public, max-age=3600",
          });
          const prof = mkdtempSync(
            path.join(os.tmpdir(), `winecute-geom-warm-${ps.preset}-${cond.name}-`),
          );
          warmServers.set(cond.name, srv);
          warmProfiles.set(cond.name, prof);

          const warmupId = `geom_warmup_${ps.preset}_${cond.name}`;
          srv.setTrialInput({
            trialId: warmupId,
            seed: ps.seed,
            iterations: ps.entities,
            branch: ps.branch,
          });
          const { trial: wTrial, fullStdout: wStdout } = await runSingleChromiumTrial({
            trialId: warmupId,
            chromeBin,
            baseUrl: srv.baseUrl,
            condition: `${cond.name}_warmup`,
            executeVariant: cond.executeVariant,
            deliveryMode: cond.mode,
            cacheState: "warm",
            branch: ps.branch,
            trialIndex: 0,
            profileDir: prof,
            oracle,
            warmupOk: true,
            expectedMuldivWasmCalls: cond.enableWin32MbtMulDiv ? oracle.muldivCalls : 0,
            expectHookBound: cond.expectHookBound,
            expectNonTrap: cond.expectNonTrap,
            enableStartupOpt: cond.enableStartupOpt,
            startMarkerPrefix: GEOM_START_MARKER_PREFIX,
            doneMarker: GEOM_DONE_MARKER,
            summarizeServer: srv.summarizeTransfer,
            resetServerLog: srv.resetTransferLog,
          });
          applyGeomSummaryJudgment(wTrial, wStdout, oracle.geomSummary);
          warmupOkMap.set(cond.name, wTrial.ok);
          warmups.push({
            key: `${ps.preset}:${cond.name}:warm`,
            ok: wTrial.ok,
            error: wTrial.ok ? null : wTrial.judgmentReasons.join("; "),
          });
        }

        for (let round = 1; round <= trialsWarm; round++) {
          const ordered = GEOM_CONDITIONS.map(
            (_, offset) => GEOM_CONDITIONS[(round - 1 + offset) % GEOM_CONDITIONS.length]!,
          );
          if (round % 2 === 0) ordered.reverse();
          for (const cond of ordered) {
            if (!warmupOkMap.get(cond.name)) continue;
            const srv = warmServers.get(cond.name)!;
            const prof = warmProfiles.get(cond.name)!;
            const trialId = `geom_${ps.preset}_${cond.name}_warm_${round}`;
            srv.setTrialInput({
              trialId,
              seed: ps.seed,
              iterations: ps.entities,
              branch: ps.branch,
            });
            const { trial, fullStdout } = await runSingleChromiumTrial({
              trialId,
              chromeBin,
              baseUrl: srv.baseUrl,
              condition: cond.name,
              executeVariant: cond.executeVariant,
              deliveryMode: cond.mode,
              cacheState: "warm",
              branch: ps.branch,
              trialIndex: round,
              profileDir: prof,
              oracle,
              warmupOk: warmupOkMap.get(cond.name) ?? false,
              expectedMuldivWasmCalls: cond.enableWin32MbtMulDiv ? oracle.muldivCalls : 0,
              expectHookBound: cond.expectHookBound,
              expectNonTrap: cond.expectNonTrap,
              enableStartupOpt: cond.enableStartupOpt,
              startMarkerPrefix: GEOM_START_MARKER_PREFIX,
              doneMarker: GEOM_DONE_MARKER,
              summarizeServer: srv.summarizeTransfer,
              resetServerLog: srv.resetTransferLog,
            });
            applyGeomSummaryJudgment(trial, fullStdout, oracle.geomSummary);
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

    const { summary } = summarizeConditionGroups(trials);
    const minPairs = Math.min(trialsCold, trialsWarm);
    const effectDecomposition = computePairedEffectDecomposition(
      trials,
      GEOM_EFFECT_PAIRS,
      Math.max(1, minPairs),
    );
    const expectedCount = GEOM_CONDITIONS.length * (trialsCold + trialsWarm);
    const presetPassed =
      trials.length === expectedCount &&
      trials.every((t) => t.ok && t.perfVerdict === "VALID") &&
      warmups.every((w) => w.ok) &&
      effectDecomposition.every((e) => e.comparisonVerdict === "VALID");

    presetResults[ps.preset] = {
      preset: ps.preset,
      seed: ps.seed,
      entities: ps.entities,
      branch: ps.branch,
      oracle,
      warmups,
      trials,
      summary,
      effectDecomposition,
      allPassed: presetPassed,
    };
  }

  // Dedicated Section 5 regression & negative tests on geom.exe
  const regressionAndNegativeTests: NegativeTestJudgment[] = [];
  const oracleLow = presetResults.low.oracle;

  // 1. Process restart isolation test (two sequential runs with distinct seeds on the same server)
  {
    const oracleRestart = runHostWineGeomOracle({
      pePath: options.geomExePath,
      preset: "restart_check",
      seed: 4242,
      entities: 1500,
      branch: "a",
      wineBin: options.wineBin,
    });
    const srv = await startDeliveryServer({
      mode: "specialized",
      executeOutDir: options.executeOutDir,
      probeExePath: options.geomExePath,
      startMarkerPrefix: GEOM_START_MARKER_PREFIX,
      specializedDistDir: options.specializedDistDir,
      win32WasmPath: options.win32WasmPath,
      expectedWin32WasmSha256,
      win32CapabilitiesPath: options.win32CapabilitiesPath,
      enableWin32MbtMulDiv: true,
      enableWin32MbtMulDivNonTrap: true,
      cacheControl: "no-store",
    });
    const prof1 = mkdtempSync(path.join(os.tmpdir(), "winecute-geom-restart-1-"));
    const prof2 = mkdtempSync(path.join(os.tmpdir(), "winecute-geom-restart-2-"));
    try {
      srv.setTrialInput({ trialId: "geom_restart_1", seed: 1337, iterations: 1500, branch: "a" });
      const { trial: t1, fullStdout: t1Stdout } = await runSingleChromiumTrial({
        trialId: "geom_restart_1",
        chromeBin,
        baseUrl: srv.baseUrl,
        condition: "REG_restart_1",
        executeVariant: "patched_hook_nontrap",
        deliveryMode: "specialized",
        cacheState: "cold",
        branch: "a",
        trialIndex: 1,
        profileDir: prof1,
        oracle: oracleLow,
        expectedMuldivWasmCalls: oracleLow.muldivCalls,
        expectHookBound: true,
        expectNonTrap: true,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
        summarizeServer: srv.summarizeTransfer,
        resetServerLog: srv.resetTransferLog,
      });
      applyGeomSummaryJudgment(t1, t1Stdout, oracleLow.geomSummary);

      srv.setTrialInput({ trialId: "geom_restart_2", seed: 4242, iterations: 1500, branch: "a" });
      const { trial: t2, fullStdout: t2Stdout } = await runSingleChromiumTrial({
        trialId: "geom_restart_2",
        chromeBin,
        baseUrl: srv.baseUrl,
        condition: "REG_restart_2",
        executeVariant: "patched_hook_nontrap",
        deliveryMode: "specialized",
        cacheState: "cold",
        branch: "a",
        trialIndex: 2,
        profileDir: prof2,
        oracle: oracleRestart,
        expectedMuldivWasmCalls: oracleRestart.muldivCalls,
        expectHookBound: true,
        expectNonTrap: true,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
        summarizeServer: srv.summarizeTransfer,
        resetServerLog: srv.resetTransferLog,
      });
      applyGeomSummaryJudgment(t2, t2Stdout, oracleRestart.geomSummary);

      const reasons: string[] = [];
      if (!t1.ok) reasons.push(`RUN1_FAILED:${t1.judgmentReasons.join(",")}`);
      if (!t2.ok) reasons.push(`RUN2_FAILED:${t2.judgmentReasons.join(",")}`);
      if (t1.checksum === t2.checksum) reasons.push("RESTART_CHECKSUMS_IDENTICAL");
      if (t1.staleBindingDetected === true || t2.staleBindingDetected === true) {
        reasons.push("STALE_BINDING_DETECTED");
      }
      if (t1.prologueMismatches !== 0 || t2.prologueMismatches !== 0) {
        reasons.push(
          `UNEXPECTED_OR_MISSING_PROLOGUE_MISMATCH:t1=${String(t1.prologueMismatches)}:t2=${String(t2.prologueMismatches)}`,
        );
      }
      regressionAndNegativeTests.push({
        name: "geom_nontrap_process_restart_isolation",
        passed: reasons.length === 0,
        reasons,
        phase: "none",
        errorCode: reasons.length === 0 ? "NONE" : "RESTART_ISOLATION_FAILED",
        targetUrl: null,
        httpStatus: null,
        trialId: "geom_restart_2",
        fixtureMulDivCalls: t2.fixtureMulDivCalls,
        internalMulDivCalls: t2.internalMulDivCalls,
        committedMulDivCalls: t2.committedMulDivCalls,
        hookBound: t2.hookBound,
        observerArmed: t2.observerArmed,
        targetInt3Observed: t2.targetInt3Observed,
        kwemuEntryFallbacks: t2.kwemuEntryFallbacks,
        prologueMismatches: t2.prologueMismatches,
        int3Traps: t2.int3Traps,
        nonTrapCalls: t2.nonTrapCalls,
        entryPrologueBeforeHex: t2.entryPrologueBeforeHex,
        entryPrologueAfterRunHex: t2.entryPrologueAfterRunHex,
      });
    } finally {
      await srv.close();
      safeRemoveDir(prof1);
      safeRemoveDir(prof2);
    }
  }

  // 2. Disconnected hook on candidate J (geom.exe) -> MUST FAIL despite matching checksum
  {
    const trialId = "neg_geom_disconnected_hook";
    const srv = await startDeliveryServer({
      mode: "specialized",
      executeOutDir: options.executeOutDir,
      probeExePath: options.geomExePath,
      startMarkerPrefix: GEOM_START_MARKER_PREFIX,
      specializedDistDir: options.specializedDistDir,
      enableWin32MbtMulDiv: false,
      enableStartupOpt: true,
      trialInput: { trialId, seed: 1337, iterations: 1500, branch: "a" },
    });
    const prof = mkdtempSync(path.join(os.tmpdir(), "winecute-geom-neg-disconn-"));
    try {
      const { trial, fullStdout } = await runSingleChromiumTrial({
        trialId,
        chromeBin,
        baseUrl: srv.baseUrl,
        condition: "NEG_geom_disconnected",
        deliveryMode: "specialized",
        cacheState: "cold",
        branch: "a",
        trialIndex: 1,
        profileDir: prof,
        oracle: oracleLow,
        expectedMuldivWasmCalls: oracleLow.muldivCalls,
        expectHookBound: true,
        enableStartupOpt: true,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
        summarizeServer: srv.summarizeTransfer,
        resetServerLog: srv.resetTransferLog,
      });
      regressionAndNegativeTests.push(
        judgeNegativeTest(
          {
            name: "geom_nontrap_opt_disconnected_hook_fails",
            expectSuccess: false,
            expectedExactFixtureMulDivCalls: 0,
            expectedMaxTotalMulDivCalls: 0,
            requireNormalTrialReasonPrefix: "MULDIV_WASM_CALLS_MISMATCH",
          },
          {
            trialId,
            trialOk: trial.ok,
            exitCode: trial.exitCode,
            stdout: fullStdout,
            failure: trial.failure,
            serverNotFoundUrls: trial.serverTransfer.filesNotFound,
            server200Urls: trial.serverTransfer.filesServed,
            fixtureMulDivCalls: trial.fixtureMulDivCalls,
            internalMulDivCalls: trial.internalMulDivCalls,
            hookBound: trial.hookBound,
            normalTrialReasons: trial.judgmentReasons,
          },
        ),
      );
    } finally {
      await srv.close();
      safeRemoveDir(prof);
    }
  }

  // 3. Single-call +1 perturb on candidate J (target tuple (31, 47, 13) calibration call in geom.c)
  {
    const trialId = "neg_geom_single_perturb";
    const perturbWasm = buildTestOnlySingleCallPerturbMulDivWasm(31, 47, 13);
    const srv = await startDeliveryServer({
      mode: "specialized",
      executeOutDir: options.executeOutDir,
      probeExePath: options.geomExePath,
      startMarkerPrefix: GEOM_START_MARKER_PREFIX,
      specializedDistDir: options.specializedDistDir,
      win32WasmBytesOverride: perturbWasm,
      testOnlyExpectedWin32WasmSha256: sha256Bytes(perturbWasm),
      win32CapabilitiesPath: options.win32CapabilitiesPath,
      enableWin32MbtMulDiv: true,
      enableWin32MbtMulDivNonTrap: true,
      enableStartupOpt: true,
      trialInput: { trialId, seed: 1337, iterations: 1500, branch: "a" },
    });
    const prof = mkdtempSync(path.join(os.tmpdir(), "winecute-geom-neg-perturb-"));
    try {
      const { trial, fullStdout } = await runSingleChromiumTrial({
        trialId,
        chromeBin,
        baseUrl: srv.baseUrl,
        condition: "NEG_geom_perturb",
        deliveryMode: "specialized",
        cacheState: "cold",
        branch: "a",
        trialIndex: 1,
        profileDir: prof,
        oracle: oracleLow,
        expectedMuldivWasmCalls: oracleLow.muldivCalls,
        expectHookBound: true,
        expectNonTrap: true,
        enableStartupOpt: true,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
        summarizeServer: srv.summarizeTransfer,
        resetServerLog: srv.resetTransferLog,
      });
      regressionAndNegativeTests.push(
        judgeNegativeTest(
          {
            name: "geom_nontrap_opt_single_call_perturb_changes_checksum",
            expectSuccess: false,
            expectedExactFixtureMulDivCalls: oracleLow.muldivCalls,
            expectedExactCommitted: oracleLow.muldivCalls,
            expectedExactDelegated: 0,
            requireObserverArmed: true,
            expectedExactTargetInt3Observed: 0,
            expectedExactKwemuEntryFallbacks: 0,
            expectedExactPrologueMismatches: 0,
            expectedExactInt3Traps: 0,
            expectedExactNonTrapCalls: oracleLow.muldivCalls,
            forbidInt3EntryByte: true,
            requireHookBound: true,
            requireNormalTrialReasonPrefix: "CHECKSUM_MISMATCH",
          },
          {
            trialId,
            trialOk: trial.ok,
            exitCode: trial.exitCode,
            stdout: fullStdout,
            failure: trial.failure,
            serverNotFoundUrls: trial.serverTransfer.filesNotFound,
            server200Urls: trial.serverTransfer.filesServed,
            fixtureMulDivCalls: trial.fixtureMulDivCalls,
            internalMulDivCalls: trial.internalMulDivCalls,
            committedMulDivCalls: trial.committedMulDivCalls,
            delegatedMulDivCalls: trial.delegatedMulDivCalls,
            actualChecksum: trial.checksum,
            hookBound: trial.hookBound,
            normalTrialReasons: trial.judgmentReasons,
            observerArmed: trial.observerArmed,
            targetInt3Observed: trial.targetInt3Observed,
            unrelatedInt3Observed: trial.unrelatedInt3Observed,
            kwemuEntryFallbacks: trial.kwemuEntryFallbacks,
            prologueMismatches: trial.prologueMismatches,
            int3Traps: trial.int3Traps,
            nonTrapCalls: trial.nonTrapCalls,
            entryByteBefore: trial.entryByteBefore,
            entryByteAfterBind: trial.entryByteAfterBind,
            entryByteAfterRun: trial.entryByteAfterRun,
          },
        ),
      );
    } finally {
      await srv.close();
      safeRemoveDir(prof);
    }
  }

  // 4. Corrupted win32_mbt.wasm SHA-256 mismatch on candidate J -> rejected before guest launch
  {
    const trialId = "neg_geom_wasm_sha_mismatch";
    const srv = await startDeliveryServer({
      mode: "specialized",
      executeOutDir: options.executeOutDir,
      probeExePath: options.geomExePath,
      startMarkerPrefix: GEOM_START_MARKER_PREFIX,
      specializedDistDir: options.specializedDistDir,
      win32WasmPath: options.win32WasmPath,
      expectedWin32WasmSha256,
      win32CapabilitiesPath: options.win32CapabilitiesPath,
      enableWin32MbtMulDiv: true,
      enableWin32MbtMulDivNonTrap: true,
      enableStartupOpt: true,
      corruptAsset: "win32_mbt.wasm",
      trialInput: { trialId, seed: 1337, iterations: 1500, branch: "a" },
    });
    const prof = mkdtempSync(path.join(os.tmpdir(), "winecute-geom-neg-sha-"));
    try {
      const { trial, fullStdout } = await runSingleChromiumTrial({
        trialId,
        chromeBin,
        baseUrl: srv.baseUrl,
        condition: "NEG_geom_sha",
        deliveryMode: "specialized",
        cacheState: "cold",
        branch: "a",
        trialIndex: 1,
        profileDir: prof,
        enableStartupOpt: true,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
        summarizeServer: srv.summarizeTransfer,
        resetServerLog: srv.resetTransferLog,
      });
      regressionAndNegativeTests.push(
        judgeNegativeTest(
          {
            name: "geom_nontrap_opt_wasm_sha256_mismatch_rejects_before_launch",
            expectSuccess: false,
            expectedPhase: "hash_verify",
            expectedErrorCode: "HASH_MISMATCH",
            expectedTargetUrl: "/win32_mbt.wasm",
            expectedHttpStatus: 200,
          },
          {
            trialId,
            trialOk: trial.ok,
            exitCode: trial.exitCode,
            stdout: fullStdout,
            failure: trial.failure,
            serverNotFoundUrls: trial.serverTransfer.filesNotFound,
            server200Urls: trial.serverTransfer.filesServed,
          },
        ),
      );
    } finally {
      await srv.close();
      safeRemoveDir(prof);
    }
  }

  const allPassed =
    presetResults.low.allPassed &&
    presetResults.high.allPassed &&
    regressionAndNegativeTests.every((t) => t.passed);

  return {
    schemaVersion: 1,
    kind: "chromium_geom_fixture_eval",
    timestamp: new Date().toISOString(),
    chromeBin,
    chromeVersion,
    executeOutDir: path.resolve(options.executeOutDir),
    specializedDistDir: path.resolve(options.specializedDistDir),
    geomExeSha256,
    win32WasmSha256,
    scopeDisclaimer:
      "Scoped strictly to custom Win64 PE fixture geom.exe (coordinate transforms, viewport rect clipping, 64-entry ring-buffer memory accesses, direct + GetProcAddress indirect MulDiv calls). Do NOT extrapolate to general Windows games or arbitrary workloads.",
    presets: presetResults,
    regressionAndNegativeTests,
    allPassed,
  };
}
