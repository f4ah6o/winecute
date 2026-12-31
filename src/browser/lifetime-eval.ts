import { spawn, spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { sha256Bytes } from "../inventory/inventory.ts";
import { startDeliveryServer } from "./delivery-server.ts";
import { findChromeBinary, findWineBinary } from "./chromium-runner.ts";
import { parseAndValidateProbeOutput } from "./eval-judge.ts";

export const LIFETIME_START_MARKER_PREFIX = "WINECUTE_LIFETIME_START";
export const LIFETIME_DONE_MARKER = "WINECUTE_LIFETIME_DONE";

export type LifetimeScenarioStatus = "PASS" | "FAIL" | "NOT_RUN";

export interface LifetimeEventSnapshot {
  tag: string;
  coreInstanceId: string;
  timestampMs: number;
  registeredPcHex: string;
  bindingGeneration: number;
  bindingOwnerId: number;
  mappingVersion: number;
  bindingMappingVersion: number;
  nonTrapCalls: number;
  fixtureMulDivCalls: number;
  internalMulDivCalls: number;
  committed: number;
  kwemuEntryFallbacks: number;
  prologueMismatches: number;
  unmapInvalidations: number;
  rejectedInvalidBinds: number;
  lastClearReason: string;
  action?: string;
  ownerLabel?: string;
  caseLabel?: string;
  phaseLabel?: string;
  requestedPcHex?: string;
  targetPcHex?: string;
  bindAccepted?: boolean;
  observedPrologueHex?: string | null;
  guestBeforeHex?: string;
  guestAfterHex?: string;
  observedHostAfterHex?: string | null;
}

export interface LifetimeWin32MbtStats {
  coreInstanceId: string | null;
  dispatchMode: string | null;
  bindingGeneration: number | null;
  bindingOwnerId: number | null;
  mappingVersion: number | null;
  bindingMappingVersion: number | null;
  registeredPcHex: string | null;
  unmapInvalidations: number | null;
  rejectedInvalidBinds: number | null;
  lastClearReason: string | null;
  postTeardownRegisteredPcHex: string | null;
  postTeardownClearReason: string | null;
  kwemuEntryFallbacks: number | null;
  prologueMismatches: number | null;
  nonTrapCalls: number | null;
  fixtureMulDivCalls: number | null;
  internalMulDivCalls: number | null;
  committed: number | null;
  int3Traps: number | null;
  hookBound: boolean | null;
  nonTrapMode: boolean | null;
  lifetimeEvents: LifetimeEventSnapshot[];
}

export interface ParsedLifetimePhase {
  name: string;
  fields: Record<string, string>;
}

export interface LifetimeOracleResult {
  scenario: "unmap_remap" | "prologue_mutate";
  seed: number;
  callsPerPhase: number;
  exitCode: number;
  checksum: string;
  totalCalls: number;
  pid: string | null;
  phases: Record<string, ParsedLifetimePhase>;
  wineBin: string;
  peSha256: string;
}

export interface LifetimeTrialReport {
  scenario: "unmap_remap" | "prologue_mutate";
  trialIndex: number;
  trialId: string;
  status: LifetimeScenarioStatus;
  reasons: string[];
  exitCode: number;
  coreInstanceId: string | null;
  guestPid: string | null;
  sameCoreConfirmed: boolean;
  sameProcessConfirmed: boolean;
  reusedExactVa: boolean | null;
  reusedPcHex: string | null;
  identicalPrologueOnRemap: boolean | null;
  mutationTimestampMs: number | null;
  prologueBeforeHex: string | null;
  prologueAfterHex: string | null;
  observedHostAfterHex: string | null;
  oracleChecksum: string;
  actualChecksum: string | null;
  oracleTotalCalls: number;
  actualTotalCalls: number | null;
  phaseChecksumsMatchOracle: boolean;
  phases: Record<string, ParsedLifetimePhase>;
  stats: LifetimeWin32MbtStats | null;
  workerErrors: string[];
  stdoutSnippet: string;
}

export interface LifetimeEvalReport {
  schemaVersion: 1;
  kind: "chromium_kwemu_lifetime_eval";
  timestamp: string;
  chromeBin: string;
  chromeVersion: string;
  executeOutDir: string;
  specializedDistDir: string;
  lifetimeExeSha256: string;
  win32WasmSha256: string;
  scopeDisclaimer: string;
  oracles: Record<"unmap_remap" | "prologue_mutate", LifetimeOracleResult>;
  scenarios: {
    unmap_remap: {
      status: LifetimeScenarioStatus;
      trials: LifetimeTrialReport[];
      reasons: string[];
    };
    prologue_mutate: {
      status: LifetimeScenarioStatus;
      trials: LifetimeTrialReport[];
      reasons: string[];
    };
  };
  allPassed: boolean;
}

export function parseLifetimePhases(stdout: string): {
  pid: string | null;
  phases: Record<string, ParsedLifetimePhase>;
} {
  const lines = stdout
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim());
  let pid: string | null = null;
  const phases: Record<string, ParsedLifetimePhase> = {};
  for (const line of lines) {
    if (line.startsWith(LIFETIME_START_MARKER_PREFIX) || line.startsWith("LIFETIME_META ")) {
      const m = line.match(/\bPID=(\d+)\b/);
      if (m) pid = m[1]!;
    } else if (line.startsWith("LIFETIME_PHASE ")) {
      const tokens = line.slice("LIFETIME_PHASE ".length).split(/\s+/);
      const fields: Record<string, string> = {};
      for (const tok of tokens) {
        const eq = tok.indexOf("=");
        if (eq > 0) {
          fields[tok.slice(0, eq)] = tok.slice(eq + 1);
        }
      }
      if (fields.NAME) {
        phases[fields.NAME] = { name: fields.NAME, fields };
      }
    }
  }
  return { pid, phases };
}

export function judgeUnmapRemapTrial(params: {
  trialId: string;
  trialIndex: number;
  exitCode: number;
  stdout: string;
  workerErrors: string[];
  stats: LifetimeWin32MbtStats | null;
  oracle: LifetimeOracleResult;
}): LifetimeTrialReport {
  const reasons: string[] = [];
  const parsed = parseAndValidateProbeOutput(params.stdout, params.trialId, {
    startMarkerPrefix: LIFETIME_START_MARKER_PREFIX,
    doneMarker: LIFETIME_DONE_MARKER,
  });
  const { pid, phases } = parseLifetimePhases(params.stdout);
  const stats = params.stats;
  const events = stats?.lifetimeEvents ?? [];

  const remapPhase = phases["remap_b_unregistered"] ?? phases["remap_b_same_va"];
  const reusedExactVaRaw = remapPhase?.fields["REUSED_EXACT_VA"];
  const reusedExactVa = reusedExactVaRaw === "1" ? true : reusedExactVaRaw === "0" ? false : null;
  const reusedPcHex = remapPhase?.fields["ACTUAL_PC"] ?? null;
  const identicalPrologueRaw = remapPhase?.fields["IDENTICAL_PROLOGUE"];
  const identicalPrologueOnRemap =
    identicalPrologueRaw === "1" ? true : identicalPrologueRaw === "0" ? false : null;

  const coreIds = new Set(events.map((e) => e.coreInstanceId).filter(Boolean));
  if (stats?.coreInstanceId) coreIds.add(stats.coreInstanceId);
  const sameCoreConfirmed = Boolean(stats?.coreInstanceId) && coreIds.size === 1 && events.length >= 10;
  const sameProcessConfirmed = Boolean(pid);

  // Fail-closed: if same-VA reuse could not be forced, status MUST be NOT_RUN (never PASS).
  if (reusedExactVa === false) {
    return {
      scenario: "unmap_remap",
      trialIndex: params.trialIndex,
      trialId: params.trialId,
      status: "NOT_RUN",
      reasons: ["SAME_VA_REUSE_NOT_ACHIEVED"],
      exitCode: params.exitCode,
      coreInstanceId: stats?.coreInstanceId ?? null,
      guestPid: pid,
      sameCoreConfirmed,
      sameProcessConfirmed,
      reusedExactVa: false,
      reusedPcHex,
      identicalPrologueOnRemap,
      mutationTimestampMs: null,
      prologueBeforeHex: null,
      prologueAfterHex: null,
      observedHostAfterHex: null,
      oracleChecksum: params.oracle.checksum,
      actualChecksum: parsed.checksum,
      oracleTotalCalls: params.oracle.totalCalls,
      actualTotalCalls: parsed.muldivCalls,
      phaseChecksumsMatchOracle: false,
      phases,
      stats,
      workerErrors: params.workerErrors,
      stdoutSnippet: params.stdout.slice(0, 600),
    };
  }

  if (params.exitCode !== 0) reasons.push(`NON_ZERO_EXIT:${params.exitCode}`);
  if (params.workerErrors.length > 0) reasons.push(`WORKER_ERRORS:${params.workerErrors.join(",")}`);
  if (!parsed.valid) reasons.push(`INVALID_PROBE_OUTPUT:${parsed.reasons.join(",")}`);
  if (parsed.checksum !== params.oracle.checksum) {
    reasons.push(`CHECKSUM_MISMATCH:expected=${params.oracle.checksum}:actual=${String(parsed.checksum)}`);
  }
  if (parsed.muldivCalls !== params.oracle.totalCalls) {
    reasons.push(`TOTAL_CALLS_MISMATCH:expected=${params.oracle.totalCalls}:actual=${String(parsed.muldivCalls)}`);
  }
  if (!stats) {
    reasons.push("MISSING_WIN32_MBT_STATS");
  }
  if (!sameCoreConfirmed) reasons.push("SAME_CORE_NOT_CONFIRMED");
  if (!sameProcessConfirmed) reasons.push("SAME_PROCESS_PID_MISSING");
  if (reusedExactVa !== true) reasons.push("REUSED_EXACT_VA_OBSERVATION_MISSING");
  if (identicalPrologueOnRemap !== true) reasons.push("IDENTICAL_PROLOGUE_NOT_CONFIRMED");

  let phaseChecksumsMatchOracle = true;
  for (const pname of ["owner_a_delegated", "remap_b_unregistered", "owner_c_reregistered"]) {
    const exp = params.oracle.phases[pname]?.fields["CHECKSUM"];
    const act = phases[pname]?.fields["CHECKSUM"];
    if (!exp || !act || exp !== act) {
      phaseChecksumsMatchOracle = false;
      reasons.push(`PHASE_CHECKSUM_MISMATCH:${pname}:expected=${String(exp)}:actual=${String(act)}`);
    }
  }

  const byTag = (tag: string): LifetimeEventSnapshot | undefined => events.find((e) => e.tag === tag);
  const rejNull = byTag("register_reject:null_pc");
  const rejUnmapped = byTag("register_reject:unmapped_pc");
  const rejNonExec = byTag("register_reject:non_exec_rw");
  const rejDup = byTag("register_reject:already_bound");
  const regA = byTag("register:owner_a");
  const snapA = byTag("snapshot:after_owner_a_calls");
  const snapUnmapA = byTag("snapshot:after_unmap_a");
  const snapRemapBefore = byTag("snapshot:after_remap_b_before_calls");
  const snapRemapAfter = byTag("snapshot:after_remap_b_calls");
  const regC = byTag("register:owner_c");
  const snapC = byTag("snapshot:after_owner_c_calls");
  const snapFinalUnmap = byTag("snapshot:after_final_unmap");

  for (const [label, ev] of [
    ["register_reject:null_pc", rejNull],
    ["register_reject:unmapped_pc", rejUnmapped],
    ["register_reject:non_exec_rw", rejNonExec],
    ["register_reject:already_bound", rejDup],
    ["register:owner_a", regA],
    ["snapshot:after_owner_a_calls", snapA],
    ["snapshot:after_unmap_a", snapUnmapA],
    ["snapshot:after_remap_b_before_calls", snapRemapBefore],
    ["snapshot:after_remap_b_calls", snapRemapAfter],
    ["register:owner_c", regC],
    ["snapshot:after_owner_c_calls", snapC],
    ["snapshot:after_final_unmap", snapFinalUnmap],
  ] as const) {
    if (!ev) reasons.push(`MISSING_LIFETIME_EVENT:${label}`);
  }

  const n = params.oracle.callsPerPhase;
  if (rejNull && rejNull.bindAccepted !== false) reasons.push("NULL_PC_BIND_NOT_REJECTED");
  if (rejUnmapped && rejUnmapped.bindAccepted !== false) reasons.push("UNMAPPED_PC_BIND_NOT_REJECTED");
  if (rejNonExec && rejNonExec.bindAccepted !== false) reasons.push("NON_EXEC_PC_BIND_NOT_REJECTED");
  if (rejDup && rejDup.bindAccepted !== false) reasons.push("DUPLICATE_BIND_NOT_REJECTED");
  if (stats && (stats.rejectedInvalidBinds === null || stats.rejectedInvalidBinds < 4)) {
    reasons.push(`REJECTED_INVALID_BINDS_TOO_LOW:${String(stats.rejectedInvalidBinds)}`);
  }

  if (regA) {
    if (regA.bindAccepted !== true) reasons.push("OWNER_A_BIND_FAILED");
    if (regA.bindingGeneration !== 1) reasons.push(`OWNER_A_GEN_MISMATCH:${regA.bindingGeneration}`);
    if (regA.bindingOwnerId !== 101) reasons.push(`OWNER_A_ID_MISMATCH:${regA.bindingOwnerId}`);
  }
  if (snapA && regA) {
    const deltaA = snapA.nonTrapCalls - regA.nonTrapCalls;
    if (deltaA !== n) reasons.push(`OWNER_A_DELEGATION_DELTA_MISMATCH:expected=${n}:actual=${deltaA}`);
    if (snapA.prologueMismatches !== 0) reasons.push(`OWNER_A_UNEXPECTED_PROLOGUE_MISMATCH:${snapA.prologueMismatches}`);
  }
  if (snapUnmapA) {
    if (snapUnmapA.registeredPcHex !== "0x0") reasons.push(`UNMAP_A_PC_NOT_CLEARED:${snapUnmapA.registeredPcHex}`);
    if (snapUnmapA.lastClearReason !== "page_invalidated") {
      reasons.push(`UNMAP_A_CLEAR_REASON_MISMATCH:${snapUnmapA.lastClearReason}`);
    }
    if (snapUnmapA.unmapInvalidations < 1) reasons.push("UNMAP_A_INVALIDATION_COUNT_ZERO");
    if (snapUnmapA.observedPrologueHex !== null) reasons.push("UNMAP_A_MEMORY_STILL_READABLE");
  }
  if (snapRemapBefore && snapRemapAfter) {
    if (snapRemapBefore.registeredPcHex !== "0x0") reasons.push(`REMAP_B_PRE_PC_NOT_ZERO:${snapRemapBefore.registeredPcHex}`);
    if (snapRemapAfter.registeredPcHex !== "0x0") reasons.push(`REMAP_B_POST_PC_NOT_ZERO:${snapRemapAfter.registeredPcHex}`);
    const staleDelta = snapRemapAfter.nonTrapCalls - snapRemapBefore.nonTrapCalls;
    if (staleDelta !== 0) reasons.push(`STALE_DELEGATION_OCCURRED_ON_REMAP_B:delta=${staleDelta}`);
    if (snapRemapAfter.committed - snapRemapBefore.committed !== 0) {
      reasons.push("STALE_COMMITTED_ON_REMAP_B");
    }
  }
  if (regC && regA) {
    if (regC.bindAccepted !== true) reasons.push("OWNER_C_BIND_FAILED");
    if (regC.bindingGeneration !== regA.bindingGeneration + 1) {
      reasons.push(`OWNER_C_GEN_NOT_INCREMENTED:a=${regA.bindingGeneration}:c=${regC.bindingGeneration}`);
    }
    if (regC.bindingOwnerId !== 102) reasons.push(`OWNER_C_ID_MISMATCH:${regC.bindingOwnerId}`);
    if (regC.requestedPcHex !== regA.requestedPcHex) {
      reasons.push(`OWNER_C_PC_NOT_SAME_VA:a=${regA.requestedPcHex}:c=${regC.requestedPcHex}`);
    }
  }
  if (snapC && regC) {
    const deltaC = snapC.nonTrapCalls - regC.nonTrapCalls;
    if (deltaC !== n) reasons.push(`OWNER_C_DELEGATION_DELTA_MISMATCH:expected=${n}:actual=${deltaC}`);
  }
  if (snapFinalUnmap) {
    if (snapFinalUnmap.registeredPcHex !== "0x0") reasons.push(`FINAL_UNMAP_PC_NOT_CLEARED:${snapFinalUnmap.registeredPcHex}`);
    if (snapFinalUnmap.lastClearReason !== "page_invalidated") {
      reasons.push(`FINAL_UNMAP_CLEAR_REASON_MISMATCH:${snapFinalUnmap.lastClearReason}`);
    }
    if (snapFinalUnmap.unmapInvalidations < 2) reasons.push(`FINAL_UNMAP_INVALIDATIONS_LOW:${snapFinalUnmap.unmapInvalidations}`);
  }
  if (stats) {
    if (stats.postTeardownRegisteredPcHex !== "0x0") {
      reasons.push(`POST_TEARDOWN_PC_NOT_ZERO:${String(stats.postTeardownRegisteredPcHex)}`);
    }
    if (stats.postTeardownClearReason !== "teardown") {
      reasons.push(`POST_TEARDOWN_REASON_MISMATCH:${String(stats.postTeardownClearReason)}`);
    }
    if (stats.int3Traps !== 0) reasons.push(`UNEXPECTED_INT3_TRAPS:${String(stats.int3Traps)}`);
  }

  return {
    scenario: "unmap_remap",
    trialIndex: params.trialIndex,
    trialId: params.trialId,
    status: reasons.length === 0 ? "PASS" : "FAIL",
    reasons,
    exitCode: params.exitCode,
    coreInstanceId: stats?.coreInstanceId ?? null,
    guestPid: pid,
    sameCoreConfirmed,
    sameProcessConfirmed,
    reusedExactVa,
    reusedPcHex,
    identicalPrologueOnRemap,
    mutationTimestampMs: null,
    prologueBeforeHex: phases["owner_a_delegated"]?.fields["PROLOGUE"] ?? null,
    prologueAfterHex: remapPhase?.fields["PROLOGUE"] ?? null,
    observedHostAfterHex: snapRemapBefore?.observedPrologueHex ?? null,
    oracleChecksum: params.oracle.checksum,
    actualChecksum: parsed.checksum,
    oracleTotalCalls: params.oracle.totalCalls,
    actualTotalCalls: parsed.muldivCalls,
    phaseChecksumsMatchOracle,
    phases,
    stats,
    workerErrors: params.workerErrors,
    stdoutSnippet: params.stdout.slice(0, 600),
  };
}

export function judgePrologueMutateTrial(params: {
  trialId: string;
  trialIndex: number;
  exitCode: number;
  stdout: string;
  workerErrors: string[];
  stats: LifetimeWin32MbtStats | null;
  oracle: LifetimeOracleResult;
}): LifetimeTrialReport {
  const reasons: string[] = [];
  const parsed = parseAndValidateProbeOutput(params.stdout, params.trialId, {
    startMarkerPrefix: LIFETIME_START_MARKER_PREFIX,
    doneMarker: LIFETIME_DONE_MARKER,
  });
  const { pid, phases } = parseLifetimePhases(params.stdout);
  const stats = params.stats;
  const events = stats?.lifetimeEvents ?? [];

  const coreIds = new Set(events.map((e) => e.coreInstanceId).filter(Boolean));
  if (stats?.coreInstanceId) coreIds.add(stats.coreInstanceId);
  const sameCoreConfirmed = Boolean(stats?.coreInstanceId) && coreIds.size === 1 && events.length >= 7;
  const sameProcessConfirmed = Boolean(pid);

  if (params.exitCode !== 0) reasons.push(`NON_ZERO_EXIT:${params.exitCode}`);
  if (params.workerErrors.length > 0) reasons.push(`WORKER_ERRORS:${params.workerErrors.join(",")}`);
  if (!parsed.valid) reasons.push(`INVALID_PROBE_OUTPUT:${parsed.reasons.join(",")}`);
  if (parsed.checksum !== params.oracle.checksum) {
    reasons.push(`CHECKSUM_MISMATCH:expected=${params.oracle.checksum}:actual=${String(parsed.checksum)}`);
  }
  if (parsed.muldivCalls !== params.oracle.totalCalls) {
    reasons.push(`TOTAL_CALLS_MISMATCH:expected=${params.oracle.totalCalls}:actual=${String(parsed.muldivCalls)}`);
  }
  if (!stats) reasons.push("MISSING_WIN32_MBT_STATS");
  if (!sameCoreConfirmed) reasons.push("SAME_CORE_NOT_CONFIRMED");
  if (!sameProcessConfirmed) reasons.push("SAME_PROCESS_PID_MISSING");

  let phaseChecksumsMatchOracle = true;
  for (const pname of [
    "prologue_v1_delegated",
    "mismatch_trigger_call",
    "post_clear_no_revival",
    "prologue_v2_reregistered",
  ]) {
    const exp = params.oracle.phases[pname]?.fields["CHECKSUM"];
    const act = phases[pname]?.fields["CHECKSUM"];
    if (!exp || !act || exp !== act) {
      phaseChecksumsMatchOracle = false;
      reasons.push(`PHASE_CHECKSUM_MISMATCH:${pname}:expected=${String(exp)}:actual=${String(act)}`);
    }
  }

  const byTag = (tag: string): LifetimeEventSnapshot | undefined => events.find((e) => e.tag === tag);
  const regV1 = byTag("register:prologue_v1");
  const snapV1 = byTag("snapshot:after_v1_calls");
  const mutEv = byTag("mutation:live_patch_a2");
  const snapTrigger = byTag("snapshot:after_trigger_call");
  const snapNoRevival = byTag("snapshot:after_no_revival_calls");
  const regV2 = byTag("register:prologue_v2");
  const snapV2 = byTag("snapshot:after_v2_reregistered_calls");
  const snapFinalUnmap = byTag("snapshot:after_final_unmap");

  for (const [label, ev] of [
    ["register:prologue_v1", regV1],
    ["snapshot:after_v1_calls", snapV1],
    ["mutation:live_patch_a2", mutEv],
    ["snapshot:after_trigger_call", snapTrigger],
    ["snapshot:after_no_revival_calls", snapNoRevival],
    ["register:prologue_v2", regV2],
    ["snapshot:after_v2_reregistered_calls", snapV2],
    ["snapshot:after_final_unmap", snapFinalUnmap],
  ] as const) {
    if (!ev) reasons.push(`MISSING_LIFETIME_EVENT:${label}`);
  }

  const n = params.oracle.callsPerPhase;
  if (regV1) {
    if (regV1.bindAccepted !== true) reasons.push("PROLOGUE_V1_BIND_FAILED");
    if (regV1.bindingGeneration !== 1) reasons.push(`PROLOGUE_V1_GEN_MISMATCH:${regV1.bindingGeneration}`);
  }
  if (snapV1 && regV1) {
    const delta1 = snapV1.nonTrapCalls - regV1.nonTrapCalls;
    if (delta1 !== n) reasons.push(`PROLOGUE_V1_DELEGATION_DELTA_MISMATCH:expected=${n}:actual=${delta1}`);
    if (snapV1.prologueMismatches !== 0) reasons.push(`PROLOGUE_V1_UNEXPECTED_MISMATCH:${snapV1.prologueMismatches}`);
  }
  if (mutEv) {
    if (!mutEv.guestBeforeHex || !mutEv.guestAfterHex || mutEv.guestBeforeHex === mutEv.guestAfterHex) {
      reasons.push("MUTATION_BEFORE_AFTER_HEX_NOT_DISTINCT");
    }
    if (!mutEv.observedHostAfterHex || mutEv.observedHostAfterHex !== mutEv.guestAfterHex) {
      reasons.push(
        `HOST_OBSERVED_MUTATED_HEX_MISMATCH:guest=${String(mutEv.guestAfterHex)}:host=${String(mutEv.observedHostAfterHex)}`,
      );
    }
  }
  if (snapTrigger && snapV1) {
    if (snapTrigger.prologueMismatches !== 1) {
      reasons.push(`TRIGGER_PROLOGUE_MISMATCH_COUNT_INVALID:${snapTrigger.prologueMismatches}`);
    }
    if (snapTrigger.kwemuEntryFallbacks < 1) {
      reasons.push(`TRIGGER_FALLBACK_COUNT_ZERO:${snapTrigger.kwemuEntryFallbacks}`);
    }
    if (snapTrigger.registeredPcHex !== "0x0") {
      reasons.push(`TRIGGER_PC_NOT_IMMEDIATELY_CLEARED:${snapTrigger.registeredPcHex}`);
    }
    if (snapTrigger.lastClearReason !== "prologue_mismatch") {
      reasons.push(`TRIGGER_CLEAR_REASON_MISMATCH:${snapTrigger.lastClearReason}`);
    }
    if (snapTrigger.nonTrapCalls - snapV1.nonTrapCalls !== 0) {
      reasons.push(`TRIGGER_STALE_WASM_CALL_OCCURRED:delta=${snapTrigger.nonTrapCalls - snapV1.nonTrapCalls}`);
    }
  }
  if (snapNoRevival && snapTrigger) {
    if (snapNoRevival.registeredPcHex !== "0x0") {
      reasons.push(`NO_REVIVAL_PC_NOT_ZERO:${snapNoRevival.registeredPcHex}`);
    }
    if (snapNoRevival.nonTrapCalls - snapTrigger.nonTrapCalls !== 0) {
      reasons.push(`REVIVAL_OCCURRED:delta=${snapNoRevival.nonTrapCalls - snapTrigger.nonTrapCalls}`);
    }
    if (snapNoRevival.prologueMismatches !== snapTrigger.prologueMismatches) {
      reasons.push(
        `NO_REVIVAL_MISMATCH_COUNTER_CHANGED:before=${snapTrigger.prologueMismatches}:after=${snapNoRevival.prologueMismatches}`,
      );
    }
  }
  if (regV2 && regV1) {
    if (regV2.bindAccepted !== true) reasons.push("PROLOGUE_V2_BIND_FAILED");
    if (regV2.bindingGeneration !== regV1.bindingGeneration + 1) {
      reasons.push(`PROLOGUE_V2_GEN_NOT_INCREMENTED:v1=${regV1.bindingGeneration}:v2=${regV2.bindingGeneration}`);
    }
  }
  if (snapV2 && regV2) {
    const delta2 = snapV2.nonTrapCalls - regV2.nonTrapCalls;
    if (delta2 !== n) reasons.push(`PROLOGUE_V2_DELEGATION_DELTA_MISMATCH:expected=${n}:actual=${delta2}`);
    if (snapV2.prologueMismatches !== 1) {
      reasons.push(`PROLOGUE_V2_UNEXPECTED_ADDITIONAL_MISMATCH:${snapV2.prologueMismatches}`);
    }
  }
  if (snapFinalUnmap) {
    if (snapFinalUnmap.registeredPcHex !== "0x0") {
      reasons.push(`FINAL_UNMAP_PC_NOT_CLEARED:${snapFinalUnmap.registeredPcHex}`);
    }
    if (snapFinalUnmap.lastClearReason !== "page_invalidated") {
      reasons.push(`FINAL_UNMAP_CLEAR_REASON_MISMATCH:${snapFinalUnmap.lastClearReason}`);
    }
  }
  if (stats) {
    if (stats.postTeardownRegisteredPcHex !== "0x0") {
      reasons.push(`POST_TEARDOWN_PC_NOT_ZERO:${String(stats.postTeardownRegisteredPcHex)}`);
    }
    if (stats.postTeardownClearReason !== "teardown") {
      reasons.push(`POST_TEARDOWN_REASON_MISMATCH:${String(stats.postTeardownClearReason)}`);
    }
    if (stats.int3Traps !== 0) reasons.push(`UNEXPECTED_INT3_TRAPS:${String(stats.int3Traps)}`);
  }

  return {
    scenario: "prologue_mutate",
    trialIndex: params.trialIndex,
    trialId: params.trialId,
    status: reasons.length === 0 ? "PASS" : "FAIL",
    reasons,
    exitCode: params.exitCode,
    coreInstanceId: stats?.coreInstanceId ?? null,
    guestPid: pid,
    sameCoreConfirmed,
    sameProcessConfirmed,
    reusedExactVa: null,
    reusedPcHex: phases["live_prologue_mutated"]?.fields["PC"] ?? null,
    identicalPrologueOnRemap: null,
    mutationTimestampMs: mutEv?.timestampMs ?? null,
    prologueBeforeHex: mutEv?.guestBeforeHex ?? phases["live_prologue_mutated"]?.fields["BEFORE_HEX"] ?? null,
    prologueAfterHex: mutEv?.guestAfterHex ?? phases["live_prologue_mutated"]?.fields["AFTER_HEX"] ?? null,
    observedHostAfterHex: mutEv?.observedHostAfterHex ?? null,
    oracleChecksum: params.oracle.checksum,
    actualChecksum: parsed.checksum,
    oracleTotalCalls: params.oracle.totalCalls,
    actualTotalCalls: parsed.muldivCalls,
    phaseChecksumsMatchOracle,
    phases,
    stats,
    workerErrors: params.workerErrors,
    stdoutSnippet: params.stdout.slice(0, 600),
  };
}

export function runHostWineLifetimeOracle(params: {
  pePath: string;
  scenario: "unmap_remap" | "prologue_mutate";
  seed: number;
  callsPerPhase: number;
  wineBin?: string;
}): LifetimeOracleResult {
  const wineBin = findWineBinary(params.wineBin);
  const absPe = path.resolve(params.pePath);
  const peSha256 = sha256Bytes(new Uint8Array(readFileSync(absPe)));
  const branch = params.scenario === "unmap_remap" ? "a" : "b";
  const oracleTrialId = `lifetime_oracle_${params.scenario}`;
  const res = spawnSync(
    wineBin,
    [absPe, String(params.seed), String(params.callsPerPhase), branch, oracleTrialId],
    {
      cwd: path.dirname(absPe),
      env: { ...process.env, WINEDEBUG: "-all" },
      encoding: "utf8",
      timeout: 30_000,
    },
  );
  if (res.error) {
    throw new Error(`Host Wine lifetime oracle spawn error: ${res.error.message}`);
  }
  if (res.status !== 0) {
    throw new Error(
      `Host Wine lifetime oracle failed for ${params.scenario} (exit=${res.status}, stderr=${(res.stderr ?? "").slice(0, 300)})`,
    );
  }
  const stdout = res.stdout ?? "";
  const parsed = parseAndValidateProbeOutput(stdout, oracleTrialId, {
    startMarkerPrefix: LIFETIME_START_MARKER_PREFIX,
    doneMarker: LIFETIME_DONE_MARKER,
  });
  const { pid, phases } = parseLifetimePhases(stdout);
  if (!parsed.valid || !parsed.checksum || parsed.muldivCalls === null) {
    throw new Error(
      `Host Wine lifetime oracle invalid for ${params.scenario}: ${parsed.reasons.join(", ")}`,
    );
  }
  return {
    scenario: params.scenario,
    seed: params.seed,
    callsPerPhase: params.callsPerPhase,
    exitCode: 0,
    checksum: parsed.checksum,
    totalCalls: parsed.muldivCalls,
    pid,
    phases,
    wineBin,
    peSha256,
  };
}

interface CdpWebSocket {
  addEventListener: (type: string, listener: (ev: { data?: string }) => void) => void;
  send: (data: string) => void;
  close: () => void;
}
interface CdpWebSocketCtor {
  new (url: string): CdpWebSocket;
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

function safeRemoveDir(dir: string): void {
  try {
    rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 150 });
  } catch {
    // best-effort temp cleanup
  }
}

async function runSingleLifetimeBrowserPage(params: {
  chromeBin: string;
  baseUrl: string;
  profileDir: string;
  timeoutMs?: number;
}): Promise<{
  exitCode: number;
  stdout: string;
  workerErrors: string[];
  stats: LifetimeWin32MbtStats | null;
}> {
  const timeoutMs = params.timeoutMs ?? 90_000;
  const activePortPath = path.join(params.profileDir, "DevToolsActivePort");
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
  let ws: CdpWebSocket | null = null;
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
      throw new Error("No inspectable Chromium page target found");
    }
    const WebSocketImpl = (globalThis as unknown as { WebSocket?: CdpWebSocketCtor }).WebSocket;
    if (!WebSocketImpl) throw new Error("Node 22 globalThis.WebSocket required");
    ws = new WebSocketImpl(pageTarget.webSocketDebuggerUrl);
    await new Promise<void>((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error("CDP connect timeout")), 10_000);
      ws!.addEventListener("open", () => {
        clearTimeout(timer);
        resolve();
      });
      ws!.addEventListener("error", () => {
        clearTimeout(timer);
        reject(new Error("CDP WebSocket error"));
      });
    });

    let nextId = 0;
    const pending = new Map<number, { resolve: (v: Record<string, unknown>) => void; reject: (e: Error) => void }>();
    const cdpErrors: string[] = [];
    ws.addEventListener("message", (ev) => {
      const msg = JSON.parse(typeof ev.data === "string" ? ev.data : String(ev.data ?? "")) as {
        id?: number;
        method?: string;
        params?: Record<string, unknown>;
        result?: Record<string, unknown>;
        error?: { message?: string };
      };
      if (typeof msg.id === "number") {
        const p = pending.get(msg.id);
        if (p) {
          pending.delete(msg.id);
          if (msg.error) p.reject(new Error(msg.error.message ?? "CDP error"));
          else p.resolve(msg.result ?? {});
        }
      } else if (msg.method === "Runtime.exceptionThrown") {
        const details = msg.params?.exceptionDetails as { text?: string } | undefined;
        cdpErrors.push(`cdp_exception:${details?.text ?? "unknown"}`);
      }
    });
    const send = (method: string, p?: Record<string, unknown>): Promise<Record<string, unknown>> =>
      new Promise((resolve, reject) => {
        const id = ++nextId;
        const timer = setTimeout(() => {
          pending.delete(id);
          reject(new Error(`CDP timeout: ${method}`));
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
        ws!.send(JSON.stringify(p ? { id, method, params: p } : { id, method }));
      });

    await send("Page.enable");
    await send("Runtime.enable");
    await send("Network.enable");
    await send("Network.setCacheDisabled", { cacheDisabled: true });
    await send("Page.navigate", { url: `${params.baseUrl}/` });

    const pageResult = await waitFor<{
      exitCode: number;
      stdout: string;
      workerErrors: string[];
      win32MbtStats: LifetimeWin32MbtStats | null;
    }>(
      async () => {
        const evalRes = await send("Runtime.evaluate", {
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

    return {
      exitCode: pageResult.exitCode,
      stdout: pageResult.stdout ?? "",
      workerErrors: [...(pageResult.workerErrors ?? []), ...cdpErrors],
      stats: pageResult.win32MbtStats ?? null,
    };
  } finally {
    try {
      ws?.close();
    } catch {
      // ignore
    }
    if (chrome.pid) {
      try {
        if (process.platform !== "win32") process.kill(-chrome.pid, "SIGKILL");
        else if (chrome.exitCode === null) chrome.kill("SIGKILL");
      } catch {
        // ignore
      }
      await Promise.race([
        new Promise<void>((r) => chrome.once("exit", () => r())),
        new Promise<void>((r) => setTimeout(r, 3000)),
      ]);
    }
  }
}

export async function runLifetimeEvalSuite(options: {
  executeOutDir: string;
  lifetimeExePath: string;
  specializedDistDir: string;
  win32WasmPath: string;
  win32CapabilitiesPath: string;
  win32BuildRecordPath?: string;
  trialsPerScenario?: number;
  callsPerPhase?: number;
  chromeBin?: string;
  wineBin?: string;
}): Promise<LifetimeEvalReport> {
  const { bin: chromeBin, version: chromeVersion } = findChromeBinary(options.chromeBin);
  const trialsPerScenario = options.trialsPerScenario ?? 3;
  const callsPerPhase = options.callsPerPhase ?? 64;
  const lifetimeExeSha256 = sha256Bytes(
    new Uint8Array(readFileSync(path.resolve(options.lifetimeExePath))),
  );
  const win32WasmSha256 = sha256Bytes(
    new Uint8Array(readFileSync(path.resolve(options.win32WasmPath))),
  );

  let expectedWin32WasmSha256: string | undefined = win32WasmSha256;
  if (options.win32BuildRecordPath && existsSync(options.win32BuildRecordPath)) {
    const rec = JSON.parse(readFileSync(options.win32BuildRecordPath, "utf8")) as {
      wasmSha256?: string;
    };
    if (typeof rec.wasmSha256 === "string" && /^[0-9a-f]{64}$/i.test(rec.wasmSha256)) {
      expectedWin32WasmSha256 = rec.wasmSha256.toLowerCase();
    }
  }

  const oracles: Record<"unmap_remap" | "prologue_mutate", LifetimeOracleResult> = {
    unmap_remap: runHostWineLifetimeOracle({
      pePath: options.lifetimeExePath,
      scenario: "unmap_remap",
      seed: 1337,
      callsPerPhase,
      wineBin: options.wineBin,
    }),
    prologue_mutate: runHostWineLifetimeOracle({
      pePath: options.lifetimeExePath,
      scenario: "prologue_mutate",
      seed: 2026,
      callsPerPhase,
      wineBin: options.wineBin,
    }),
  };

  const runScenarioTrials = async (
    scenario: "unmap_remap" | "prologue_mutate",
  ): Promise<{ status: LifetimeScenarioStatus; trials: LifetimeTrialReport[]; reasons: string[] }> => {
    const branch = scenario === "unmap_remap" ? "a" : "b";
    const oracle = oracles[scenario];
    const srv = await startDeliveryServer({
      mode: "specialized",
      executeOutDir: options.executeOutDir,
      probeExePath: options.lifetimeExePath,
      startMarkerPrefix: LIFETIME_START_MARKER_PREFIX,
      specializedDistDir: options.specializedDistDir,
      win32WasmPath: options.win32WasmPath,
      expectedWin32WasmSha256,
      win32CapabilitiesPath: options.win32CapabilitiesPath,
      enableWin32MbtMulDiv: true,
      enableWin32MbtMulDivNonTrap: true,
      enableWin32MbtLifetimeTest: true,
      cacheControl: "no-store",
    });

    const trials: LifetimeTrialReport[] = [];
    try {
      for (let i = 1; i <= trialsPerScenario; i++) {
        const trialId = `lifetime_${scenario}_t${i}`;
        srv.setTrialInput({
          trialId,
          seed: oracle.seed,
          iterations: callsPerPhase,
          branch,
        });
        const prof = mkdtempSync(path.join(os.tmpdir(), `winecute-lifetime-${scenario}-${i}-`));
        try {
          const res = await runSingleLifetimeBrowserPage({
            chromeBin,
            baseUrl: srv.baseUrl,
            profileDir: prof,
          });
          const judged =
            scenario === "unmap_remap"
              ? judgeUnmapRemapTrial({
                  trialId,
                  trialIndex: i,
                  exitCode: res.exitCode,
                  stdout: res.stdout,
                  workerErrors: res.workerErrors,
                  stats: res.stats,
                  oracle,
                })
              : judgePrologueMutateTrial({
                  trialId,
                  trialIndex: i,
                  exitCode: res.exitCode,
                  stdout: res.stdout,
                  workerErrors: res.workerErrors,
                  stats: res.stats,
                  oracle,
                });
          trials.push(judged);
        } finally {
          safeRemoveDir(prof);
        }
      }
    } finally {
      await srv.close();
    }

    const anyNotRun = trials.some((t) => t.status === "NOT_RUN");
    const anyFail = trials.some((t) => t.status === "FAIL");
    const status: LifetimeScenarioStatus =
      trials.length !== trialsPerScenario
        ? "FAIL"
        : anyFail
          ? "FAIL"
          : anyNotRun
            ? "NOT_RUN"
            : "PASS";
    const reasons = trials.flatMap((t) => t.reasons.map((r) => `t${t.trialIndex}:${r}`));
    return { status, trials, reasons };
  };

  const unmapRemap = await runScenarioTrials("unmap_remap");
  const prologueMutate = await runScenarioTrials("prologue_mutate");
  // Never mix NOT_RUN into allPassed
  const allPassed = unmapRemap.status === "PASS" && prologueMutate.status === "PASS";

  return {
    schemaVersion: 1,
    kind: "chromium_kwemu_lifetime_eval",
    timestamp: new Date().toISOString(),
    chromeBin,
    chromeVersion,
    executeOutDir: path.resolve(options.executeOutDir),
    specializedDistDir: path.resolve(options.specializedDistDir),
    lifetimeExeSha256,
    win32WasmSha256,
    scopeDisclaimer:
      "Scoped strictly to opt-in test-only custom Win64 PE fixture lifetime_probe.exe (same-core/same-process unmap->remap exact-VA reuse and in-place live 8-byte prologue modification). Default production/normal execution keeps enableWin32MbtLifetimeTest=false and does not relax global W^X. Do NOT extrapolate to general Windows games.",
    oracles,
    scenarios: {
      unmap_remap: unmapRemap,
      prologue_mutate: prologueMutate,
    },
    allPassed,
  };
}
