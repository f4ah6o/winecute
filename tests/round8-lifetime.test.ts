import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  judgePrologueMutateTrial,
  judgeUnmapRemapTrial,
  parseLifetimePhases,
} from "../src/browser/lifetime-eval.ts";
import type {
  LifetimeEventSnapshot,
  LifetimeOracleResult,
  LifetimeWin32MbtStats,
} from "../src/browser/lifetime-eval.ts";

function makeEvent(
  tag: string,
  overrides: Partial<LifetimeEventSnapshot> = {},
): LifetimeEventSnapshot {
  return {
    tag,
    coreInstanceId: "core_same_1",
    timestampMs: 1735600000000,
    registeredPcHex: "0x0",
    bindingGeneration: 1,
    bindingOwnerId: 101,
    mappingVersion: 10,
    bindingMappingVersion: 10,
    nonTrapCalls: 0,
    fixtureMulDivCalls: 0,
    internalMulDivCalls: 0,
    committed: 0,
    kwemuEntryFallbacks: 0,
    prologueMismatches: 0,
    unmapInvalidations: 0,
    rejectedInvalidBinds: 0,
    lastClearReason: "none",
    ...overrides,
  };
}

function makeUnmapOracle(): LifetimeOracleResult {
  const stdout = [
    "WINECUTE_LIFETIME_START TRIAL_ID=oracle SEED=1337 ITERATIONS=64 BRANCH=a",
    "LIFETIME_META PID=42 SCENARIO=unmap_remap",
    "LIFETIME_PHASE NAME=owner_a_delegated PC=0x200000 PROLOGUE=4863c14863d2480f CALLS=64 CHECKSUM=0x11111111",
    "LIFETIME_PHASE NAME=unmap_a PC=0x200000 UNMAPPED=1",
    "LIFETIME_PHASE NAME=remap_b_unregistered TARGET_PC=0x200000 ACTUAL_PC=0x200000 REUSED_EXACT_VA=1 PROLOGUE=4863c14863d2480f IDENTICAL_PROLOGUE=1 CALLS=64 CHECKSUM=0x22222222",
    "LIFETIME_PHASE NAME=owner_c_reregistered TARGET_PC=0x200000 ACTUAL_PC=0x200000 REUSED_EXACT_VA=1 PROLOGUE=4863c14863d2480f CALLS=64 CHECKSUM=0x33333333",
    "CHECKSUM=0xaaaaaaaa",
    "MULDIV_CALLS=192",
    "WINECUTE_LIFETIME_DONE",
  ].join("\n");
  const { pid, phases } = parseLifetimePhases(stdout);
  return {
    scenario: "unmap_remap",
    seed: 1337,
    callsPerPhase: 64,
    exitCode: 0,
    checksum: "0xaaaaaaaa",
    totalCalls: 192,
    pid,
    phases,
    wineBin: "wine64",
    peSha256: "0".repeat(64),
  };
}

function makeValidUnmapStats(): LifetimeWin32MbtStats {
  return {
    coreInstanceId: "core_same_1",
    dispatchMode: "kwemu_entry",
    bindingGeneration: 2,
    bindingOwnerId: 102,
    mappingVersion: 25,
    bindingMappingVersion: 0,
    registeredPcHex: "0x0",
    unmapInvalidations: 2,
    rejectedInvalidBinds: 4,
    lastClearReason: "page_invalidated",
    postTeardownRegisteredPcHex: "0x0",
    postTeardownClearReason: "teardown",
    kwemuEntryFallbacks: 0,
    prologueMismatches: 0,
    nonTrapCalls: 128,
    fixtureMulDivCalls: 128,
    internalMulDivCalls: 0,
    committed: 128,
    int3Traps: 0,
    hookBound: true,
    nonTrapMode: true,
    lifetimeEvents: [
      makeEvent("register_reject:null_pc", { bindAccepted: false, rejectedInvalidBinds: 1 }),
      makeEvent("register_reject:unmapped_pc", { bindAccepted: false, rejectedInvalidBinds: 2 }),
      makeEvent("register_reject:non_exec_rw", { bindAccepted: false, rejectedInvalidBinds: 3 }),
      makeEvent("register:owner_a", {
        bindAccepted: true,
        requestedPcHex: "0x200000",
        registeredPcHex: "0x200000",
        bindingGeneration: 1,
        bindingOwnerId: 101,
        nonTrapCalls: 0,
        committed: 0,
      }),
      makeEvent("register_reject:already_bound", {
        bindAccepted: false,
        registeredPcHex: "0x200000",
        rejectedInvalidBinds: 4,
      }),
      makeEvent("snapshot:after_owner_a_calls", {
        registeredPcHex: "0x200000",
        nonTrapCalls: 64,
        committed: 64,
      }),
      makeEvent("snapshot:after_unmap_a", {
        registeredPcHex: "0x0",
        unmapInvalidations: 1,
        lastClearReason: "page_invalidated",
        observedPrologueHex: null,
        nonTrapCalls: 64,
        committed: 64,
      }),
      makeEvent("snapshot:after_remap_b_before_calls", {
        registeredPcHex: "0x0",
        unmapInvalidations: 1,
        lastClearReason: "page_invalidated",
        observedPrologueHex: "4863c14863d2480f",
        nonTrapCalls: 64,
        committed: 64,
      }),
      makeEvent("snapshot:after_remap_b_calls", {
        registeredPcHex: "0x0",
        unmapInvalidations: 1,
        lastClearReason: "page_invalidated",
        observedPrologueHex: "4863c14863d2480f",
        nonTrapCalls: 64,
        committed: 64,
      }),
      makeEvent("register:owner_c", {
        bindAccepted: true,
        requestedPcHex: "0x200000",
        registeredPcHex: "0x200000",
        bindingGeneration: 2,
        bindingOwnerId: 102,
        nonTrapCalls: 64,
        committed: 64,
      }),
      makeEvent("snapshot:after_owner_c_calls", {
        registeredPcHex: "0x200000",
        bindingGeneration: 2,
        bindingOwnerId: 102,
        nonTrapCalls: 128,
        committed: 128,
      }),
      makeEvent("snapshot:after_final_unmap", {
        registeredPcHex: "0x0",
        unmapInvalidations: 2,
        lastClearReason: "page_invalidated",
        observedPrologueHex: null,
        nonTrapCalls: 128,
        committed: 128,
      }),
    ],
  };
}

function makeUnmapStdout(trialId: string, reusedExactVa: 0 | 1 = 1): string {
  return [
    `WINECUTE_LIFETIME_START TRIAL_ID=${trialId} SEED=1337 ITERATIONS=64 BRANCH=a`,
    "LIFETIME_META PID=99 SCENARIO=unmap_remap",
    "LIFETIME_PHASE NAME=owner_a_delegated PC=0x200000 PROLOGUE=4863c14863d2480f CALLS=64 CHECKSUM=0x11111111",
    "LIFETIME_PHASE NAME=unmap_a PC=0x200000 UNMAPPED=1",
    `LIFETIME_PHASE NAME=remap_b_unregistered TARGET_PC=0x200000 ACTUAL_PC=0x200000 REUSED_EXACT_VA=${reusedExactVa} PROLOGUE=4863c14863d2480f IDENTICAL_PROLOGUE=1 CALLS=64 CHECKSUM=0x22222222`,
    "LIFETIME_PHASE NAME=owner_c_reregistered TARGET_PC=0x200000 ACTUAL_PC=0x200000 REUSED_EXACT_VA=1 PROLOGUE=4863c14863d2480f CALLS=64 CHECKSUM=0x33333333",
    "CHECKSUM=0xaaaaaaaa",
    "MULDIV_CALLS=192",
    "WINECUTE_LIFETIME_DONE",
  ].join("\n");
}

test("R008 unmap_remap verifier passes on valid same-core same-VA lifecycle", () => {
  const res = judgeUnmapRemapTrial({
    trialId: "t1",
    trialIndex: 1,
    exitCode: 0,
    stdout: makeUnmapStdout("t1", 1),
    workerErrors: [],
    stats: makeValidUnmapStats(),
    oracle: makeUnmapOracle(),
  });
  assert.equal(res.status, "PASS");
  assert.deepEqual(res.reasons, []);
  assert.equal(res.sameCoreConfirmed, true);
  assert.equal(res.reusedExactVa, true);
});

test("R008 unmap_remap verifier marks NOT_RUN (never PASS) if exact same-VA reuse was not achieved", () => {
  const res = judgeUnmapRemapTrial({
    trialId: "t1",
    trialIndex: 1,
    exitCode: 0,
    stdout: makeUnmapStdout("t1", 0),
    workerErrors: [],
    stats: makeValidUnmapStats(),
    oracle: makeUnmapOracle(),
  });
  assert.equal(res.status, "NOT_RUN");
  assert.ok(res.reasons.includes("SAME_VA_REUSE_NOT_ACHIEVED"));
});

test("R008 unmap_remap verifier fails closed on stale Wasm delegation during remap B", () => {
  const stats = makeValidUnmapStats();
  const afterB = stats.lifetimeEvents.find((e) => e.tag === "snapshot:after_remap_b_calls")!;
  afterB.nonTrapCalls = 65; // Stale call occurred!
  const res = judgeUnmapRemapTrial({
    trialId: "t1",
    trialIndex: 1,
    exitCode: 0,
    stdout: makeUnmapStdout("t1", 1),
    workerErrors: [],
    stats,
    oracle: makeUnmapOracle(),
  });
  assert.equal(res.status, "FAIL");
  assert.ok(res.reasons.some((r) => r.startsWith("STALE_DELEGATION_OCCURRED_ON_REMAP_B")));
});

test("R008 unmap_remap verifier fails closed if coreInstanceId changes mid-run (restart substitution forbidden)", () => {
  const stats = makeValidUnmapStats();
  const regC = stats.lifetimeEvents.find((e) => e.tag === "register:owner_c")!;
  regC.coreInstanceId = "core_different_2";
  const res = judgeUnmapRemapTrial({
    trialId: "t1",
    trialIndex: 1,
    exitCode: 0,
    stdout: makeUnmapStdout("t1", 1),
    workerErrors: [],
    stats,
    oracle: makeUnmapOracle(),
  });
  assert.equal(res.status, "FAIL");
  assert.equal(res.sameCoreConfirmed, false);
  assert.ok(res.reasons.includes("SAME_CORE_NOT_CONFIRMED"));
});

test("R008 prologue_mutate verifier passes on valid live patch + immediate clear + no revival + re-register", () => {
  const oracleStdout = [
    "WINECUTE_LIFETIME_START TRIAL_ID=oracle SEED=2026 ITERATIONS=64 BRANCH=b",
    "LIFETIME_META PID=42 SCENARIO=prologue_mutate",
    "LIFETIME_PHASE NAME=prologue_v1_delegated PC=0x300000 PROLOGUE=4863c14863d2480f CALLS=64 CHECKSUM=0x10101010",
    "LIFETIME_PHASE NAME=live_prologue_mutated PC=0x300000 BEFORE_HEX=4863c14863d2480f AFTER_HEX=90904863c14863d2",
    "LIFETIME_PHASE NAME=mismatch_trigger_call PC=0x300000 CALLS=1 CHECKSUM=0x20202020",
    "LIFETIME_PHASE NAME=post_clear_no_revival PC=0x300000 CALLS=64 CHECKSUM=0x30303030",
    "LIFETIME_PHASE NAME=prologue_v2_reregistered PC=0x300000 PROLOGUE=90904863c14863d2 CALLS=64 CHECKSUM=0x40404040",
    "CHECKSUM=0xbbbbbbbb",
    "MULDIV_CALLS=193",
    "WINECUTE_LIFETIME_DONE",
  ].join("\n");
  const parsedOracle = parseLifetimePhases(oracleStdout);
  const oracle: LifetimeOracleResult = {
    scenario: "prologue_mutate",
    seed: 2026,
    callsPerPhase: 64,
    exitCode: 0,
    checksum: "0xbbbbbbbb",
    totalCalls: 193,
    pid: parsedOracle.pid,
    phases: parsedOracle.phases,
    wineBin: "wine64",
    peSha256: "0".repeat(64),
  };

  const stats: LifetimeWin32MbtStats = {
    coreInstanceId: "core_same_2",
    dispatchMode: "kwemu_entry",
    bindingGeneration: 2,
    bindingOwnerId: 202,
    mappingVersion: 15,
    bindingMappingVersion: 0,
    registeredPcHex: "0x0",
    unmapInvalidations: 1,
    rejectedInvalidBinds: 0,
    lastClearReason: "page_invalidated",
    postTeardownRegisteredPcHex: "0x0",
    postTeardownClearReason: "teardown",
    kwemuEntryFallbacks: 1,
    prologueMismatches: 1,
    nonTrapCalls: 128,
    fixtureMulDivCalls: 128,
    internalMulDivCalls: 0,
    committed: 128,
    int3Traps: 0,
    hookBound: true,
    nonTrapMode: true,
    lifetimeEvents: [
      makeEvent("register:prologue_v1", {
        coreInstanceId: "core_same_2",
        bindAccepted: true,
        registeredPcHex: "0x300000",
        bindingGeneration: 1,
        bindingOwnerId: 201,
        nonTrapCalls: 0,
      }),
      makeEvent("snapshot:after_v1_calls", {
        coreInstanceId: "core_same_2",
        registeredPcHex: "0x300000",
        nonTrapCalls: 64,
        prologueMismatches: 0,
      }),
      makeEvent("mutation:live_patch_a2", {
        coreInstanceId: "core_same_2",
        registeredPcHex: "0x300000",
        guestBeforeHex: "4863c14863d2480f",
        guestAfterHex: "90904863c14863d2",
        observedHostAfterHex: "90904863c14863d2",
        nonTrapCalls: 64,
      }),
      makeEvent("snapshot:after_trigger_call", {
        coreInstanceId: "core_same_2",
        registeredPcHex: "0x0",
        lastClearReason: "prologue_mismatch",
        prologueMismatches: 1,
        kwemuEntryFallbacks: 1,
        nonTrapCalls: 64,
      }),
      makeEvent("snapshot:after_no_revival_calls", {
        coreInstanceId: "core_same_2",
        registeredPcHex: "0x0",
        lastClearReason: "prologue_mismatch",
        prologueMismatches: 1,
        kwemuEntryFallbacks: 1,
        nonTrapCalls: 64,
      }),
      makeEvent("register:prologue_v2", {
        coreInstanceId: "core_same_2",
        bindAccepted: true,
        registeredPcHex: "0x300000",
        bindingGeneration: 2,
        bindingOwnerId: 202,
        prologueMismatches: 1,
        kwemuEntryFallbacks: 1,
        nonTrapCalls: 64,
      }),
      makeEvent("snapshot:after_v2_reregistered_calls", {
        coreInstanceId: "core_same_2",
        registeredPcHex: "0x300000",
        bindingGeneration: 2,
        bindingOwnerId: 202,
        prologueMismatches: 1,
        kwemuEntryFallbacks: 1,
        nonTrapCalls: 128,
      }),
      makeEvent("snapshot:after_final_unmap", {
        coreInstanceId: "core_same_2",
        registeredPcHex: "0x0",
        lastClearReason: "page_invalidated",
        unmapInvalidations: 1,
        prologueMismatches: 1,
        kwemuEntryFallbacks: 1,
        nonTrapCalls: 128,
      }),
    ],
  };

  const trialStdout = oracleStdout.replace("TRIAL_ID=oracle", "TRIAL_ID=mut_t1");
  const okRes = judgePrologueMutateTrial({
    trialId: "mut_t1",
    trialIndex: 1,
    exitCode: 0,
    stdout: trialStdout,
    workerErrors: [],
    stats,
    oracle,
  });
  assert.equal(okRes.status, "PASS");
  assert.deepEqual(okRes.reasons, []);

  // Negative: revival on post_clear_no_revival MUST FAIL
  const revivedStats: LifetimeWin32MbtStats = {
    ...stats,
    lifetimeEvents: stats.lifetimeEvents.map((e) =>
      e.tag === "snapshot:after_no_revival_calls" ? { ...e, nonTrapCalls: 65 } : e,
    ),
  };
  const failRes = judgePrologueMutateTrial({
    trialId: "mut_t1",
    trialIndex: 1,
    exitCode: 0,
    stdout: trialStdout,
    workerErrors: [],
    stats: revivedStats,
    oracle,
  });
  assert.equal(failRes.status, "FAIL");
  assert.ok(failRes.reasons.some((r) => r.startsWith("REVIVAL_OCCURRED")));
});

test("R007 README Section 5 uses real winecute CLI commands without broken flags", () => {
  const md = readFileSync("benchmarks/round7/README.md", "utf8");
  const sec5Idx = md.indexOf("## 5.");
  assert.ok(sec5Idx >= 0, "Section 5 missing in benchmarks/round7/README.md");
  const sec5 = md.slice(sec5Idx);
  assert.ok(!sec5.includes("winecute spec "), "Found nonexistent `winecute spec` subcommand");
  assert.ok(!sec5.includes("--execute-assets"), "Found nonexistent `--execute-assets` flag");
  assert.ok(sec5.includes("./bin/winecute browser-eval"));
  assert.ok(sec5.includes("./bin/winecute geom-eval"));
});

test("R008 execute patch distinguishes protection/flush invalidation from genuine unmap/remap/non-exec", () => {
  const patch = readFileSync("patches/execute-win32-mbt-muldiv.patch", "utf8");
  assert.ok(
    patch.includes("static uint8_t *win32_mbt_nontrap_host_ptr;"),
    "Patch must track host backing pointer for bound PC",
  );
  assert.ok(
    patch.includes("static uint8_t *win32_mbt_nontrap_host_ptr_end;"),
    "Patch must track host backing pointer for PC+7",
  );
  assert.ok(
    patch.includes(
      "if (!p0 || !p7 || p0 != win32_mbt_nontrap_host_ptr || p7 != win32_mbt_nontrap_host_ptr_end)",
    ),
    "invalidate_pages and binding_valid must only retain binding when READ|EXEC mapping and backing host pointers are unchanged",
  );
});
