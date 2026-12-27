import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { judgeNormalTrial, parseAndValidateProbeOutput } from "../src/browser/eval-judge.ts";
import {
  GEOM_DONE_MARKER,
  GEOM_EFFECT_PAIRS,
  GEOM_START_MARKER_PREFIX,
  parseGeomSummary,
  validateGeomSummaryAgainstOracle,
} from "../src/browser/geom-eval.ts";

describe("Round 7 PR C: kwemu binding lifetime guard and geom fixture", () => {
  it("execute patch v6 verifies 8-byte prologue before kwemu_entry delegation and clears binding on teardown", () => {
    const patchText = readFileSync(
      path.resolve("patches", "execute-win32-mbt-muldiv.patch"),
      "utf8",
    );
    assert.match(patchText, /win32_mbt_nontrap_expected_prologue/);
    assert.match(patchText, /win32_mbt_nontrap_verify_prologue/);
    assert.match(patchText, /win32_mbt_kwemu_entry_record_prologue_mismatch/);
    assert.match(patchText, /EXPORT\("clearWin32MbtMulDivPC"\)/);
    assert.match(patchText, /EXPORT\("getWin32MbtPrologueMismatches"\)/);
    assert.match(patchText, /core\.clearWin32MbtMulDivPC\?\.\(\)/);
    assert.match(patchText, /nontrap_muldiv_pc = win32_mbt_nontrap_muldiv_pc\(\);/);
  });

  it("judgeNormalTrial rejects non-zero prologueMismatches on non-trap kwemu_entry trials", () => {
    const stdout = [
      "WINECUTE_GEOM_START TRIAL_ID=t_geom_1 SEED=1337 ITERATIONS=1500 BRANCH=a",
      "GEOM_SUMMARY MODE=low ENTITIES=1500 VISIBLE=412 CLIPPED=118 DIRECT_CALLS=3119 INDIRECT_CALLS=375",
      "MULDIV_CALLS=3494",
      "CHECKSUM=0x1234abcd",
      "WINECUTE_GEOM_DONE",
    ].join("\n");

    const oracle = {
      inputKey: "1337:1500:a",
      seed: 1337,
      iterations: 1500,
      branch: "a" as const,
      exitCode: 0,
      checksum: "0x1234abcd",
      muldivCalls: 3494,
      doneMarkerSeen: true,
      wineBin: "wine64",
      peSha256: "0".repeat(64),
    };

    const failJudgment = judgeNormalTrial(
      {
        trialId: "t_geom_1",
        condition: "G_upstream_execute_plus_win32_mbt_nontrap",
        cacheState: "cold",
        branch: "a",
        trialIndex: 1,
        exitCode: 0,
        timedOut: false,
        workerErrors: [],
        stdout,
        failure: null,
        firstResponseMs: 250,
        serverTransfer: {
          requests: 5,
          okCount: 5,
          notFoundCount: 0,
          bytesSent: 1000,
          filesServed: ["/probe.exe"],
          filesNotFound: [],
          fallbackToFullCount: 0,
        },
        muldivWasmCalls: 3494,
        expectedMuldivWasmCalls: 3494,
        internalMulDivCalls: 0,
        hookBound: true,
        expectHookBound: true,
        expectNonTrap: true,
        observerArmed: true,
        targetInt3Observed: 0,
        unrelatedInt3Observed: 0,
        kwemuEntryFallbacks: 0,
        prologueMismatches: 1,
        int3Traps: 0,
        nonTrapCalls: 3494,
        entryByteBefore: 0x55,
        entryByteAfterBind: 0x55,
        entryByteAfterRun: 0x55,
        entryPrologueBeforeHex: "554889e5b8ffffff",
        entryPrologueAfterBindHex: "554889e5b8ffffff",
        entryPrologueAfterRunHex: "554889e5b8ffffff",
        staleBindingDetected: false,
        schemaVersion: 6,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
      },
      oracle,
    );
    assert.equal(failJudgment.ok, false);
    assert.ok(
      failJudgment.reasons.some((r) => r.startsWith("UNEXPECTED_PROLOGUE_MISMATCH:1")),
      `Expected UNEXPECTED_PROLOGUE_MISMATCH:1, got: ${failJudgment.reasons.join(", ")}`,
    );

    const missingPrologueObs = judgeNormalTrial(
      {
        trialId: "t_geom_1",
        condition: "G_upstream_execute_plus_win32_mbt_nontrap",
        cacheState: "cold",
        branch: "a",
        trialIndex: 1,
        exitCode: 0,
        timedOut: false,
        workerErrors: [],
        stdout,
        failure: null,
        firstResponseMs: 250,
        serverTransfer: {
          requests: 5,
          okCount: 5,
          notFoundCount: 0,
          bytesSent: 1000,
          filesServed: ["/probe.exe"],
          filesNotFound: [],
          fallbackToFullCount: 0,
        },
        muldivWasmCalls: 3494,
        expectedMuldivWasmCalls: 3494,
        internalMulDivCalls: 0,
        hookBound: true,
        expectHookBound: true,
        expectNonTrap: true,
        observerArmed: true,
        targetInt3Observed: 0,
        unrelatedInt3Observed: 0,
        kwemuEntryFallbacks: 0,
        prologueMismatches: null,
        int3Traps: 0,
        nonTrapCalls: 3494,
        entryByteBefore: 0x55,
        entryByteAfterBind: 0x55,
        entryByteAfterRun: 0x55,
        entryPrologueBeforeHex: "554889e5b8ffffff",
        entryPrologueAfterBindHex: "554889e5b8ffffff",
        entryPrologueAfterRunHex: "554889e5b8ffffff",
        staleBindingDetected: false,
        schemaVersion: 6,
        startMarkerPrefix: GEOM_START_MARKER_PREFIX,
        doneMarker: GEOM_DONE_MARKER,
      },
      oracle,
    );
    assert.equal(missingPrologueObs.ok, false);
    assert.ok(
      missingPrologueObs.reasons.includes("MISSING_PROLOGUE_MISMATCHES_OBSERVATION"),
      `Expected MISSING_PROLOGUE_MISMATCHES_OBSERVATION, got: ${missingPrologueObs.reasons.join(", ")}`,
    );
  });

  it("parseGeomSummary and validateGeomSummaryAgainstOracle reject missing, duplicate, or tampered GEOM_SUMMARY", () => {
    const expected = {
      mode: "low" as const,
      entities: 1500,
      visible: 500,
      clipped: 120,
      directCalls: 3121,
      indirectCalls: 375,
    };
    const goodStdout = [
      "WINECUTE_GEOM_START TRIAL_ID=geom_low_1 SEED=1337 ITERATIONS=1500 BRANCH=a",
      "GEOM_SUMMARY MODE=low ENTITIES=1500 VISIBLE=500 CLIPPED=120 DIRECT_CALLS=3121 INDIRECT_CALLS=375",
      "MULDIV_CALLS=3496",
      "CHECKSUM=0xdeadbeef",
      "WINECUTE_GEOM_DONE",
    ].join("\n");
    assert.deepEqual(validateGeomSummaryAgainstOracle(goodStdout, expected), []);

    const missingStdout = goodStdout.replace(/GEOM_SUMMARY[^\n]+\n/, "");
    assert.deepEqual(validateGeomSummaryAgainstOracle(missingStdout, expected), [
      "MISSING_GEOM_SUMMARY",
    ]);

    const dupStdout = `${goodStdout}\nGEOM_SUMMARY MODE=low ENTITIES=1500 VISIBLE=500 CLIPPED=120 DIRECT_CALLS=3121 INDIRECT_CALLS=375`;
    assert.equal(parseGeomSummary(dupStdout), null);
    assert.deepEqual(validateGeomSummaryAgainstOracle(dupStdout, expected), [
      "DUPLICATE_GEOM_SUMMARY:2",
    ]);

    const tamperedStdout = goodStdout.replace("CLIPPED=120", "CLIPPED=119");
    const tamperedReasons = validateGeomSummaryAgainstOracle(tamperedStdout, expected);
    assert.ok(tamperedReasons.some((r) => r.startsWith("GEOM_SUMMARY_CLIPPED_MISMATCH")));
  });

  it("parseAndValidateProbeOutput and parseGeomSummary parse WINECUTE_GEOM output strictly", () => {
    const stdout = [
      "WINECUTE_GEOM_START TRIAL_ID=geom_low_1 SEED=1337 ITERATIONS=1500 BRANCH=a",
      "GEOM_SUMMARY MODE=low ENTITIES=1500 VISIBLE=500 CLIPPED=120 DIRECT_CALLS=3121 INDIRECT_CALLS=375",
      "MULDIV_CALLS=3496",
      "CHECKSUM=0xdeadbeef",
      "WINECUTE_GEOM_DONE",
    ].join("\n");

    const parsed = parseAndValidateProbeOutput(stdout, "geom_low_1", {
      startMarkerPrefix: GEOM_START_MARKER_PREFIX,
      doneMarker: GEOM_DONE_MARKER,
    });
    assert.equal(parsed.valid, true);
    assert.equal(parsed.checksum, "0xdeadbeef");
    assert.equal(parsed.muldivCalls, 3496);

    const geom = parseGeomSummary(stdout);
    assert.deepEqual(geom, {
      mode: "low",
      entities: 1500,
      visible: 500,
      clipped: 120,
      directCalls: 3121,
      indirectCalls: 375,
    });
    assert.equal(GEOM_EFFECT_PAIRS.length, 9);
  });
});
