export interface ReferenceOracle {
  inputKey: string;
  seed: number;
  iterations: number;
  branch: "a" | "b";
  exitCode: number;
  checksum: string;
  muldivCalls: number;
  doneMarkerSeen: boolean;
  wineBin: string;
  peSha256: string;
}

export type FailurePhase =
  | "none"
  | "setup"
  | "prelaunch_verify"
  | "config_fetch"
  | "manifest_fetch"
  | "manifest_parse"
  | "win32_contract"
  | "asset_fetch"
  | "hash_verify"
  | "wasm_compile"
  | "guest_exec"
  | "timeout"
  | "cdp";

export interface StructuredFailure {
  phase: FailurePhase;
  errorCode: string;
  targetUrl: string | null;
  httpStatus: number | null;
  message: string;
}

export interface ParsedProbeOutput {
  valid: boolean;
  reasons: string[];
  trialId: string | null;
  seed: number | null;
  iterations: number | null;
  branch: string | null;
  checksum: string | null;
  muldivCalls: number | null;
  startMarkerCount: number;
  doneMarkerCount: number;
  trailingErrorAfterDone: boolean;
}

export interface TrialJudgmentInput {
  trialId: string;
  condition: string;
  cacheState: "cold" | "warm";
  branch: "a" | "b";
  trialIndex: number;
  exitCode: number;
  timedOut: boolean;
  workerErrors: string[];
  stdout: string;
  failure: StructuredFailure | null;
  firstResponseMs: number | null;
  serverTransfer: {
    requests: number;
    okCount: number;
    notFoundCount: number;
    bytesSent: number;
    filesServed: string[];
    filesNotFound: string[];
    fallbackToFullCount: number;
  };
  muldivWasmCalls: number | null;
  expectedMuldivWasmCalls: number;
  internalMulDivCalls?: number | null;
  hookBound?: boolean | null;
  expectHookBound?: boolean;
  expectNonTrap?: boolean;
  expectInt3PositiveControl?: boolean;
  observerArmed?: boolean | null;
  targetInt3Observed?: number | null;
  unrelatedInt3Observed?: number | null;
  kwemuEntryFallbacks?: number | null;
  prologueMismatches?: number | null;
  int3Traps?: number | null;
  nonTrapCalls?: number | null;
  entryByteBefore?: number | null;
  entryByteAfterBind?: number | null;
  entryByteAfterRun?: number | null;
  entryPrologueBeforeHex?: string | null;
  entryPrologueAfterBindHex?: string | null;
  entryPrologueAfterRunHex?: string | null;
  staleBindingDetected?: boolean | null;
  schemaVersion?: number;
  startMarkerPrefix?: string;
  doneMarker?: string;
}

export interface TrialJudgment {
  ok: boolean;
  reasons: string[];
  parsed: ParsedProbeOutput;
}

export interface NegativeTestExpectation {
  name: string;
  expectSuccess: boolean;
  expectedPhase?: FailurePhase;
  expectedErrorCode?: string;
  expectedTargetUrl?: string;
  expectedHttpStatus?: number | null;
  expectedGuestExitCode?: number;
  expectedGuestExitCodeNonZero?: boolean;
  expectedGuestOutputSubstring?: string;
  forbidGuestOutputSubstring?: string;
  requireConditionAPassed?: boolean;
  requireExcludedInPlan?: string;
  requireDiagnostic404Url?: string;
  expectedExactFixtureMulDivCalls?: number;
  expectedMaxTotalMulDivCalls?: number;
  expectedExactCommitted?: number;
  expectedExactDelegated?: number;
  expectedExactChecksum?: string;
  requireHookBound?: boolean;
  requireNormalTrialReasonPrefix?: string;
  expectedExactInt3Traps?: number;
  expectedExactTargetInt3Observed?: number;
  expectedExactKwemuEntryFallbacks?: number;
  expectedExactPrologueMismatches?: number;
  expectedExactNonTrapCalls?: number;
  requireObserverArmed?: boolean;
  forbidInt3EntryByte?: boolean;
}

export interface NegativeTestObservation {
  trialId: string;
  trialOk: boolean;
  exitCode: number;
  stdout: string;
  failure: StructuredFailure | null;
  serverNotFoundUrls: string[];
  server200Urls: string[];
  conditionAPassed?: boolean;
  excludedInPlan?: boolean;
  diagnosticProbeStatus?: number | null;
  diagnosticProbePolicy?: string | null;
  branchASucceeded?: boolean;
  branchBSucceededOnNormal?: boolean;
  fixtureMulDivCalls?: number | null;
  internalMulDivCalls?: number | null;
  attemptedMulDivCalls?: number | null;
  handledMulDivCalls?: number | null;
  committedMulDivCalls?: number | null;
  failedMulDivCalls?: number | null;
  delegatedMulDivCalls?: number | null;
  actualChecksum?: string | null;
  hookBound?: boolean | null;
  normalTrialReasons?: string[];
  observerArmed?: boolean | null;
  targetInt3Observed?: number | null;
  unrelatedInt3Observed?: number | null;
  kwemuEntryFallbacks?: number | null;
  prologueMismatches?: number | null;
  int3Traps?: number | null;
  nonTrapCalls?: number | null;
  entryByteBefore?: number | null;
  entryByteAfterBind?: number | null;
  entryByteAfterRun?: number | null;
  entryPrologueBeforeHex?: string | null;
  entryPrologueAfterBindHex?: string | null;
  entryPrologueAfterRunHex?: string | null;
  staleBindingDetected?: boolean | null;
}

export interface NegativeTestJudgment {
  name: string;
  passed: boolean;
  reasons: string[];
  phase: FailurePhase;
  errorCode: string;
  targetUrl: string | null;
  httpStatus: number | null;
  trialId: string;
  fixtureMulDivCalls?: number | null;
  internalMulDivCalls?: number | null;
  committedMulDivCalls?: number | null;
  delegatedMulDivCalls?: number | null;
  hookBound?: boolean | null;
  observerArmed?: boolean | null;
  targetInt3Observed?: number | null;
  unrelatedInt3Observed?: number | null;
  kwemuEntryFallbacks?: number | null;
  prologueMismatches?: number | null;
  int3Traps?: number | null;
  nonTrapCalls?: number | null;
  entryByteBefore?: number | null;
  entryByteAfterBind?: number | null;
  entryByteAfterRun?: number | null;
  entryPrologueBeforeHex?: string | null;
  entryPrologueAfterBindHex?: string | null;
  entryPrologueAfterRunHex?: string | null;
}

export type PerfVerdict = "VALID" | "INVALID";

export interface PerfValidityInput {
  trialOk: boolean;
  warmupOk: boolean;
  firstResponseMs: number | null;
  guestDurationMs: number | null;
  abortedRequiredCount: number;
  crossTrialBleedCount: number;
  reconciledWithServer: boolean;
  unexplainedDeltaUrls: string[];
}

export interface PerfValidityResult {
  perfVerdict: PerfVerdict;
  reasons: string[];
}

export function judgePerformanceValidity(input: PerfValidityInput): PerfValidityResult {
  const reasons: string[] = [];
  if (!input.trialOk) reasons.push("FUNCTIONAL_TRIAL_FAILED");
  if (!input.warmupOk) reasons.push("WARMUP_FAILED");
  if (input.firstResponseMs === null || !Number.isFinite(input.firstResponseMs)) {
    reasons.push("MISSING_FIRST_RESPONSE_MS");
  }
  if (input.guestDurationMs === null || !Number.isFinite(input.guestDurationMs)) {
    reasons.push("MISSING_GUEST_DURATION_MS");
  }
  if (input.abortedRequiredCount > 0) {
    reasons.push(`ABORTED_REQUIRED_REQUESTS:${input.abortedRequiredCount}`);
  }
  if (input.crossTrialBleedCount > 0) {
    reasons.push(`CROSS_TRIAL_BLEED:${input.crossTrialBleedCount}`);
  }
  if (!input.reconciledWithServer) {
    reasons.push("CDP_SERVER_RECONCILIATION_FAILED");
  }
  if (input.unexplainedDeltaUrls.length > 0) {
    reasons.push(`UNEXPLAINED_TRANSFER_DELTA:${input.unexplainedDeltaUrls.join(",")}`);
  }
  return {
    perfVerdict: reasons.length === 0 ? "VALID" : "INVALID",
    reasons,
  };
}

export type DiagnosticsStatus = "PASS" | "FAIL" | "NOT_RUN";

export interface DiagnosticsSweepPointInput {
  condition: string;
  iterations: number;
  expectedMulDivCalls: number;
  expectedTrialsPerPoint: number;
  trials: number;
  passCount: number;
  validPerfCount: number;
  medianGuestDurationMs: number | null;
  medianTotalWallClockMs: number | null;
  guestLoopOverZeroMs: number | null;
  nsPerCall: number | null;
  validPairCount?: number;
  rejectedPairCount?: number;
  medianPairedGuestLoopDeltaMs?: number | null;
  medianPairedNsPerIteration?: number | null;
  subTrialIds: string[];
  subTrialFailures: string[];
}

export interface DiagnosticsCheckInput {
  requested: boolean;
  expectedConditions: string[];
  expectedIterations: number[];
  expectedTrialsPerPoint: number;
  warmups: Array<{ key: string; ok: boolean; error: string | null }>;
  points: DiagnosticsSweepPointInput[];
  /** When true (schemaVersion >= 6), paired sweep fields, raw sweepTrialCount, and sameNConditionComparisons are mandatory. */
  requirePairedV6?: boolean;
  sweepTrialCount?: number;
  abiCheckCallsAtN0?: number;
  sameNConditionComparisons?: Array<{
    fromCondition: string;
    toCondition: string;
    iterations: number;
    verdict: "VALID" | "INVALID";
    invalidReasons: string[];
  }>;
}

export interface DiagnosticsCheckResult {
  status: DiagnosticsStatus;
  passed: boolean | null;
  reasons: string[];
}

export function judgeDiagnostics(input: DiagnosticsCheckInput): DiagnosticsCheckResult {
  if (!input.requested) {
    return { status: "NOT_RUN", passed: null, reasons: [] };
  }
  const reasons: string[] = [];

  for (const w of input.warmups) {
    if (!w.ok) {
      reasons.push(`DIAG_WARMUP_FAILED:${w.key}:${w.error ?? "unknown"}`);
    }
  }

  const seenPoints = new Set<string>();
  const seenTrialIds = new Set<string>();
  for (const pt of input.points) {
    const pKey = `${pt.condition}:N${pt.iterations}`;
    if (seenPoints.has(pKey)) {
      reasons.push(`DIAG_DUPLICATE_POINT:${pKey}`);
    }
    seenPoints.add(pKey);

    for (const tid of pt.subTrialIds) {
      if (seenTrialIds.has(tid)) {
        reasons.push(`DIAG_DUPLICATE_TRIAL:${tid}`);
      }
      seenTrialIds.add(tid);
    }

    if (pt.trials !== input.expectedTrialsPerPoint) {
      reasons.push(
        `DIAG_TRIAL_COUNT_MISMATCH:${pKey}:expected=${input.expectedTrialsPerPoint}:actual=${pt.trials}`,
      );
    }
    if (pt.passCount !== pt.trials) {
      reasons.push(`DIAG_TRIAL_FAILED:${pKey}:passed=${pt.passCount}/${pt.trials}`);
    }
    if (pt.validPerfCount !== pt.trials) {
      reasons.push(`DIAG_PERF_INVALID:${pKey}:valid=${pt.validPerfCount}/${pt.trials}`);
    }
    for (const f of pt.subTrialFailures) {
      reasons.push(`DIAG_SUBTRIAL_ERROR:${pKey}:${f}`);
    }
    if (pt.medianGuestDurationMs === null || !Number.isFinite(pt.medianGuestDurationMs)) {
      reasons.push(`DIAG_NON_FINITE_GUEST_MS:${pKey}`);
    }
    if (pt.medianTotalWallClockMs === null || !Number.isFinite(pt.medianTotalWallClockMs)) {
      reasons.push(`DIAG_NON_FINITE_WALL_MS:${pKey}`);
    }
    if (pt.guestLoopOverZeroMs === null || !Number.isFinite(pt.guestLoopOverZeroMs)) {
      reasons.push(`DIAG_NON_FINITE_LOOP_DELTA:${pKey}`);
    }
    if (pt.iterations > 0 && (pt.nsPerCall === null || !Number.isFinite(pt.nsPerCall))) {
      reasons.push(`DIAG_NON_FINITE_NS_PER_CALL:${pKey}`);
    }
    const abiCalls = input.abiCheckCallsAtN0 ?? 10;
    const isBaselineNoWasm =
      pt.condition === "A0_unmodified_execute_control" ||
      pt.condition === "A_upstream_execute_standard" ||
      pt.condition === "B_winecute_delivery";
    const isWasmCondition =
      pt.condition === "C_upstream_execute_plus_win32_mbt" ||
      pt.condition === "D_winecute_delivery_plus_win32_mbt" ||
      pt.condition === "E_upstream_execute_plus_win32_mbt_direct" ||
      pt.condition === "F_winecute_delivery_plus_win32_mbt_direct" ||
      pt.condition === "G_upstream_execute_plus_win32_mbt_nontrap" ||
      pt.condition === "H_winecute_delivery_plus_win32_mbt_nontrap" ||
      pt.condition === "I_upstream_execute_plus_win32_mbt_nontrap_opt" ||
      pt.condition === "J_winecute_delivery_plus_win32_mbt_nontrap_opt";
    if (isBaselineNoWasm && pt.expectedMulDivCalls !== 0) {
      reasons.push(
        `DIAG_EXPECTED_MULDIV_CALLS_MISMATCH:${pKey}:expected=0:actual=${pt.expectedMulDivCalls}`,
      );
    } else if (isWasmCondition && pt.expectedMulDivCalls !== pt.iterations + abiCalls) {
      reasons.push(
        `DIAG_EXPECTED_MULDIV_CALLS_MISMATCH:${pKey}:expected=${pt.iterations + abiCalls}:actual=${pt.expectedMulDivCalls}`,
      );
    }

    if (input.requirePairedV6) {
      if (pt.validPairCount === undefined) {
        reasons.push(`DIAG_MISSING_VALID_PAIR_COUNT:${pKey}`);
      }
      if (pt.rejectedPairCount === undefined) {
        reasons.push(`DIAG_MISSING_REJECTED_PAIR_COUNT:${pKey}`);
      }
      if (pt.medianPairedGuestLoopDeltaMs === undefined) {
        reasons.push(`DIAG_MISSING_PAIRED_LOOP_DELTA:${pKey}`);
      }
      if (pt.iterations > 0 && pt.medianPairedNsPerIteration === undefined) {
        reasons.push(`DIAG_MISSING_PAIRED_NS_PER_ITER:${pKey}`);
      }
    }
    if (pt.validPairCount !== undefined && pt.validPairCount !== input.expectedTrialsPerPoint) {
      reasons.push(
        `DIAG_VALID_PAIR_COUNT_MISMATCH:${pKey}:expected=${input.expectedTrialsPerPoint}:actual=${pt.validPairCount}`,
      );
    }
    if (pt.rejectedPairCount !== undefined && pt.rejectedPairCount > 0) {
      reasons.push(`DIAG_REJECTED_PAIRS:${pKey}:count=${pt.rejectedPairCount}`);
    }
    if (
      pt.medianPairedGuestLoopDeltaMs !== undefined &&
      (pt.medianPairedGuestLoopDeltaMs === null || !Number.isFinite(pt.medianPairedGuestLoopDeltaMs))
    ) {
      reasons.push(`DIAG_NON_FINITE_PAIRED_LOOP_DELTA:${pKey}`);
    }
    if (
      pt.iterations > 0 &&
      pt.medianPairedNsPerIteration !== undefined &&
      (pt.medianPairedNsPerIteration === null || !Number.isFinite(pt.medianPairedNsPerIteration))
    ) {
      reasons.push(`DIAG_NON_FINITE_PAIRED_NS_PER_ITER:${pKey}`);
    }
  }

  if (input.requirePairedV6) {
    const expectedTotalSweepTrials =
      input.expectedConditions.length * input.expectedIterations.length * input.expectedTrialsPerPoint;
    if (input.sweepTrialCount === undefined || input.sweepTrialCount !== expectedTotalSweepTrials) {
      reasons.push(
        `DIAG_SWEEP_TRIAL_COUNT_MISMATCH:expected=${expectedTotalSweepTrials}:actual=${input.sweepTrialCount ?? "missing"}`,
      );
    }
    if (!input.sameNConditionComparisons || input.sameNConditionComparisons.length === 0) {
      reasons.push("DIAG_MISSING_SAME_N_COMPARISONS");
    }
  }

  for (const cmp of input.sameNConditionComparisons ?? []) {
    if (cmp.verdict !== "VALID") {
      reasons.push(
        `DIAG_SAME_N_COMPARISON_INVALID:${cmp.fromCondition}->${cmp.toCondition}:N${cmp.iterations}:${cmp.invalidReasons.join(",")}`,
      );
    }
  }

  for (const cond of input.expectedConditions) {
    for (const n of input.expectedIterations) {
      const pKey = `${cond}:N${n}`;
      if (!seenPoints.has(pKey)) {
        reasons.push(`DIAG_MISSING_POINT:${pKey}`);
      }
    }
  }

  return {
    status: reasons.length === 0 ? "PASS" : "FAIL",
    passed: reasons.length === 0,
    reasons,
  };
}

export interface ScheduleCheckInput {
  expectedTrialKeys: string[];
  actualTrialKeys: string[];
  trialPassFlags: boolean[];
  warmups: Array<{ key: string; ok: boolean; error: string | null }>;
  requiredNegativeTestNames: string[];
  negativeTests: NegativeTestJudgment[];
  skipNegativeTests: boolean;
  isDiagnosticSubset: boolean;
  oracleOk: boolean;
}

export interface ScheduleCheckResult {
  allPassed: boolean;
  integratedPassEligible: boolean;
  reasons: string[];
}

const CHECKSUM_RE = /^0x[0-9a-fA-F]{8}$/;

function buildStartLineRegex(prefix: string): RegExp {
  const escaped = prefix.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  return new RegExp(
    `^${escaped} TRIAL_ID=([^\\s]+) SEED=(-?\\d+) ITERATIONS=(\\d+) BRANCH=([a-zA-Z0-9_-]+)$`,
  );
}

export function parseAndValidateProbeOutput(
  stdout: string,
  expectedTrialId?: string,
  options?: { startMarkerPrefix?: string; doneMarker?: string },
): ParsedProbeOutput {
  const startPrefix = options?.startMarkerPrefix ?? "WINECUTE_PROBE_START";
  const doneMarker = options?.doneMarker ?? "WINECUTE_PROBE_DONE";
  const startLineRe = buildStartLineRegex(startPrefix);
  const reasons: string[] = [];
  const lines = stdout
    .replace(/\r\n/g, "\n")
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l.length > 0);

  let startMarkerCount = 0;
  let doneMarkerCount = 0;
  let doneLineIndex = -1;
  let trialId: string | null = null;
  let seed: number | null = null;
  let iterations: number | null = null;
  let branch: string | null = null;
  const checksums: string[] = [];
  const muldivCallsList: number[] = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (line.startsWith(startPrefix)) {
      startMarkerCount++;
      const m = line.match(startLineRe);
      if (!m) {
        reasons.push(`MALFORMED_START_MARKER:${line}`);
      } else {
        trialId = m[1]!;
        seed = Number(m[2]!);
        iterations = Number(m[3]!);
        branch = m[4]!;
      }
    } else if (line.startsWith("CHECKSUM=")) {
      const val = line.slice("CHECKSUM=".length);
      if (!CHECKSUM_RE.test(val)) {
        reasons.push(`MALFORMED_CHECKSUM:${val}`);
      } else {
        checksums.push(val.toLowerCase());
      }
    } else if (line.startsWith("MULDIV_CALLS=")) {
      const raw = line.slice("MULDIV_CALLS=".length);
      if (!/^\d+$/.test(raw)) {
        reasons.push(`MALFORMED_MULDIV_CALLS:${raw}`);
      } else {
        muldivCallsList.push(Number(raw));
      }
    } else if (line === doneMarker) {
      doneMarkerCount++;
      if (doneLineIndex === -1) doneLineIndex = i;
    }
  }

  let trailingErrorAfterDone = false;
  if (doneLineIndex >= 0) {
    for (let i = doneLineIndex + 1; i < lines.length; i++) {
      const tail = lines[i]!;
      if (tail.startsWith("ERROR:") || tail.includes("Exception") || tail.includes("Uncaught")) {
        trailingErrorAfterDone = true;
        reasons.push(`TRAILING_ERROR_AFTER_DONE:${tail}`);
      }
    }
  }

  if (startMarkerCount === 0) reasons.push("MISSING_START_MARKER");
  if (startMarkerCount > 1) reasons.push(`DUPLICATE_START_MARKER:${startMarkerCount}`);
  if (doneMarkerCount === 0) reasons.push("MISSING_DONE_MARKER");
  if (doneMarkerCount > 1) reasons.push(`DUPLICATE_DONE_MARKER:${doneMarkerCount}`);
  if (checksums.length === 0) reasons.push("MISSING_CHECKSUM");
  if (checksums.length > 1) reasons.push(`DUPLICATE_CHECKSUM:${checksums.length}`);
  if (muldivCallsList.length === 0) reasons.push("MISSING_MULDIV_CALLS");
  if (muldivCallsList.length > 1) reasons.push(`DUPLICATE_MULDIV_CALLS:${muldivCallsList.length}`);

  if (expectedTrialId && trialId !== expectedTrialId) {
    reasons.push(`TRIAL_ID_MISMATCH:expected=${expectedTrialId}:actual=${trialId ?? "null"}`);
  }

  return {
    valid: reasons.length === 0,
    reasons,
    trialId,
    seed,
    iterations,
    branch,
    checksum: checksums.length === 1 ? checksums[0]! : null,
    muldivCalls: muldivCallsList.length === 1 ? muldivCallsList[0]! : null,
    startMarkerCount,
    doneMarkerCount,
    trailingErrorAfterDone,
  };
}

function isValidNonNegInt(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0;
}

function isValidByte(v: unknown): v is number {
  return typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 255;
}

export function judgeNormalTrial(
  trial: TrialJudgmentInput,
  oracle: ReferenceOracle | undefined,
): TrialJudgment {
  const parsed = parseAndValidateProbeOutput(trial.stdout, trial.trialId, {
    startMarkerPrefix: trial.startMarkerPrefix,
    doneMarker: trial.doneMarker,
  });
  const reasons: string[] = [...parsed.reasons];

  if (!oracle) {
    reasons.push("MISSING_REFERENCE_ORACLE");
  }
  if (trial.timedOut) {
    reasons.push("TRIAL_TIMEOUT");
  }
  if (trial.failure && trial.failure.phase !== "none") {
    reasons.push(`FAILURE:${trial.failure.phase}:${trial.failure.errorCode}`);
  }
  if (trial.exitCode !== 0) {
    reasons.push(`NON_ZERO_EXIT:${trial.exitCode}`);
  }
  if (trial.workerErrors.length > 0) {
    reasons.push(`WORKER_ERROR:${trial.workerErrors[0]}`);
  }
  if (trial.firstResponseMs === null || !Number.isFinite(trial.firstResponseMs)) {
    reasons.push("MISSING_GUEST_FIRST_RESPONSE_MS");
  }
  if (trial.serverTransfer.fallbackToFullCount > 0) {
    reasons.push(`UNEXPECTED_FALLBACK_TO_FULL:${trial.serverTransfer.fallbackToFullCount}`);
  }
  const unexpected404s = trial.serverTransfer.filesNotFound.filter(
    (u) => u !== "/favicon.ico",
  );
  if (unexpected404s.length > 0) {
    reasons.push(`UNEXPECTED_HTTP_404:${unexpected404s.join(",")}`);
  }
  if (trial.muldivWasmCalls === null || trial.muldivWasmCalls === undefined) {
    if (trial.expectedMuldivWasmCalls > 0 || trial.expectHookBound === true || trial.expectNonTrap === true) {
      reasons.push("MISSING_MULDIV_WASM_CALLS");
    }
  } else if (!isValidNonNegInt(trial.muldivWasmCalls)) {
    reasons.push(`INVALID_MULDIV_WASM_CALLS:${String(trial.muldivWasmCalls)}`);
  } else if (trial.muldivWasmCalls !== trial.expectedMuldivWasmCalls) {
    reasons.push(
      `MULDIV_WASM_CALLS_MISMATCH:expected=${trial.expectedMuldivWasmCalls}:actual=${trial.muldivWasmCalls}`,
    );
  }
  if (trial.expectHookBound === true && trial.hookBound !== true) {
    reasons.push("HOOK_NOT_BOUND");
  }
  if (trial.expectHookBound === false) {
    if (trial.hookBound === true) {
      reasons.push("UNEXPECTED_HOOK_BOUND");
    }
    if (trial.internalMulDivCalls !== undefined && trial.internalMulDivCalls !== null) {
      if (!isValidNonNegInt(trial.internalMulDivCalls)) {
        reasons.push(`INVALID_INTERNAL_MULDIV_CALLS:${String(trial.internalMulDivCalls)}`);
      } else if (trial.internalMulDivCalls > 0) {
        reasons.push(`UNEXPECTED_INTERNAL_MULDIV_CALLS:${trial.internalMulDivCalls}`);
      }
    }
  }
  if (trial.staleBindingDetected === true) {
    reasons.push("STALE_MODULE_BINDING_DETECTED");
  }
  if (trial.expectInt3PositiveControl === true) {
    if (trial.observerArmed !== true) {
      reasons.push("OBSERVER_NOT_ARMED");
    }
    if (trial.targetInt3Observed === undefined || trial.targetInt3Observed === null) {
      reasons.push("MISSING_TARGET_INT3_OBSERVATION");
    } else if (!isValidNonNegInt(trial.targetInt3Observed)) {
      reasons.push(`INVALID_TARGET_INT3_COUNTER:${String(trial.targetInt3Observed)}`);
    } else if (trial.targetInt3Observed < trial.expectedMuldivWasmCalls) {
      reasons.push(
        `POSITIVE_CONTROL_INT3_MISMATCH:expected_at_least=${trial.expectedMuldivWasmCalls}:actual=${trial.targetInt3Observed}`,
      );
    }
  }
  if (trial.expectNonTrap === true) {
    if (typeof trial.schemaVersion === "number" && trial.schemaVersion < 5) {
      reasons.push(`LEGACY_SCHEMA_NOT_OBSERVED:schemaVersion=${trial.schemaVersion}`);
    }
    if (trial.observerArmed !== true) {
      reasons.push("OBSERVER_NOT_ARMED");
    }
    if (trial.targetInt3Observed === undefined || trial.targetInt3Observed === null) {
      reasons.push("MISSING_TARGET_INT3_OBSERVATION");
    } else if (!isValidNonNegInt(trial.targetInt3Observed)) {
      reasons.push(`INVALID_TARGET_INT3_COUNTER:${String(trial.targetInt3Observed)}`);
    } else if (trial.targetInt3Observed !== 0) {
      reasons.push(`UNEXPECTED_TARGET_INT3_IN_KWEMU_ENTRY:${trial.targetInt3Observed}`);
    }
    if (trial.int3Traps === undefined || trial.int3Traps === null) {
      reasons.push("MISSING_INT3_TRAPS_OBSERVATION");
    } else if (!isValidNonNegInt(trial.int3Traps)) {
      reasons.push(`INVALID_INT3_TRAPS_COUNTER:${String(trial.int3Traps)}`);
    } else if (trial.int3Traps !== 0) {
      reasons.push(`UNEXPECTED_INT3_TRAPS:${trial.int3Traps}`);
    }
    if (trial.nonTrapCalls === undefined || trial.nonTrapCalls === null) {
      reasons.push("MISSING_NONTRAP_CALLS_OBSERVATION");
    } else if (!isValidNonNegInt(trial.nonTrapCalls)) {
      reasons.push(`INVALID_NONTRAP_CALLS_COUNTER:${String(trial.nonTrapCalls)}`);
    } else if (trial.nonTrapCalls !== trial.expectedMuldivWasmCalls) {
      reasons.push(
        `NONTRAP_CALLS_MISMATCH:expected=${trial.expectedMuldivWasmCalls}:actual=${trial.nonTrapCalls}`,
      );
    }
    if (trial.kwemuEntryFallbacks === undefined || trial.kwemuEntryFallbacks === null) {
      reasons.push("MISSING_KWEMU_ENTRY_FALLBACKS_OBSERVATION");
    } else if (!isValidNonNegInt(trial.kwemuEntryFallbacks)) {
      reasons.push(`INVALID_KWEMU_ENTRY_FALLBACKS_COUNTER:${String(trial.kwemuEntryFallbacks)}`);
    } else if (trial.kwemuEntryFallbacks !== 0) {
      reasons.push(`UNEXPECTED_KWEMU_ENTRY_FALLBACKS:${trial.kwemuEntryFallbacks}`);
    }
    if (trial.prologueMismatches === undefined || trial.prologueMismatches === null) {
      if (trial.schemaVersion === undefined || trial.schemaVersion >= 6) {
        reasons.push("MISSING_PROLOGUE_MISMATCHES_OBSERVATION");
      }
    } else if (!isValidNonNegInt(trial.prologueMismatches)) {
      reasons.push(`INVALID_PROLOGUE_MISMATCHES_COUNTER:${String(trial.prologueMismatches)}`);
    } else if (trial.prologueMismatches !== 0) {
      reasons.push(`UNEXPECTED_PROLOGUE_MISMATCH:${trial.prologueMismatches}`);
    }
    if (trial.entryByteBefore === undefined || trial.entryByteBefore === null) {
      reasons.push("MISSING_NONTRAP_ENTRY_BYTE_BEFORE");
    } else if (!isValidByte(trial.entryByteBefore)) {
      reasons.push(`INVALID_ENTRY_BYTE_BEFORE:${String(trial.entryByteBefore)}`);
    }
    if (trial.entryByteAfterBind === undefined || trial.entryByteAfterBind === null) {
      reasons.push("MISSING_NONTRAP_ENTRY_BYTE_AFTER_BIND");
    } else if (!isValidByte(trial.entryByteAfterBind)) {
      reasons.push(`INVALID_ENTRY_BYTE_AFTER_BIND:${String(trial.entryByteAfterBind)}`);
    }
    if (trial.entryByteAfterRun === undefined || trial.entryByteAfterRun === null) {
      reasons.push("MISSING_NONTRAP_ENTRY_BYTE_AFTER_RUN");
    } else if (!isValidByte(trial.entryByteAfterRun)) {
      reasons.push(`INVALID_ENTRY_BYTE_AFTER_RUN:${String(trial.entryByteAfterRun)}`);
    }
    if (
      isValidByte(trial.entryByteBefore) &&
      isValidByte(trial.entryByteAfterBind) &&
      isValidByte(trial.entryByteAfterRun)
    ) {
      if (
        trial.entryByteBefore === 0xcc ||
        trial.entryByteAfterBind === 0xcc ||
        trial.entryByteAfterRun === 0xcc
      ) {
        reasons.push("UNEXPECTED_INT3_PATCH_IN_KWEMU_ENTRY");
      }
      if (
        trial.entryByteBefore !== trial.entryByteAfterBind ||
        trial.entryByteBefore !== trial.entryByteAfterRun
      ) {
        reasons.push(
          `ENTRY_BYTE_MUTATED_IN_KWEMU_ENTRY:before=${trial.entryByteBefore}:afterBind=${trial.entryByteAfterBind}:afterRun=${trial.entryByteAfterRun}`,
        );
      }
    }
    if (
      trial.entryPrologueBeforeHex !== undefined &&
      trial.entryPrologueAfterBindHex !== undefined &&
      trial.entryPrologueAfterRunHex !== undefined
    ) {
      if (
        !trial.entryPrologueBeforeHex ||
        !trial.entryPrologueAfterBindHex ||
        !trial.entryPrologueAfterRunHex
      ) {
        reasons.push("MISSING_ENTRY_PROLOGUE_OBSERVATION");
      } else if (
        trial.entryPrologueBeforeHex !== trial.entryPrologueAfterBindHex ||
        trial.entryPrologueBeforeHex !== trial.entryPrologueAfterRunHex
      ) {
        reasons.push(
          `ENTRY_PROLOGUE_MUTATED_IN_KWEMU_ENTRY:before=${trial.entryPrologueBeforeHex}:afterBind=${trial.entryPrologueAfterBindHex}:afterRun=${trial.entryPrologueAfterRunHex}`,
        );
      }
    }
  }

  if (oracle) {
    if (parsed.checksum !== oracle.checksum) {
      reasons.push(`CHECKSUM_MISMATCH:expected=${oracle.checksum}:actual=${parsed.checksum ?? "null"}`);
    }
    if (parsed.muldivCalls !== oracle.muldivCalls) {
      reasons.push(
        `MULDIV_CALLS_MISMATCH:expected=${oracle.muldivCalls}:actual=${parsed.muldivCalls ?? "null"}`,
      );
    }
    if (parsed.seed !== oracle.seed) {
      reasons.push(`SEED_MISMATCH:expected=${oracle.seed}:actual=${parsed.seed ?? "null"}`);
    }
    if (parsed.branch !== oracle.branch) {
      reasons.push(`BRANCH_MISMATCH:expected=${oracle.branch}:actual=${parsed.branch ?? "null"}`);
    }
  }

  return {
    ok: reasons.length === 0,
    reasons,
    parsed,
  };
}

export function judgeNegativeTest(
  spec: NegativeTestExpectation,
  obs: NegativeTestObservation,
): NegativeTestJudgment {
  const reasons: string[] = [];
  const phase: FailurePhase = obs.failure?.phase ?? "none";
  const errorCode = obs.failure?.errorCode ?? (obs.trialOk ? "NONE" : "UNKNOWN_ERROR");
  const targetUrl = obs.failure?.targetUrl ?? null;
  const httpStatus = obs.failure?.httpStatus ?? null;

  // Setup/CDP/timeout/unrelated crashes MUST NEVER pass a negative test
  if (phase === "setup" || phase === "cdp" || phase === "timeout") {
    reasons.push(`UNRELATED_INFRA_FAILURE:${phase}:${errorCode}`);
  }

  if (spec.expectSuccess) {
    if (!obs.trialOk) {
      reasons.push(`EXPECTED_SUCCESS_BUT_FAILED:${phase}:${errorCode}`);
    }
  } else {
    if (obs.trialOk) {
      reasons.push("EXPECTED_FAILURE_BUT_SUCCEEDED");
    }
    if (spec.expectedPhase && phase !== spec.expectedPhase) {
      reasons.push(`PHASE_MISMATCH:expected=${spec.expectedPhase}:actual=${phase}`);
    }
    if (spec.expectedErrorCode && errorCode !== spec.expectedErrorCode) {
      reasons.push(`ERROR_CODE_MISMATCH:expected=${spec.expectedErrorCode}:actual=${errorCode}`);
    }
    if (spec.expectedTargetUrl && targetUrl !== spec.expectedTargetUrl) {
      reasons.push(`TARGET_URL_MISMATCH:expected=${spec.expectedTargetUrl}:actual=${targetUrl ?? "null"}`);
    }
    if (spec.expectedHttpStatus !== undefined && httpStatus !== spec.expectedHttpStatus) {
      reasons.push(`HTTP_STATUS_MISMATCH:expected=${spec.expectedHttpStatus}:actual=${httpStatus ?? "null"}`);
    }
    if (spec.expectedHttpStatus === 404 && spec.expectedTargetUrl) {
      if (!obs.serverNotFoundUrls.includes(spec.expectedTargetUrl)) {
        reasons.push(`SERVER_404_NOT_LOGGED:${spec.expectedTargetUrl}`);
      }
    }
    if (spec.expectedHttpStatus === 200 && spec.expectedTargetUrl) {
      if (!obs.server200Urls.includes(spec.expectedTargetUrl)) {
        reasons.push(`SERVER_200_NOT_LOGGED:${spec.expectedTargetUrl}`);
      }
    }
    if (spec.expectedGuestExitCode !== undefined && obs.exitCode !== spec.expectedGuestExitCode) {
      reasons.push(`GUEST_EXIT_MISMATCH:expected=${spec.expectedGuestExitCode}:actual=${obs.exitCode}`);
    }
    if (spec.expectedGuestExitCodeNonZero && obs.exitCode === 0) {
      reasons.push("EXPECTED_NON_ZERO_GUEST_EXIT_BUT_GOT_0");
    }
    if (
      spec.expectedGuestOutputSubstring &&
      !obs.stdout.includes(spec.expectedGuestOutputSubstring)
    ) {
      reasons.push(`MISSING_GUEST_OUTPUT:${spec.expectedGuestOutputSubstring}`);
    }
    if (
      spec.forbidGuestOutputSubstring &&
      obs.stdout.includes(spec.forbidGuestOutputSubstring)
    ) {
      reasons.push(`FORBIDDEN_GUEST_OUTPUT_PRESENT:${spec.forbidGuestOutputSubstring}`);
    }
    if (spec.requireNormalTrialReasonPrefix) {
      const normReasons = obs.normalTrialReasons ?? [];
      if (!normReasons.some((r) => r.startsWith(spec.requireNormalTrialReasonPrefix!))) {
        reasons.push(
          `MISSING_EXPECTED_REASON_PREFIX:${spec.requireNormalTrialReasonPrefix}:actual=${normReasons.join(",") || "none"}`,
        );
      }
    }
  }

  if (spec.expectedExactFixtureMulDivCalls !== undefined) {
    if (obs.fixtureMulDivCalls === undefined || obs.fixtureMulDivCalls === null) {
      reasons.push("MISSING_FIXTURE_MULDIV_CALLS");
    } else if (!isValidNonNegInt(obs.fixtureMulDivCalls)) {
      reasons.push(`INVALID_FIXTURE_MULDIV_CALLS:${String(obs.fixtureMulDivCalls)}`);
    } else if (obs.fixtureMulDivCalls !== spec.expectedExactFixtureMulDivCalls) {
      reasons.push(
        `FIXTURE_MULDIV_CALLS_MISMATCH:expected=${spec.expectedExactFixtureMulDivCalls}:actual=${obs.fixtureMulDivCalls}`,
      );
    }
  }
  if (spec.expectedMaxTotalMulDivCalls !== undefined) {
    if (
      obs.fixtureMulDivCalls === undefined ||
      obs.fixtureMulDivCalls === null ||
      obs.internalMulDivCalls === undefined ||
      obs.internalMulDivCalls === null
    ) {
      reasons.push("MISSING_TOTAL_MULDIV_CALLS");
    } else if (!isValidNonNegInt(obs.fixtureMulDivCalls) || !isValidNonNegInt(obs.internalMulDivCalls)) {
      reasons.push(
        `INVALID_TOTAL_MULDIV_CALLS:fixture=${String(obs.fixtureMulDivCalls)}:internal=${String(obs.internalMulDivCalls)}`,
      );
    } else {
      const totalCalls = obs.fixtureMulDivCalls + obs.internalMulDivCalls;
      if (totalCalls > spec.expectedMaxTotalMulDivCalls) {
        reasons.push(
          `TOTAL_MULDIV_CALLS_EXCEEDED:max=${spec.expectedMaxTotalMulDivCalls}:actual=${totalCalls}`,
        );
      }
    }
  }
  if (spec.expectedExactCommitted !== undefined) {
    if (obs.committedMulDivCalls === undefined || obs.committedMulDivCalls === null) {
      reasons.push("MISSING_COMMITTED_MULDIV_CALLS");
    } else if (!isValidNonNegInt(obs.committedMulDivCalls)) {
      reasons.push(`INVALID_COMMITTED_MULDIV_CALLS:${String(obs.committedMulDivCalls)}`);
    } else if (obs.committedMulDivCalls !== spec.expectedExactCommitted) {
      reasons.push(
        `COMMITTED_MULDIV_MISMATCH:expected=${spec.expectedExactCommitted}:actual=${obs.committedMulDivCalls}`,
      );
    }
  }
  if (spec.expectedExactDelegated !== undefined) {
    if (obs.delegatedMulDivCalls === undefined || obs.delegatedMulDivCalls === null) {
      reasons.push("MISSING_DELEGATED_MULDIV_CALLS");
    } else if (!isValidNonNegInt(obs.delegatedMulDivCalls)) {
      reasons.push(`INVALID_DELEGATED_MULDIV_CALLS:${String(obs.delegatedMulDivCalls)}`);
    } else if (obs.delegatedMulDivCalls !== spec.expectedExactDelegated) {
      reasons.push(
        `DELEGATED_MULDIV_MISMATCH:expected=${spec.expectedExactDelegated}:actual=${obs.delegatedMulDivCalls}`,
      );
    }
  }
  if (spec.expectedExactChecksum !== undefined) {
    const actualCsum = obs.actualChecksum?.toLowerCase() ?? null;
    if (actualCsum !== spec.expectedExactChecksum.toLowerCase()) {
      reasons.push(
        `EXPECTED_PERTURBED_CHECKSUM_MISMATCH:expected=${spec.expectedExactChecksum.toLowerCase()}:actual=${actualCsum ?? "null"}`,
      );
    }
  }
  if (spec.requireHookBound === true && obs.hookBound !== true) {
    reasons.push("EXPECTED_HOOK_BOUND_BUT_FALSE");
  }
  if (spec.requireObserverArmed === true && obs.observerArmed !== true) {
    reasons.push("OBSERVER_NOT_ARMED");
  }
  if (spec.expectedExactTargetInt3Observed !== undefined) {
    if (obs.targetInt3Observed === undefined || obs.targetInt3Observed === null) {
      reasons.push("MISSING_TARGET_INT3_OBSERVATION");
    } else if (!isValidNonNegInt(obs.targetInt3Observed)) {
      reasons.push(`INVALID_TARGET_INT3_COUNTER:${String(obs.targetInt3Observed)}`);
    } else if (obs.targetInt3Observed !== spec.expectedExactTargetInt3Observed) {
      reasons.push(
        `TARGET_INT3_OBSERVED_MISMATCH:expected=${spec.expectedExactTargetInt3Observed}:actual=${obs.targetInt3Observed}`,
      );
    }
  }
  if (spec.expectedExactKwemuEntryFallbacks !== undefined) {
    if (obs.kwemuEntryFallbacks === undefined || obs.kwemuEntryFallbacks === null) {
      reasons.push("MISSING_KWEMU_ENTRY_FALLBACKS_OBSERVATION");
    } else if (!isValidNonNegInt(obs.kwemuEntryFallbacks)) {
      reasons.push(`INVALID_KWEMU_ENTRY_FALLBACKS_COUNTER:${String(obs.kwemuEntryFallbacks)}`);
    } else if (obs.kwemuEntryFallbacks !== spec.expectedExactKwemuEntryFallbacks) {
      reasons.push(
        `KWEMU_ENTRY_FALLBACKS_MISMATCH:expected=${spec.expectedExactKwemuEntryFallbacks}:actual=${obs.kwemuEntryFallbacks}`,
      );
    }
  }
  if (spec.expectedExactPrologueMismatches !== undefined) {
    if (obs.prologueMismatches === undefined || obs.prologueMismatches === null) {
      reasons.push("MISSING_PROLOGUE_MISMATCHES_OBSERVATION");
    } else if (!isValidNonNegInt(obs.prologueMismatches)) {
      reasons.push(`INVALID_PROLOGUE_MISMATCHES_COUNTER:${String(obs.prologueMismatches)}`);
    } else if (obs.prologueMismatches !== spec.expectedExactPrologueMismatches) {
      reasons.push(
        `PROLOGUE_MISMATCHES_MISMATCH:expected=${spec.expectedExactPrologueMismatches}:actual=${obs.prologueMismatches}`,
      );
    }
  }
  if (spec.expectedExactInt3Traps !== undefined) {
    if (obs.int3Traps === undefined || obs.int3Traps === null) {
      reasons.push("MISSING_INT3_TRAPS_OBSERVATION");
    } else if (!isValidNonNegInt(obs.int3Traps)) {
      reasons.push(`INVALID_INT3_TRAPS_COUNTER:${String(obs.int3Traps)}`);
    } else if (obs.int3Traps !== spec.expectedExactInt3Traps) {
      reasons.push(`INT3_TRAPS_MISMATCH:expected=${spec.expectedExactInt3Traps}:actual=${obs.int3Traps}`);
    }
  }
  if (spec.expectedExactNonTrapCalls !== undefined) {
    if (obs.nonTrapCalls === undefined || obs.nonTrapCalls === null) {
      reasons.push("MISSING_NONTRAP_CALLS_OBSERVATION");
    } else if (!isValidNonNegInt(obs.nonTrapCalls)) {
      reasons.push(`INVALID_NONTRAP_CALLS_COUNTER:${String(obs.nonTrapCalls)}`);
    } else if (obs.nonTrapCalls !== spec.expectedExactNonTrapCalls) {
      reasons.push(
        `NONTRAP_CALLS_MISMATCH:expected=${spec.expectedExactNonTrapCalls}:actual=${obs.nonTrapCalls}`,
      );
    }
  }
  if (spec.forbidInt3EntryByte === true) {
    if (obs.entryByteBefore === undefined || obs.entryByteBefore === null) {
      reasons.push("MISSING_ENTRY_BYTE_BEFORE");
    } else if (!isValidByte(obs.entryByteBefore)) {
      reasons.push(`INVALID_ENTRY_BYTE_BEFORE:${String(obs.entryByteBefore)}`);
    }
    if (obs.entryByteAfterBind === undefined || obs.entryByteAfterBind === null) {
      reasons.push("MISSING_ENTRY_BYTE_AFTER_BIND");
    } else if (!isValidByte(obs.entryByteAfterBind)) {
      reasons.push(`INVALID_ENTRY_BYTE_AFTER_BIND:${String(obs.entryByteAfterBind)}`);
    }
    if (obs.entryByteAfterRun === undefined || obs.entryByteAfterRun === null) {
      reasons.push("MISSING_ENTRY_BYTE_AFTER_RUN");
    } else if (!isValidByte(obs.entryByteAfterRun)) {
      reasons.push(`INVALID_ENTRY_BYTE_AFTER_RUN:${String(obs.entryByteAfterRun)}`);
    }
    if (
      isValidByte(obs.entryByteBefore) &&
      isValidByte(obs.entryByteAfterBind) &&
      isValidByte(obs.entryByteAfterRun)
    ) {
      if (
        obs.entryByteBefore === 0xcc ||
        obs.entryByteAfterBind === 0xcc ||
        obs.entryByteAfterRun === 0xcc
      ) {
        reasons.push(
          `FORBIDDEN_INT3_BYTE_DETECTED:before=${obs.entryByteBefore}:afterBind=${obs.entryByteAfterBind}:afterRun=${obs.entryByteAfterRun}`,
        );
      }
      if (
        obs.entryByteBefore !== obs.entryByteAfterBind ||
        obs.entryByteBefore !== obs.entryByteAfterRun
      ) {
        reasons.push(
          `ENTRY_BYTE_MUTATED:before=${obs.entryByteBefore}:afterBind=${obs.entryByteAfterBind}:afterRun=${obs.entryByteAfterRun}`,
        );
      }
    }
  }

  if (spec.requireConditionAPassed && !obs.conditionAPassed) {
    reasons.push("BASELINE_CONDITION_A_DID_NOT_PASS");
  }
  if (spec.requireExcludedInPlan && !obs.excludedInPlan) {
    reasons.push(`NOT_EXCLUDED_IN_PLAN:${spec.requireExcludedInPlan}`);
  }
  if (spec.requireDiagnostic404Url) {
    if (obs.diagnosticProbeStatus !== 404 || obs.diagnosticProbePolicy !== "excluded-404") {
      reasons.push(
        `DIAGNOSTIC_404_FAILED:status=${obs.diagnosticProbeStatus ?? "null"}:policy=${obs.diagnosticProbePolicy ?? "null"}`,
      );
    }
  }
  if (obs.branchASucceeded === false) {
    reasons.push("BRANCH_A_CONTROL_FAILED");
  }
  if (obs.branchBSucceededOnNormal === false) {
    reasons.push("BRANCH_B_NORMAL_CONTROL_FAILED");
  }

  return {
    name: spec.name,
    passed: reasons.length === 0,
    reasons,
    phase,
    errorCode,
    targetUrl,
    httpStatus,
    trialId: obs.trialId,
    fixtureMulDivCalls: obs.fixtureMulDivCalls,
    internalMulDivCalls: obs.internalMulDivCalls,
    committedMulDivCalls: obs.committedMulDivCalls,
    delegatedMulDivCalls: obs.delegatedMulDivCalls,
    hookBound: obs.hookBound,
    observerArmed: obs.observerArmed,
    targetInt3Observed: obs.targetInt3Observed,
    unrelatedInt3Observed: obs.unrelatedInt3Observed,
    kwemuEntryFallbacks: obs.kwemuEntryFallbacks,
    prologueMismatches: obs.prologueMismatches,
    int3Traps: obs.int3Traps,
    nonTrapCalls: obs.nonTrapCalls,
    entryByteBefore: obs.entryByteBefore,
    entryByteAfterBind: obs.entryByteAfterBind,
    entryByteAfterRun: obs.entryByteAfterRun,
    entryPrologueBeforeHex: obs.entryPrologueBeforeHex,
    entryPrologueAfterBindHex: obs.entryPrologueAfterBindHex,
    entryPrologueAfterRunHex: obs.entryPrologueAfterRunHex,
  };
}

export function judgePlannedSchedule(input: ScheduleCheckInput): ScheduleCheckResult {
  const reasons: string[] = [];
  if (!input.oracleOk) {
    reasons.push("ORACLE_FAILED");
  }
  if (input.expectedTrialKeys.length === 0) {
    reasons.push("ZERO_PLANNED_TRIALS");
  }
  if (input.actualTrialKeys.length === 0) {
    reasons.push("ZERO_ACTUAL_TRIALS");
  }

  const seen = new Set<string>();
  for (const k of input.actualTrialKeys) {
    if (seen.has(k)) {
      reasons.push(`DUPLICATE_TRIAL:${k}`);
    }
    seen.add(k);
  }
  for (const exp of input.expectedTrialKeys) {
    if (!seen.has(exp)) {
      reasons.push(`MISSING_TRIAL:${exp}`);
    }
  }
  for (let i = 0; i < input.trialPassFlags.length; i++) {
    if (!input.trialPassFlags[i]) {
      reasons.push(`TRIAL_FAILED:${input.actualTrialKeys[i] ?? i}`);
    }
  }
  for (const w of input.warmups) {
    if (!w.ok) {
      reasons.push(`WARMUP_FAILED:${w.key}:${w.error ?? "unknown"}`);
    }
  }

  const negMap = new Map(input.negativeTests.map((n) => [n.name, n]));
  if (input.skipNegativeTests) {
    reasons.push("NEGATIVE_TESTS_SKIPPED");
  } else {
    for (const reqName of input.requiredNegativeTestNames) {
      const found = negMap.get(reqName);
      if (!found) {
        reasons.push(`MISSING_NEGATIVE_TEST:${reqName}`);
      } else if (!found.passed) {
        reasons.push(`NEGATIVE_TEST_FAILED:${reqName}`);
      }
    }
  }

  const integratedPassEligible =
    !input.skipNegativeTests && !input.isDiagnosticSubset && input.oracleOk;

  return {
    allPassed: reasons.length === 0 && integratedPassEligible,
    integratedPassEligible,
    reasons,
  };
}
