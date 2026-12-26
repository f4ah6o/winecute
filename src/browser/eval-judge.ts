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
  muldivWasmCalls: number;
  expectedMuldivWasmCalls: number;
  internalMulDivCalls?: number;
  hookBound?: boolean;
  expectHookBound?: boolean;
  expectNonTrap?: boolean;
  int3Traps?: number;
  nonTrapCalls?: number;
  entryByteAfterBind?: number;
  entryByteAfterRun?: number;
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
  expectedExactNonTrapCalls?: number;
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
  fixtureMulDivCalls?: number;
  internalMulDivCalls?: number;
  attemptedMulDivCalls?: number;
  handledMulDivCalls?: number;
  committedMulDivCalls?: number;
  failedMulDivCalls?: number;
  delegatedMulDivCalls?: number;
  actualChecksum?: string | null;
  hookBound?: boolean;
  normalTrialReasons?: string[];
  int3Traps?: number;
  nonTrapCalls?: number;
  entryByteBefore?: number;
  entryByteAfterBind?: number;
  entryByteAfterRun?: number;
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
  fixtureMulDivCalls?: number;
  internalMulDivCalls?: number;
  committedMulDivCalls?: number;
  delegatedMulDivCalls?: number;
  hookBound?: boolean;
  int3Traps?: number;
  nonTrapCalls?: number;
  entryByteBefore?: number;
  entryByteAfterBind?: number;
  entryByteAfterRun?: number;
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
const START_LINE_RE =
  /^WINECUTE_PROBE_START TRIAL_ID=([^\s]+) SEED=(-?\d+) ITERATIONS=(\d+) BRANCH=([a-zA-Z0-9_-]+)$/;

export function parseAndValidateProbeOutput(
  stdout: string,
  expectedTrialId?: string,
): ParsedProbeOutput {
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
    if (line.startsWith("WINECUTE_PROBE_START")) {
      startMarkerCount++;
      const m = line.match(START_LINE_RE);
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
    } else if (line === "WINECUTE_PROBE_DONE") {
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

export function judgeNormalTrial(
  trial: TrialJudgmentInput,
  oracle: ReferenceOracle | undefined,
): TrialJudgment {
  const parsed = parseAndValidateProbeOutput(trial.stdout, trial.trialId);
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
  if (trial.muldivWasmCalls !== trial.expectedMuldivWasmCalls) {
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
    if ((trial.internalMulDivCalls ?? 0) > 0) {
      reasons.push(`UNEXPECTED_INTERNAL_MULDIV_CALLS:${trial.internalMulDivCalls}`);
    }
  }
  if (trial.expectNonTrap === true) {
    if ((trial.int3Traps ?? 0) !== 0) {
      reasons.push(`UNEXPECTED_INT3_TRAPS:${trial.int3Traps}`);
    }
    if ((trial.nonTrapCalls ?? 0) !== trial.expectedMuldivWasmCalls) {
      reasons.push(
        `NONTRAP_CALLS_MISMATCH:expected=${trial.expectedMuldivWasmCalls}:actual=${trial.nonTrapCalls ?? 0}`,
      );
    }
    if (trial.entryByteAfterBind === 0xcc || trial.entryByteAfterRun === 0xcc) {
      reasons.push("UNEXPECTED_INT3_PATCH_IN_NONTRAP_MODE");
    }
    if (trial.entryByteAfterBind === undefined || trial.entryByteAfterBind < 0) {
      reasons.push("MISSING_NONTRAP_ENTRY_BYTE_VERIFICATION");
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
    const actualFixture = obs.fixtureMulDivCalls ?? 0;
    if (actualFixture !== spec.expectedExactFixtureMulDivCalls) {
      reasons.push(
        `FIXTURE_MULDIV_CALLS_MISMATCH:expected=${spec.expectedExactFixtureMulDivCalls}:actual=${actualFixture}`,
      );
    }
  }
  if (spec.expectedMaxTotalMulDivCalls !== undefined) {
    const totalCalls = (obs.fixtureMulDivCalls ?? 0) + (obs.internalMulDivCalls ?? 0);
    if (totalCalls > spec.expectedMaxTotalMulDivCalls) {
      reasons.push(
        `TOTAL_MULDIV_CALLS_EXCEEDED:max=${spec.expectedMaxTotalMulDivCalls}:actual=${totalCalls}`,
      );
    }
  }
  if (spec.expectedExactCommitted !== undefined) {
    const actualCommitted = obs.committedMulDivCalls ?? 0;
    if (actualCommitted !== spec.expectedExactCommitted) {
      reasons.push(
        `COMMITTED_MULDIV_MISMATCH:expected=${spec.expectedExactCommitted}:actual=${actualCommitted}`,
      );
    }
  }
  if (spec.expectedExactDelegated !== undefined) {
    const actualDelegated = obs.delegatedMulDivCalls ?? 0;
    if (actualDelegated !== spec.expectedExactDelegated) {
      reasons.push(
        `DELEGATED_MULDIV_MISMATCH:expected=${spec.expectedExactDelegated}:actual=${actualDelegated}`,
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
  if (spec.expectedExactInt3Traps !== undefined) {
    const actualTraps = obs.int3Traps ?? 0;
    if (actualTraps !== spec.expectedExactInt3Traps) {
      reasons.push(`INT3_TRAPS_MISMATCH:expected=${spec.expectedExactInt3Traps}:actual=${actualTraps}`);
    }
  }
  if (spec.expectedExactNonTrapCalls !== undefined) {
    const actualNonTrap = obs.nonTrapCalls ?? 0;
    if (actualNonTrap !== spec.expectedExactNonTrapCalls) {
      reasons.push(
        `NONTRAP_CALLS_MISMATCH:expected=${spec.expectedExactNonTrapCalls}:actual=${actualNonTrap}`,
      );
    }
  }
  if (spec.forbidInt3EntryByte === true) {
    if (obs.entryByteAfterBind === undefined || obs.entryByteAfterBind < 0) {
      reasons.push("MISSING_ENTRY_BYTE_AFTER_BIND");
    } else if (obs.entryByteAfterBind === 0xcc || obs.entryByteAfterRun === 0xcc) {
      reasons.push(
        `FORBIDDEN_INT3_BYTE_DETECTED:afterBind=${obs.entryByteAfterBind}:afterRun=${obs.entryByteAfterRun ?? -1}`,
      );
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
    int3Traps: obs.int3Traps,
    nonTrapCalls: obs.nonTrapCalls,
    entryByteBefore: obs.entryByteBefore,
    entryByteAfterBind: obs.entryByteAfterBind,
    entryByteAfterRun: obs.entryByteAfterRun,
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
