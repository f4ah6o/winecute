export type TransferCategory = "control" | "asyncPulmu" | "otherAssets";

export interface TransferRecordLike {
  url: string;
  status: number;
  plannedBodyBytes: number;
  finishedBodyBytes: number;
  completed: boolean;
  aborted: boolean;
  acceptedAtEpochMs?: number;
  finishedAtEpochMs?: number | null;
}

export interface ExclusiveTransferBreakdown {
  completedRequests: number;
  completedBodyBytes: number;
  controlCompletedBytes: number;
  asyncPulmuCompletedBytes: number;
  otherAssetsCompletedBytes: number;
  non200CompletedBytes: number;
  abortedBodyBytes: number;
  inFlightPlannedBytes: number;
  duplicateCompletedUrlCount: number;
  classificationInvariantOk: boolean;
  transferLogPresent?: boolean;
  transferLogIssue?: string | null;
}

export function normalizeTransferPathname(urlOrPath: string): string {
  try {
    const parsed = new URL(urlOrPath, "http://127.0.0.1");
    return decodeURIComponent(parsed.pathname);
  } catch {
    const qIdx = urlOrPath.indexOf("?");
    return qIdx >= 0 ? urlOrPath.slice(0, qIdx) : urlOrPath;
  }
}

export function classifyTransferUrl(urlOrPath: string): TransferCategory {
  const pathname = normalizeTransferPathname(urlOrPath);
  if (pathname === "/run-config.json") {
    return "control";
  }
  if (/^\/assets\/pulmu-.*\.bin$/i.test(pathname)) {
    return "asyncPulmu";
  }
  return "otherAssets";
}

/**
 * Classifies every completed HTTP 200 response into mutually exclusive buckets:
 *   completedBodyBytes === controlCompletedBytes + asyncPulmuCompletedBytes + otherAssetsCompletedBytes
 * Non-200 completed responses, aborted responses, and still-in-flight planned responses are tracked separately.
 */
export function computeExclusiveTransferBreakdown(
  records: ReadonlyArray<TransferRecordLike>,
  cutoffEpochMs?: number | null,
): ExclusiveTransferBreakdown {
  let completedRequests = 0;
  let completedBodyBytes = 0;
  let controlCompletedBytes = 0;
  let asyncPulmuCompletedBytes = 0;
  let otherAssetsCompletedBytes = 0;
  let non200CompletedBytes = 0;
  let abortedBodyBytes = 0;
  let inFlightPlannedBytes = 0;
  const seenCompletedPaths = new Set<string>();
  let duplicateCompletedUrlCount = 0;

  for (const r of records) {
    const withinWindow =
      cutoffEpochMs === undefined
        ? true
        : cutoffEpochMs !== null &&
          typeof r.finishedAtEpochMs === "number" &&
          r.finishedAtEpochMs <= cutoffEpochMs;

    if (r.completed && withinWindow) {
      if (r.status === 200) {
        const bytes = Number.isFinite(r.finishedBodyBytes) ? r.finishedBodyBytes : 0;
        completedRequests++;
        completedBodyBytes += bytes;
        const cat = classifyTransferUrl(r.url);
        if (cat === "control") {
          controlCompletedBytes += bytes;
        } else if (cat === "asyncPulmu") {
          asyncPulmuCompletedBytes += bytes;
        } else {
          otherAssetsCompletedBytes += bytes;
        }
        const norm = normalizeTransferPathname(r.url);
        if (seenCompletedPaths.has(norm)) {
          duplicateCompletedUrlCount++;
        } else {
          seenCompletedPaths.add(norm);
        }
      } else {
        const bytes = Number.isFinite(r.finishedBodyBytes) ? r.finishedBodyBytes : 0;
        non200CompletedBytes += bytes;
      }
    } else if (cutoffEpochMs === undefined) {
      if (r.status === 200) {
        if (r.aborted) {
          abortedBodyBytes += Number.isFinite(r.plannedBodyBytes) ? r.plannedBodyBytes : 0;
        } else if (!r.completed) {
          inFlightPlannedBytes += Number.isFinite(r.plannedBodyBytes) ? r.plannedBodyBytes : 0;
        }
      }
    }
  }

  const classificationInvariantOk =
    completedBodyBytes ===
    controlCompletedBytes + asyncPulmuCompletedBytes + otherAssetsCompletedBytes;

  return {
    completedRequests,
    completedBodyBytes,
    controlCompletedBytes,
    asyncPulmuCompletedBytes,
    otherAssetsCompletedBytes,
    non200CompletedBytes,
    abortedBodyBytes,
    inFlightPlannedBytes,
    duplicateCompletedUrlCount,
    classificationInvariantOk,
  };
}

export function quantile(sorted: ReadonlyArray<number>, p: number): number {
  if (sorted.length === 0) return Number.NaN;
  if (sorted.length === 1) return sorted[0]!;
  const idx = (sorted.length - 1) * p;
  const lo = Math.floor(idx);
  const hi = Math.ceil(idx);
  const frac = idx - lo;
  return sorted[lo]! * (1 - frac) + sorted[hi]! * frac;
}

export function finiteNumbers(values: ReadonlyArray<number | null | undefined>): number[] {
  return values.filter((v): v is number => typeof v === "number" && Number.isFinite(v));
}

export function medianNullable(values: ReadonlyArray<number | null | undefined>): number | null {
  const nums = finiteNumbers(values);
  if (nums.length === 0) return null;
  nums.sort((a, b) => a - b);
  return quantile(nums, 0.5);
}

export function iqrNullable(values: ReadonlyArray<number | null | undefined>): number | null {
  const nums = finiteNumbers(values);
  if (nums.length === 0) return null;
  if (nums.length === 1) return 0;
  nums.sort((a, b) => a - b);
  return quantile(nums, 0.75) - quantile(nums, 0.25);
}

export interface TrialStatsInput {
  trialId: string;
  condition: string;
  executeVariant: string;
  cacheState: "cold" | "warm";
  branch?: string;
  inputKey?: string;
  iterations?: number;
  trialIndex: number;
  ok: boolean;
  judgmentReasons?: string[];
  perfVerdict: "VALID" | "INVALID";
  perfInvalidReasons?: string[];
  checksum: string | null;
  fixtureMulDivCalls: number | null;
  internalMulDivCalls: number | null;
  deliveryPrepMs: number | null;
  firstResponseMs: number | null;
  guestDurationMs: number | null;
  totalWallClockMs: number;
  networkSettledMs: number;
  serverTransfer: {
    requests?: number;
    finishedBodyBytes: number;
    variableControlBytes: number;
    fixedAssetFinishedBytes: number;
    completedBodyBytes?: number;
    controlCompletedBytes?: number;
    asyncPulmuCompletedBytes?: number;
    otherAssetsCompletedBytes?: number;
    classificationInvariantOk?: boolean;
    filesServed?: string[];
    records: ReadonlyArray<TransferRecordLike>;
  };
  transferWindows?: {
    afterNetworkSettle?: {
      asyncPulmuBytes?: number;
    };
  };
  browserTransfer: {
    encodedBytesWithHeaders: number;
    cachedRequests: number;
  };
}

export interface ExcludedTrialRecord {
  trialId: string;
  condition: string;
  cacheState: "cold" | "warm";
  trialIndex: number;
  ok: boolean;
  perfVerdict: "VALID" | "INVALID";
  reasons: string[];
}

export interface ConditionSummaryStatsV4 {
  executeVariant: string;
  count: number;
  passCount: number;
  failCount: number;
  validPerfCount: number;
  invalidPerfCount: number;
  comparisonEligibleCount: number;
  allTransferInvariantsOk: boolean;
  medianServerBodyBytes: number | null;
  iqrServerBodyBytes: number | null;
  medianCompletedBodyBytes: number | null;
  iqrCompletedBodyBytes: number | null;
  medianControlCompletedBytes: number | null;
  medianAsyncPulmuBytes: number | null;
  iqrAsyncPulmuBytes: number | null;
  medianOtherAssetsCompletedBytes: number | null;
  iqrOtherAssetsCompletedBytes: number | null;
  /** Legacy alias for backward compatibility; equals median(completedBodyBytes - controlCompletedBytes) on eligible trials. */
  medianFixedAssetFinishedBytes: number | null;
  medianBrowserEncodedBytes: number | null;
  medianCachedRequests: number | null;
  medianDeliveryPrepMs: number | null;
  iqrDeliveryPrepMs: number | null;
  medianFirstResponseMs: number | null;
  iqrFirstResponseMs: number | null;
  medianGuestDurationMs: number | null;
  iqrGuestDurationMs: number | null;
  medianTotalWallClockMs: number | null;
  iqrTotalWallClockMs: number | null;
  medianNetworkSettledMs: number | null;
  medianFixtureMulDivCalls: number | null;
  medianInternalMulDivCalls: number | null;
  checksums: string[];
}

export interface EffectPairSpec {
  fromCondition: string;
  toCondition: string;
  effectKind:
    | "delivery"
    | "replacement"
    | "combined"
    | "patch_overhead_control"
    | "fastpath_vs_old"
    | "fastpath_vs_wine"
    | "nontrap_vs_wine"
    | "nontrap_vs_int3"
    | "nontrap_vs_old";
  note: string;
}

export interface UrlByteDiffEntry {
  normalizedPath: string;
  category: TransferCategory;
  fromMedianBytes: number;
  toMedianBytes: number;
  deltaBytes: number;
}

export interface PairedMetricDelta {
  denominator: string;
  validPairCount: number;
  excludedPairCount: number;
  totalEligiblePairs: number;
  verdict: "VALID" | "INVALID";
  invalidReason: string | null;
  medianDelta: number | null;
  iqrDelta: number | null;
}

export const REQUIRED_COMPARISON_METRICS = [
  "total_completed_bytes",
  "other_assets_excl_pulmu_bytes",
  "async_pulmu_bytes",
  "control_bytes",
  "guest_duration_ms",
  "wall_clock_ms",
  "first_response_ms",
] as const;

export interface PairedEffectComparisonEntry {
  fromCondition: string;
  toCondition: string;
  cacheState: "cold" | "warm";
  effectKind: EffectPairSpec["effectKind"];
  minRequiredPairs: number;
  requiredMetrics: ReadonlyArray<string>;
  totalTrialCountFrom: number;
  totalTrialCountTo: number;
  validPairCount: number;
  droppedPairCount: number;
  droppedRounds: Array<{ trialIndex: number; reason: string }>;
  comparisonVerdict: "VALID" | "INVALID";
  invalidReasons: string[];
  pairedTotalCompletedBytes: PairedMetricDelta;
  pairedOtherAssetsExclPulmuBytes: PairedMetricDelta;
  pairedAsyncPulmuBytes: PairedMetricDelta;
  pairedControlBytes: PairedMetricDelta;
  pairedGuestDurationMs: PairedMetricDelta;
  pairedWallClockMs: PairedMetricDelta;
  pairedFirstResponseMs: PairedMetricDelta;
  pairedDeliveryPrepMs: PairedMetricDelta;
  /** Legacy scalar fields populated from paired medians (null when no valid pairs; never coerced to 0). */
  serverFinishedByteDelta: number | null;
  fixedAssetByteDelta: number | null;
  variableControlByteDelta: number | null;
  asyncPulmuByteDelta: number | null;
  guestDurationMsDelta: number | null;
  wallClockMsDelta: number | null;
  urlsOnlyInFrom: string[];
  urlsOnlyInTo: string[];
  urlByteDiffs: UrlByteDiffEntry[];
  note: string;
}

export const STANDARD_EFFECT_PAIRS: ReadonlyArray<EffectPairSpec> = [
  {
    fromCondition: "A0_unmodified_execute_control",
    toCondition: "A_upstream_execute_standard",
    effectKind: "patch_overhead_control",
    note: "Unmodified disjukr/execute vs patched-with-hook-disabled baseline",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "B_winecute_delivery",
    effectKind: "delivery",
    note: "Delivery specialization effect (replacement OFF)",
  },
  {
    fromCondition: "C_upstream_execute_plus_win32_mbt",
    toCondition: "D_winecute_delivery_plus_win32_mbt",
    effectKind: "delivery",
    note: "Delivery specialization effect (replacement ON, JS trampoline)",
  },
  {
    fromCondition: "E_upstream_execute_plus_win32_mbt_direct",
    toCondition: "F_winecute_delivery_plus_win32_mbt_direct",
    effectKind: "delivery",
    note: "Delivery specialization effect (direct fastpath ON)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "C_upstream_execute_plus_win32_mbt",
    effectKind: "replacement",
    note: "Win32 MulDiv Wasm replacement effect (standard delivery)",
  },
  {
    fromCondition: "B_winecute_delivery",
    toCondition: "D_winecute_delivery_plus_win32_mbt",
    effectKind: "replacement",
    note: "Win32 MulDiv Wasm replacement effect (specialized delivery)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "E_upstream_execute_plus_win32_mbt_direct",
    effectKind: "fastpath_vs_wine",
    note: "Direct Wasm-to-Wasm fastpath vs original Wine MulDiv (standard delivery)",
  },
  {
    fromCondition: "B_winecute_delivery",
    toCondition: "F_winecute_delivery_plus_win32_mbt_direct",
    effectKind: "fastpath_vs_wine",
    note: "Direct Wasm-to-Wasm fastpath vs original Wine MulDiv (specialized delivery)",
  },
  {
    fromCondition: "C_upstream_execute_plus_win32_mbt",
    toCondition: "E_upstream_execute_plus_win32_mbt_direct",
    effectKind: "fastpath_vs_old",
    note: "Direct Wasm-to-Wasm fastpath vs JS trampoline (standard delivery)",
  },
  {
    fromCondition: "D_winecute_delivery_plus_win32_mbt",
    toCondition: "F_winecute_delivery_plus_win32_mbt_direct",
    effectKind: "fastpath_vs_old",
    note: "Direct Wasm-to-Wasm fastpath vs JS trampoline (specialized delivery)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "D_winecute_delivery_plus_win32_mbt",
    effectKind: "combined",
    note: "Combined delivery + replacement effect (NOT delivery-only)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "F_winecute_delivery_plus_win32_mbt_direct",
    effectKind: "combined",
    note: "Combined delivery + direct fastpath effect vs A",
  },
  {
    fromCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    toCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    effectKind: "delivery",
    note: "Delivery specialization effect (kwemu-entry dispatch ON)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_wine",
    note: "kwemu-entry Wasm dispatch vs original Wine MulDiv (standard delivery)",
  },
  {
    fromCondition: "B_winecute_delivery",
    toCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_wine",
    note: "kwemu-entry Wasm dispatch vs original Wine MulDiv (specialized delivery)",
  },
  {
    fromCondition: "E_upstream_execute_plus_win32_mbt_direct",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_int3",
    note: "Total difference between kwemu-entry dispatch (G) and INT3-direct-Wasm (E) under standard delivery (includes dispatch path, JIT/tiering, and INT3 trap differences; does not isolate INT3 alone)",
  },
  {
    fromCondition: "F_winecute_delivery_plus_win32_mbt_direct",
    toCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_int3",
    note: "Total difference between kwemu-entry dispatch (H) and INT3-direct-Wasm (F) under specialized delivery (includes dispatch path, JIT/tiering, and INT3 trap differences; does not isolate INT3 alone)",
  },
  {
    fromCondition: "C_upstream_execute_plus_win32_mbt",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    effectKind: "nontrap_vs_old",
    note: "kwemu-entry dispatch vs INT3 JS trampoline (standard delivery)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    effectKind: "combined",
    note: "Combined delivery + kwemu-entry dispatch effect vs A",
  },
];

export function isTrialComparisonEligible(trial: TrialStatsInput): boolean {
  return trial.ok === true && trial.perfVerdict === "VALID";
}

export function getTrialTransferBreakdown(trial: TrialStatsInput): ExclusiveTransferBreakdown {
  if (!trial.serverTransfer || typeof trial.serverTransfer !== "object") {
    return {
      completedRequests: 0,
      completedBodyBytes: Number.NaN,
      controlCompletedBytes: Number.NaN,
      asyncPulmuCompletedBytes: Number.NaN,
      otherAssetsCompletedBytes: Number.NaN,
      non200CompletedBytes: 0,
      abortedBodyBytes: 0,
      inFlightPlannedBytes: 0,
      duplicateCompletedUrlCount: 0,
      classificationInvariantOk: false,
      transferLogPresent: false,
      transferLogIssue: "MISSING_SERVER_TRANSFER_OBJECT",
    };
  }
  const records = trial.serverTransfer.records;
  if (Array.isArray(records) && records.length > 0) {
    const bd = computeExclusiveTransferBreakdown(records);
    return {
      ...bd,
      transferLogPresent: true,
      transferLogIssue: null,
    };
  }

  // Empty or absent records: distinguish real warm 0-byte browser-cache hit from missing delivery log
  const hasExplicitCompleted =
    typeof trial.serverTransfer.completedBodyBytes === "number" &&
    Number.isFinite(trial.serverTransfer.completedBodyBytes);
  const hasExplicitFinished =
    typeof trial.serverTransfer.finishedBodyBytes === "number" &&
    Number.isFinite(trial.serverTransfer.finishedBodyBytes);
  const cachedReqCount =
    trial.browserTransfer &&
    typeof trial.browserTransfer.cachedRequests === "number" &&
    Number.isFinite(trial.browserTransfer.cachedRequests)
      ? trial.browserTransfer.cachedRequests
      : 0;

  if (!Array.isArray(records)) {
    if (!hasExplicitCompleted && !hasExplicitFinished) {
      return {
        completedRequests: 0,
        completedBodyBytes: Number.NaN,
        controlCompletedBytes: Number.NaN,
        asyncPulmuCompletedBytes: Number.NaN,
        otherAssetsCompletedBytes: Number.NaN,
        non200CompletedBytes: 0,
        abortedBodyBytes: 0,
        inFlightPlannedBytes: 0,
        duplicateCompletedUrlCount: 0,
        classificationInvariantOk: false,
        transferLogPresent: false,
        transferLogIssue: "MISSING_TRANSFER_RECORDS_AND_TOTALS",
      };
    }
  } else if (records.length === 0) {
    const reportedBytes = hasExplicitCompleted
      ? trial.serverTransfer.completedBodyBytes!
      : hasExplicitFinished
        ? trial.serverTransfer.finishedBodyBytes
        : Number.NaN;
    // A real warm 0-byte run MUST have browser cache hits (cachedRequests > 0) and 0 server bytes.
    // A cold run with 0 records and 0 bytes (or warm with 0 records, 0 bytes, and 0 cachedRequests) is a missing delivery log!
    const isRealWarmZeroByte =
      trial.cacheState === "warm" &&
      cachedReqCount > 0 &&
      Number.isFinite(reportedBytes) &&
      reportedBytes === 0;
    if (!isRealWarmZeroByte && (!Number.isFinite(reportedBytes) || reportedBytes === 0)) {
      return {
        completedRequests: 0,
        completedBodyBytes: Number.NaN,
        controlCompletedBytes: Number.NaN,
        asyncPulmuCompletedBytes: Number.NaN,
        otherAssetsCompletedBytes: Number.NaN,
        non200CompletedBytes: 0,
        abortedBodyBytes: 0,
        inFlightPlannedBytes: 0,
        duplicateCompletedUrlCount: 0,
        classificationInvariantOk: false,
        transferLogPresent: false,
        transferLogIssue:
          trial.cacheState === "cold"
            ? "MISSING_DELIVERY_LOG_COLD_ZERO_RECORDS"
            : "MISSING_DELIVERY_LOG_WARM_ZERO_CACHE_AND_RECORDS",
      };
    }
  }

  const completed = hasExplicitCompleted
    ? trial.serverTransfer.completedBodyBytes!
    : hasExplicitFinished
      ? trial.serverTransfer.finishedBodyBytes
      : Number.NaN;
  const control =
    typeof trial.serverTransfer.controlCompletedBytes === "number" &&
    Number.isFinite(trial.serverTransfer.controlCompletedBytes)
      ? trial.serverTransfer.controlCompletedBytes
      : typeof trial.serverTransfer.variableControlBytes === "number" &&
          Number.isFinite(trial.serverTransfer.variableControlBytes)
        ? trial.serverTransfer.variableControlBytes
        : 0;
  const asyncPulmu =
    typeof trial.serverTransfer.asyncPulmuCompletedBytes === "number" &&
    Number.isFinite(trial.serverTransfer.asyncPulmuCompletedBytes)
      ? trial.serverTransfer.asyncPulmuCompletedBytes
      : typeof trial.transferWindows?.afterNetworkSettle?.asyncPulmuBytes === "number" &&
          Number.isFinite(trial.transferWindows.afterNetworkSettle.asyncPulmuBytes)
        ? trial.transferWindows.afterNetworkSettle.asyncPulmuBytes
        : 0;
  const otherAssets =
    typeof trial.serverTransfer.otherAssetsCompletedBytes === "number" &&
    Number.isFinite(trial.serverTransfer.otherAssetsCompletedBytes)
      ? trial.serverTransfer.otherAssetsCompletedBytes
      : Number.isFinite(completed)
        ? completed - control - asyncPulmu
        : Number.NaN;
  return {
    completedRequests: 0,
    completedBodyBytes: completed,
    controlCompletedBytes: control,
    asyncPulmuCompletedBytes: asyncPulmu,
    otherAssetsCompletedBytes: otherAssets,
    non200CompletedBytes: 0,
    abortedBodyBytes: 0,
    inFlightPlannedBytes: 0,
    duplicateCompletedUrlCount: 0,
    classificationInvariantOk:
      Number.isFinite(completed) &&
      Number.isFinite(otherAssets) &&
      completed === control + asyncPulmu + otherAssets,
    transferLogPresent: Number.isFinite(completed),
    transferLogIssue: Number.isFinite(completed) ? null : "NON_FINITE_TRANSFER_TOTAL",
  };
}

export function summarizeConditionGroups(trials: ReadonlyArray<TrialStatsInput>): {
  summary: Record<string, ConditionSummaryStatsV4>;
  excludedTrials: ExcludedTrialRecord[];
} {
  const summary: Record<string, ConditionSummaryStatsV4> = {};
  const excludedTrials: ExcludedTrialRecord[] = [];
  const keys = Array.from(new Set(trials.map((t) => `${t.condition}:${t.cacheState}`)));

  for (const t of trials) {
    if (!isTrialComparisonEligible(t)) {
      const reasons = [
        ...(t.ok ? [] : t.judgmentReasons ?? ["TRIAL_NOT_OK"]),
        ...(t.perfVerdict === "VALID" ? [] : t.perfInvalidReasons ?? ["PERF_INVALID"]),
      ];
      excludedTrials.push({
        trialId: t.trialId,
        condition: t.condition,
        cacheState: t.cacheState,
        trialIndex: t.trialIndex,
        ok: t.ok,
        perfVerdict: t.perfVerdict,
        reasons: Array.from(new Set(reasons)),
      });
    }
  }

  for (const key of keys) {
    const group = trials.filter((t) => `${t.condition}:${t.cacheState}` === key);
    const passed = group.filter((t) => t.ok);
    const validPerf = group.filter((t) => t.perfVerdict === "VALID");
    const eligible = group.filter(isTrialComparisonEligible);
    const breakdowns = eligible.map(getTrialTransferBreakdown);

    const completedBytes = breakdowns.map((b) => b.completedBodyBytes);
    const controlBytes = breakdowns.map((b) => b.controlCompletedBytes);
    const asyncPulmuBytes = breakdowns.map((b) => b.asyncPulmuCompletedBytes);
    const otherAssetsBytes = breakdowns.map((b) => b.otherAssetsCompletedBytes);
    const legacyFixedBytes = breakdowns.map((b) => b.completedBodyBytes - b.controlCompletedBytes);

    summary[key] = {
      executeVariant: group[0]!.executeVariant,
      count: group.length,
      passCount: passed.length,
      failCount: group.length - passed.length,
      validPerfCount: validPerf.length,
      invalidPerfCount: group.length - validPerf.length,
      comparisonEligibleCount: eligible.length,
      allTransferInvariantsOk: breakdowns.every((b) => b.classificationInvariantOk),
      medianServerBodyBytes: medianNullable(completedBytes),
      iqrServerBodyBytes: iqrNullable(completedBytes),
      medianCompletedBodyBytes: medianNullable(completedBytes),
      iqrCompletedBodyBytes: iqrNullable(completedBytes),
      medianControlCompletedBytes: medianNullable(controlBytes),
      medianAsyncPulmuBytes: medianNullable(asyncPulmuBytes),
      iqrAsyncPulmuBytes: iqrNullable(asyncPulmuBytes),
      medianOtherAssetsCompletedBytes: medianNullable(otherAssetsBytes),
      iqrOtherAssetsCompletedBytes: iqrNullable(otherAssetsBytes),
      medianFixedAssetFinishedBytes: medianNullable(legacyFixedBytes),
      medianBrowserEncodedBytes: medianNullable(
        eligible.map((t) => t.browserTransfer.encodedBytesWithHeaders),
      ),
      medianCachedRequests: medianNullable(
        eligible.map((t) => t.browserTransfer.cachedRequests),
      ),
      medianDeliveryPrepMs: medianNullable(eligible.map((t) => t.deliveryPrepMs)),
      iqrDeliveryPrepMs: iqrNullable(eligible.map((t) => t.deliveryPrepMs)),
      medianFirstResponseMs: medianNullable(eligible.map((t) => t.firstResponseMs)),
      iqrFirstResponseMs: iqrNullable(eligible.map((t) => t.firstResponseMs)),
      medianGuestDurationMs: medianNullable(eligible.map((t) => t.guestDurationMs)),
      iqrGuestDurationMs: iqrNullable(eligible.map((t) => t.guestDurationMs)),
      medianTotalWallClockMs: medianNullable(eligible.map((t) => t.totalWallClockMs)),
      iqrTotalWallClockMs: iqrNullable(eligible.map((t) => t.totalWallClockMs)),
      medianNetworkSettledMs: medianNullable(eligible.map((t) => t.networkSettledMs)),
      medianFixtureMulDivCalls: medianNullable(eligible.map((t) => t.fixtureMulDivCalls)),
      medianInternalMulDivCalls: medianNullable(eligible.map((t) => t.internalMulDivCalls)),
      checksums: Array.from(
        new Set(passed.map((t) => t.checksum).filter((v): v is string => Boolean(v))),
      ),
    };
  }

  return { summary, excludedTrials };
}

function perUrlCompletedBytes(trial: TrialStatsInput): Map<string, number> {
  const map = new Map<string, number>();
  for (const r of trial.serverTransfer.records) {
    if (r.status === 200 && r.completed && Number.isFinite(r.finishedBodyBytes)) {
      const norm = normalizeTransferPathname(r.url);
      map.set(norm, (map.get(norm) ?? 0) + r.finishedBodyBytes);
    }
  }
  return map;
}

export function computePairedEffectDecomposition(
  trials: ReadonlyArray<TrialStatsInput>,
  pairs: ReadonlyArray<EffectPairSpec> = STANDARD_EFFECT_PAIRS,
  minRequiredPairs = 5,
): PairedEffectComparisonEntry[] {
  const results: PairedEffectComparisonEntry[] = [];
  const presentConditions = new Set(trials.map((t) => t.condition));

  for (const cacheState of ["cold", "warm"] as const) {
    for (const spec of pairs) {
      if (!presentConditions.has(spec.fromCondition) || !presentConditions.has(spec.toCondition)) {
        continue;
      }
      const fromGroup = trials.filter(
        (t) => t.condition === spec.fromCondition && t.cacheState === cacheState,
      );
      const toGroup = trials.filter(
        (t) => t.condition === spec.toCondition && t.cacheState === cacheState,
      );
      if (fromGroup.length === 0 && toGroup.length === 0) {
        continue;
      }

      const fromByRound = new Map<number, TrialStatsInput[]>();
      const toByRound = new Map<number, TrialStatsInput[]>();
      const allRounds = new Set<number>();
      const seenBranches = new Set<string>();
      const seenInputs = new Set<string>();
      for (const t of fromGroup) {
        const list = fromByRound.get(t.trialIndex) ?? [];
        list.push(t);
        fromByRound.set(t.trialIndex, list);
        allRounds.add(t.trialIndex);
        if (t.branch) seenBranches.add(t.branch);
        if (t.inputKey) seenInputs.add(t.inputKey);
      }
      for (const t of toGroup) {
        const list = toByRound.get(t.trialIndex) ?? [];
        list.push(t);
        toByRound.set(t.trialIndex, list);
        allRounds.add(t.trialIndex);
        if (t.branch) seenBranches.add(t.branch);
        if (t.inputKey) seenInputs.add(t.inputKey);
      }

      const validPairs: Array<{ round: number; from: TrialStatsInput; to: TrialStatsInput }> = [];
      const droppedRounds: Array<{ trialIndex: number; reason: string }> = [];
      const invalidReasons: string[] = [];

      if (seenBranches.size > 1) {
        invalidReasons.push(`MIXED_BRANCHES_IN_PAIR:${Array.from(seenBranches).sort().join(",")}`);
      }
      if (seenInputs.size > 1) {
        invalidReasons.push(`MIXED_INPUTS_IN_PAIR:${Array.from(seenInputs).sort().join(",")}`);
      }

      for (const round of Array.from(allRounds).sort((a, b) => a - b)) {
        const fList = fromByRound.get(round) ?? [];
        const tList = toByRound.get(round) ?? [];
        if (fList.length > 1 || tList.length > 1) {
          const dupParts: string[] = [];
          if (fList.length > 1) {
            dupParts.push(`DUPLICATE_FROM_ROUND:${spec.fromCondition}:round=${round}:count=${fList.length}`);
          }
          if (tList.length > 1) {
            dupParts.push(`DUPLICATE_TO_ROUND:${spec.toCondition}:round=${round}:count=${tList.length}`);
          }
          const dupMsg = dupParts.join("; ");
          droppedRounds.push({ trialIndex: round, reason: dupMsg });
          invalidReasons.push(dupMsg);
          continue;
        }
        const f = fList[0];
        const t = tList[0];
        if (!f || !t) {
          droppedRounds.push({
            trialIndex: round,
            reason: !f ? `MISSING_FROM:${spec.fromCondition}` : `MISSING_TO:${spec.toCondition}`,
          });
          continue;
        }
        if ((f.branch ?? "a") !== (t.branch ?? "a")) {
          const msg = `BRANCH_MISMATCH_ROUND:${round}:from=${f.branch ?? "a"}:to=${t.branch ?? "a"}`;
          droppedRounds.push({ trialIndex: round, reason: msg });
          invalidReasons.push(msg);
          continue;
        }
        if ((f.inputKey ?? "") !== (t.inputKey ?? "")) {
          const msg = `INPUT_MISMATCH_ROUND:${round}:from=${f.inputKey ?? ""}:to=${t.inputKey ?? ""}`;
          droppedRounds.push({ trialIndex: round, reason: msg });
          invalidReasons.push(msg);
          continue;
        }
        if (
          typeof f.iterations === "number" &&
          typeof t.iterations === "number" &&
          f.iterations !== t.iterations
        ) {
          const msg = `ITERATIONS_MISMATCH_ROUND:${round}:from=${f.iterations}:to=${t.iterations}`;
          droppedRounds.push({ trialIndex: round, reason: msg });
          invalidReasons.push(msg);
          continue;
        }
        if (!isTrialComparisonEligible(f) || !isTrialComparisonEligible(t)) {
          const parts: string[] = [];
          if (!isTrialComparisonEligible(f)) {
            parts.push(
              `FROM_INVALID(${f.ok ? f.perfVerdict : "NOT_OK"}:${(f.perfInvalidReasons ?? f.judgmentReasons ?? []).join(",")})`,
            );
          }
          if (!isTrialComparisonEligible(t)) {
            parts.push(
              `TO_INVALID(${t.ok ? t.perfVerdict : "NOT_OK"}:${(t.perfInvalidReasons ?? t.judgmentReasons ?? []).join(",")})`,
            );
          }
          droppedRounds.push({ trialIndex: round, reason: parts.join("; ") });
          continue;
        }
        validPairs.push({ round, from: f, to: t });
      }

      const pairedMetric = (
        denominator: string,
        extract: (t: TrialStatsInput) => number | null | undefined,
      ): PairedMetricDelta => {
        const deltas: number[] = [];
        for (const p of validPairs) {
          const a = extract(p.from);
          const b = extract(p.to);
          if (typeof a === "number" && Number.isFinite(a) && typeof b === "number" && Number.isFinite(b)) {
            deltas.push(b - a);
          }
        }
        const excludedPairCount = validPairs.length - deltas.length;
        const sufficient = deltas.length >= minRequiredPairs;
        return {
          denominator,
          validPairCount: deltas.length,
          excludedPairCount,
          totalEligiblePairs: validPairs.length,
          verdict: sufficient ? "VALID" : "INVALID",
          invalidReason: sufficient
            ? null
            : `INSUFFICIENT_METRIC_PAIRS:${denominator}:actual=${deltas.length}:required=${minRequiredPairs}`,
          medianDelta: sufficient ? medianNullable(deltas) : null,
          iqrDelta: sufficient ? iqrNullable(deltas) : null,
        };
      };

      const pairedTotalCompletedBytes = pairedMetric("total_completed_bytes", (t) => {
        const b = getTrialTransferBreakdown(t);
        return b.transferLogPresent && b.classificationInvariantOk ? b.completedBodyBytes : null;
      });
      const pairedOtherAssetsExclPulmuBytes = pairedMetric("other_assets_excl_pulmu_bytes", (t) => {
        const b = getTrialTransferBreakdown(t);
        return b.transferLogPresent && b.classificationInvariantOk ? b.otherAssetsCompletedBytes : null;
      });
      const pairedAsyncPulmuBytes = pairedMetric("async_pulmu_bytes", (t) => {
        const b = getTrialTransferBreakdown(t);
        return b.transferLogPresent && b.classificationInvariantOk ? b.asyncPulmuCompletedBytes : null;
      });
      const pairedControlBytes = pairedMetric("control_bytes", (t) => {
        const b = getTrialTransferBreakdown(t);
        return b.transferLogPresent && b.classificationInvariantOk ? b.controlCompletedBytes : null;
      });
      const pairedGuestDurationMs = pairedMetric("guest_duration_ms", (t) => t.guestDurationMs);
      const pairedWallClockMs = pairedMetric("wall_clock_ms", (t) => t.totalWallClockMs);
      const pairedFirstResponseMs = pairedMetric("first_response_ms", (t) => t.firstResponseMs);
      const pairedDeliveryPrepMs = pairedMetric("delivery_prep_ms", (t) => t.deliveryPrepMs);

      if (validPairs.length < minRequiredPairs) {
        invalidReasons.push(
          `INSUFFICIENT_VALID_PAIRS:actual=${validPairs.length}:required=${minRequiredPairs}`,
        );
      }
      const requiredMetricResults: PairedMetricDelta[] = [
        pairedTotalCompletedBytes,
        pairedOtherAssetsExclPulmuBytes,
        pairedAsyncPulmuBytes,
        pairedControlBytes,
        pairedGuestDurationMs,
        pairedWallClockMs,
        pairedFirstResponseMs,
      ];
      for (const m of requiredMetricResults) {
        if (m.verdict !== "VALID" && m.invalidReason) {
          invalidReasons.push(m.invalidReason);
        }
      }

      // Compute URL-level diffs across valid pairs
      const fromUrlMaps = validPairs.map((p) => perUrlCompletedBytes(p.from));
      const toUrlMaps = validPairs.map((p) => perUrlCompletedBytes(p.to));
      const allUrls = new Set<string>();
      const fromUrlPresence = new Set<string>();
      const toUrlPresence = new Set<string>();
      for (const m of fromUrlMaps) {
        for (const u of m.keys()) {
          allUrls.add(u);
          fromUrlPresence.add(u);
        }
      }
      for (const m of toUrlMaps) {
        for (const u of m.keys()) {
          allUrls.add(u);
          toUrlPresence.add(u);
        }
      }

      const urlByteDiffs: UrlByteDiffEntry[] = [];
      for (const normPath of Array.from(allUrls).sort()) {
        const fromVals = fromUrlMaps.map((m) => m.get(normPath) ?? 0);
        const toVals = toUrlMaps.map((m) => m.get(normPath) ?? 0);
        const fMed = medianNullable(fromVals) ?? 0;
        const tMed = medianNullable(toVals) ?? 0;
        const delta = tMed - fMed;
        if (delta !== 0) {
          urlByteDiffs.push({
            normalizedPath: normPath,
            category: classifyTransferUrl(normPath),
            fromMedianBytes: fMed,
            toMedianBytes: tMed,
            deltaBytes: delta,
          });
        }
      }

      const legacyFixedDelta = pairedMetric(
        "legacy_fixed_asset_finished_bytes",
        (t) => {
          const b = getTrialTransferBreakdown(t);
          return b.transferLogPresent && b.classificationInvariantOk
            ? b.completedBodyBytes - b.controlCompletedBytes
            : null;
        },
      );

      results.push({
        fromCondition: spec.fromCondition,
        toCondition: spec.toCondition,
        cacheState,
        effectKind: spec.effectKind,
        minRequiredPairs,
        requiredMetrics: [...REQUIRED_COMPARISON_METRICS],
        totalTrialCountFrom: fromGroup.length,
        totalTrialCountTo: toGroup.length,
        validPairCount: validPairs.length,
        droppedPairCount: droppedRounds.length,
        droppedRounds,
        comparisonVerdict: invalidReasons.length === 0 ? "VALID" : "INVALID",
        invalidReasons,
        pairedTotalCompletedBytes,
        pairedOtherAssetsExclPulmuBytes,
        pairedAsyncPulmuBytes,
        pairedControlBytes,
        pairedGuestDurationMs,
        pairedWallClockMs,
        pairedFirstResponseMs,
        pairedDeliveryPrepMs,
        serverFinishedByteDelta: pairedTotalCompletedBytes.medianDelta,
        fixedAssetByteDelta: legacyFixedDelta.medianDelta,
        variableControlByteDelta: pairedControlBytes.medianDelta,
        asyncPulmuByteDelta: pairedAsyncPulmuBytes.medianDelta,
        guestDurationMsDelta: pairedGuestDurationMs.medianDelta,
        wallClockMsDelta: pairedWallClockMs.medianDelta,
        urlsOnlyInFrom: Array.from(fromUrlPresence)
          .filter((u) => !toUrlPresence.has(u))
          .sort(),
        urlsOnlyInTo: Array.from(toUrlPresence)
          .filter((u) => !fromUrlPresence.has(u))
          .sort(),
        urlByteDiffs,
        note: spec.note,
      });
    }
  }

  return results;
}

export interface ReaggregatedEvalReport {
  reaggregatedAt: string;
  sourceSchemaVersion: number | null;
  sourceTimestamp: string | null;
  legacyObservationCompatibility: "CURRENT" | "LEGACY_UNOBSERVED_NONTRAP";
  totalTrials: number;
  eligibleTrialCount: number;
  excludedTrialCount: number;
  hasDuplicateTrialKeys: boolean;
  duplicateTrialKeys: string[];
  allTransferInvariantsOk: boolean;
  transferInvariantFailures: Array<{ trialId: string; breakdown: ExclusiveTransferBreakdown }>;
  summary: Record<string, ConditionSummaryStatsV4>;
  excludedTrials: ExcludedTrialRecord[];
  pairedEffectDecomposition: PairedEffectComparisonEntry[];
}

export function reaggregateEvalReport(
  rawReport: unknown,
  options?: { minRequiredPairs?: number },
): ReaggregatedEvalReport {
  if (!rawReport || typeof rawReport !== "object") {
    throw new Error("Invalid report JSON: expected object");
  }
  const obj = rawReport as {
    schemaVersion?: number;
    timestamp?: string;
    trials?: TrialStatsInput[];
  };
  if (!Array.isArray(obj.trials)) {
    throw new Error("Invalid report JSON: missing trials array");
  }

  const seenKeys = new Map<string, number>();
  const duplicateTrialKeys: string[] = [];
  const transferInvariantFailures: Array<{ trialId: string; breakdown: ExclusiveTransferBreakdown }> = [];
  for (const t of obj.trials) {
    const key = `${t.condition}:${t.cacheState}:${t.branch ?? "a"}:${t.inputKey ?? ""}:${t.trialIndex}`;
    const count = (seenKeys.get(key) ?? 0) + 1;
    seenKeys.set(key, count);
    if (count === 2) {
      duplicateTrialKeys.push(key);
    }
    const b = getTrialTransferBreakdown(t);
    if (!b.classificationInvariantOk || b.transferLogPresent === false) {
      transferInvariantFailures.push({ trialId: t.trialId, breakdown: b });
    }
  }

  const { summary, excludedTrials } = summarizeConditionGroups(obj.trials);
  const minPairs = options?.minRequiredPairs ?? 5;
  const pairedEffectDecomposition = computePairedEffectDecomposition(
    obj.trials,
    STANDARD_EFFECT_PAIRS,
    minPairs,
  );

  const sourceSchemaVersion = typeof obj.schemaVersion === "number" ? obj.schemaVersion : null;
  const legacyObservationCompatibility =
    sourceSchemaVersion !== null && sourceSchemaVersion >= 5
      ? "CURRENT"
      : "LEGACY_UNOBSERVED_NONTRAP";

  return {
    reaggregatedAt: new Date().toISOString(),
    sourceSchemaVersion,
    sourceTimestamp: typeof obj.timestamp === "string" ? obj.timestamp : null,
    legacyObservationCompatibility,
    totalTrials: obj.trials.length,
    eligibleTrialCount: obj.trials.length - excludedTrials.length,
    excludedTrialCount: excludedTrials.length,
    hasDuplicateTrialKeys: duplicateTrialKeys.length > 0,
    duplicateTrialKeys,
    allTransferInvariantsOk: transferInvariantFailures.length === 0,
    transferInvariantFailures,
    summary,
    excludedTrials,
    pairedEffectDecomposition,
  };
}
