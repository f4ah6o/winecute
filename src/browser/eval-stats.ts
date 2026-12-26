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
  coldStartupBreakdown?: ColdStartupBreakdown | null;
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
    | "nontrap_vs_old"
    | "startup_opt_vs_nontrap"
    | "nontrap_opt_vs_wine";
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
  {
    fromCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    toCondition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    effectKind: "startup_opt_vs_nontrap",
    note: "Startup pipeline optimization effect (G -> I, full delivery, parallel win32 fetch + overlapped process.wasm compile + pipelined worker CDP attach)",
  },
  {
    fromCondition: "H_winecute_delivery_plus_win32_mbt_nontrap",
    toCondition: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    effectKind: "startup_opt_vs_nontrap",
    note: "Startup pipeline optimization effect (H -> J, specialized delivery, parallel win32 fetch + overlapped process.wasm compile + pipelined worker CDP attach)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    effectKind: "nontrap_opt_vs_wine",
    note: "Candidate I (kwemu-entry + startupOpt) vs original Wine baseline A (full delivery)",
  },
  {
    fromCondition: "B_winecute_delivery",
    toCondition: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    effectKind: "nontrap_opt_vs_wine",
    note: "Candidate J (kwemu-entry + startupOpt) vs original Wine baseline B (specialized delivery)",
  },
  {
    fromCondition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    toCondition: "J_winecute_delivery_plus_win32_mbt_nontrap_opt",
    effectKind: "delivery",
    note: "Delivery specialization effect under kwemu-entry + startupOpt (I -> J)",
  },
];

export interface NodeClockBreakdown {
  clockDomain: "node_perf_hooks_now";
  chromeSpawnedMs: number;
  devToolsReadyMs: number | null;
  cdpTargetListMs: number | null;
  cdpConnectedMs: number | null;
  cdpSetupDoneMs: number | null;
  navigateSentMs: number | null;
  workerAttachCount: number;
  workerAttachSetupMaxMs: number | null;
  resultObservedMs: number;
  networkSettleWaitMs: number;
  networkSettledMs: number;
}

export interface BrowserClockBreakdown {
  clockDomain: "browser_main_performance_now";
  configFetchMs: number | null;
  manifestFetchAndParseMs: number | null;
  assetsFetchAndVerifyMs: number | null;
  processWasmFetchVerifyMs: number | null;
  processWasmCompileMs: number | null;
  win32CapFetchAndValidateMs: number | null;
  win32WasmFetchVerifyCompileMs: number | null;
  deliveryPrepMs: number | null;
  firstResponseMs: number | null;
  startupToFirstResponseMs: number | null;
  guestDurationMs: number | null;
  totalPageMs: number | null;
  overlaps: {
    win32ParallelWithAssets: boolean;
    win32CapAndWasmParallel: boolean;
    processWasmCompileOverlappedWithAssets: boolean;
    cdpWorkerAttachPipelined: boolean;
  };
}

export interface ColdStartupBreakdown {
  clockSeparationRule: "node_and_browser_clocks_are_never_subtracted_across_domains";
  nodeClock: NodeClockBreakdown;
  browserClock: BrowserClockBreakdown | null;
}

export interface ColdStartupBreakdownSummaryEntry {
  condition: string;
  cacheState: "cold" | "warm";
  eligibleCount: number;
  nodeClockMedians: {
    chromeSpawnedMs: number | null;
    devToolsReadyMs: number | null;
    cdpConnectedMs: number | null;
    cdpSetupDoneMs: number | null;
    navigateSentMs: number | null;
    workerAttachCount: number | null;
    workerAttachSetupMaxMs: number | null;
    resultObservedMs: number | null;
    networkSettleWaitMs: number | null;
  };
  browserClockMedians: {
    configFetchMs: number | null;
    manifestFetchAndParseMs: number | null;
    assetsFetchAndVerifyMs: number | null;
    processWasmFetchVerifyMs: number | null;
    processWasmCompileMs: number | null;
    win32CapFetchAndValidateMs: number | null;
    win32WasmFetchVerifyCompileMs: number | null;
    deliveryPrepMs: number | null;
    firstResponseMs: number | null;
    startupToFirstResponseMs: number | null;
    guestDurationMs: number | null;
    totalPageMs: number | null;
  };
  overlaps: BrowserClockBreakdown["overlaps"] | null;
}

export function summarizeColdStartupBreakdowns(
  trials: ReadonlyArray<{
    condition: string;
    cacheState: "cold" | "warm";
    ok: boolean;
    perfVerdict: "VALID" | "INVALID";
    coldStartupBreakdown?: ColdStartupBreakdown | null;
  }>,
): ColdStartupBreakdownSummaryEntry[] {
  const keys = Array.from(new Set(trials.map((t) => `${t.condition}:${t.cacheState}`)));
  const out: ColdStartupBreakdownSummaryEntry[] = [];
  for (const key of keys) {
    const idx = key.lastIndexOf(":");
    const condition = key.slice(0, idx);
    const cacheState = key.slice(idx + 1) as "cold" | "warm";
    const eligible = trials.filter(
      (t) =>
        `${t.condition}:${t.cacheState}` === key &&
        t.ok &&
        t.perfVerdict === "VALID" &&
        Boolean(t.coldStartupBreakdown),
    );
    const bds = eligible.map((t) => t.coldStartupBreakdown!);
    const firstBrowser = bds.find((b) => b.browserClock !== null)?.browserClock ?? null;
    out.push({
      condition,
      cacheState,
      eligibleCount: eligible.length,
      nodeClockMedians: {
        chromeSpawnedMs: medianNullable(bds.map((b) => b.nodeClock.chromeSpawnedMs)),
        devToolsReadyMs: medianNullable(bds.map((b) => b.nodeClock.devToolsReadyMs)),
        cdpConnectedMs: medianNullable(bds.map((b) => b.nodeClock.cdpConnectedMs)),
        cdpSetupDoneMs: medianNullable(bds.map((b) => b.nodeClock.cdpSetupDoneMs)),
        navigateSentMs: medianNullable(bds.map((b) => b.nodeClock.navigateSentMs)),
        workerAttachCount: medianNullable(bds.map((b) => b.nodeClock.workerAttachCount)),
        workerAttachSetupMaxMs: medianNullable(bds.map((b) => b.nodeClock.workerAttachSetupMaxMs)),
        resultObservedMs: medianNullable(bds.map((b) => b.nodeClock.resultObservedMs)),
        networkSettleWaitMs: medianNullable(bds.map((b) => b.nodeClock.networkSettleWaitMs)),
      },
      browserClockMedians: {
        configFetchMs: medianNullable(bds.map((b) => b.browserClock?.configFetchMs)),
        manifestFetchAndParseMs: medianNullable(bds.map((b) => b.browserClock?.manifestFetchAndParseMs)),
        assetsFetchAndVerifyMs: medianNullable(bds.map((b) => b.browserClock?.assetsFetchAndVerifyMs)),
        processWasmFetchVerifyMs: medianNullable(bds.map((b) => b.browserClock?.processWasmFetchVerifyMs)),
        processWasmCompileMs: medianNullable(bds.map((b) => b.browserClock?.processWasmCompileMs)),
        win32CapFetchAndValidateMs: medianNullable(bds.map((b) => b.browserClock?.win32CapFetchAndValidateMs)),
        win32WasmFetchVerifyCompileMs: medianNullable(bds.map((b) => b.browserClock?.win32WasmFetchVerifyCompileMs)),
        deliveryPrepMs: medianNullable(bds.map((b) => b.browserClock?.deliveryPrepMs)),
        firstResponseMs: medianNullable(bds.map((b) => b.browserClock?.firstResponseMs)),
        startupToFirstResponseMs: medianNullable(bds.map((b) => b.browserClock?.startupToFirstResponseMs)),
        guestDurationMs: medianNullable(bds.map((b) => b.browserClock?.guestDurationMs)),
        totalPageMs: medianNullable(bds.map((b) => b.browserClock?.totalPageMs)),
      },
      overlaps: firstBrowser ? { ...firstBrowser.overlaps } : null,
    });
  }
  return out;
}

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
  sweepPairingCompatibility:
    | "CURRENT_PAIRED_V6"
    | "LEGACY_MEDIAN_DIFF_ESTIMATE"
    | "MISSING_SWEEP_TRIALS_V6"
    | "NOT_PRESENT";
  totalTrials: number;
  eligibleTrialCount: number;
  excludedTrialCount: number;
  hasDuplicateTrialKeys: boolean;
  duplicateTrialKeys: string[];
  allTransferInvariantsOk: boolean;
  transferInvariantFailures: Array<{ trialId: string; breakdown: ExclusiveTransferBreakdown }>;
  summary: Record<string, ConditionSummaryStatsV4>;
  coldStartupBreakdownSummary: ColdStartupBreakdownSummaryEntry[];
  excludedTrials: ExcludedTrialRecord[];
  pairedEffectDecomposition: PairedEffectComparisonEntry[];
  diagnosticsSweepReaggregation: ReaggregatedSweepDiagnostics | null;
}

export interface BalancedSweepSlot {
  executionOrder: number;
  roundIndex: number;
  condition: string;
  iterations: number;
}

function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Generates a deterministic, order-balanced schedule across BOTH N (iterations)
 * and conditions so neither N nor condition is monotonically ascending over time.
 * Uses seeded cyclic rotations combined with alternating reversed order per round
 * rather than purely ascending N loops (which confound N with JIT/thermal drift).
 */
export function buildBalancedSweepSchedule(params: {
  conditions: ReadonlyArray<string>;
  iterations: ReadonlyArray<number>;
  rounds: number;
  rngSeed: number;
}): BalancedSweepSlot[] {
  const { conditions, iterations, rounds, rngSeed } = params;
  if (conditions.length === 0 || iterations.length === 0 || rounds <= 0) {
    return [];
  }
  const rng = mulberry32(rngSeed);
  const baseNOffset = Math.floor(rng() * iterations.length);
  const baseCondOffset = Math.floor(rng() * conditions.length);
  const slots: BalancedSweepSlot[] = [];
  let executionOrder = 0;

  for (let r = 1; r <= rounds; r++) {
    const nShift = (baseNOffset + (r - 1)) % iterations.length;
    const rotatedN: number[] = [];
    for (let i = 0; i < iterations.length; i++) {
      rotatedN.push(iterations[(nShift + i) % iterations.length]!);
    }
    if (r % 2 === 0) {
      rotatedN.reverse();
    }

    for (let nIdx = 0; nIdx < rotatedN.length; nIdx++) {
      const n = rotatedN[nIdx]!;
      const cShift = (baseCondOffset + (r - 1) + nIdx) % conditions.length;
      const rotatedConds: string[] = [];
      for (let j = 0; j < conditions.length; j++) {
        rotatedConds.push(conditions[(cShift + j) % conditions.length]!);
      }
      if ((r + nIdx) % 2 === 1) {
        rotatedConds.reverse();
      }

      for (const cond of rotatedConds) {
        executionOrder++;
        slots.push({
          executionOrder,
          roundIndex: r,
          condition: cond,
          iterations: n,
        });
      }
    }
  }

  return slots;
}

export interface SweepTrialRecord {
  trialId: string;
  executionOrder: number;
  roundIndex: number;
  condition: string;
  executeVariant: string;
  fixtureId: string;
  inputKey: string;
  seed: number;
  iterations: number;
  branch: string;
  cacheState: "cold" | "warm";
  profileDirId: string;
  pulmuConfig: string;
  ok: boolean;
  perfVerdict: "VALID" | "INVALID";
  judgmentReasons: string[];
  perfInvalidReasons: string[];
  deliveryPrepMs: number | null;
  firstResponseMs: number | null;
  guestDurationMs: number | null;
  totalWallClockMs: number;
  fixtureMulDivCalls: number | null;
  expectedMulDivCalls: number;
  expectedGuestMulDivCalls: number;
}

export interface PairedSweepPointStats {
  condition: string;
  executeVariant: string;
  iterations: number;
  expectedMulDivCalls: number;
  expectedGuestMulDivCalls: number;
  trials: number;
  passCount: number;
  validPerfCount: number;
  medianDeliveryPrepMs: number | null;
  medianFirstResponseMs: number | null;
  medianGuestDurationMs: number | null;
  iqrGuestDurationMs: number | null;
  medianTotalWallClockMs: number | null;
  iqrTotalWallClockMs: number | null;
  /** Paired per-round (N - N=0) loop increment stats; negative deltas are NEVER clamped to 0. */
  validPairCount: number;
  rejectedPairCount: number;
  rejectedReasons: string[];
  medianPairedGuestLoopDeltaMs: number | null;
  iqrPairedGuestLoopDeltaMs: number | null;
  medianPairedWallLoopDeltaMs: number | null;
  iqrPairedWallLoopDeltaMs: number | null;
  positiveGuestDeltaCount: number;
  negativeGuestDeltaCount: number;
  zeroGuestDeltaCount: number;
  /** Secondary metric: paired loop increment divided by N (ns/iteration); NOT single-API latency. */
  medianPairedNsPerIteration: number | null;
  iqrPairedNsPerIteration: number | null;
  /** Compatibility aliases populated strictly from paired medians (null when invalid; never clamped). */
  guestLoopOverZeroMs: number | null;
  nsPerCall: number | null;
  subTrialIds: string[];
  subTrialFailures: string[];
}

export interface SameNConditionComparison {
  fromCondition: string;
  toCondition: string;
  iterations: number;
  validPairCount: number;
  rejectedPairCount: number;
  rejectedReasons: string[];
  verdict: "VALID" | "INVALID";
  invalidReasons: string[];
  medianGuestDeltaMs: number | null;
  iqrGuestDeltaMs: number | null;
  guestImprovedCount: number;
  guestWorsenedCount: number;
  guestEqualCount: number;
  medianWallDeltaMs: number | null;
  iqrWallDeltaMs: number | null;
  wallImprovedCount: number;
  wallWorsenedCount: number;
  wallEqualCount: number;
  note: string;
}

export const STANDARD_SWEEP_CONDITION_PAIRS: ReadonlyArray<{
  fromCondition: string;
  toCondition: string;
  note: string;
}> = [
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "C_upstream_execute_plus_win32_mbt",
    note: "Same-N paired delta: INT3 JS trampoline (C) vs Wine baseline (A)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "E_upstream_execute_plus_win32_mbt_direct",
    note: "Same-N paired delta: INT3 direct Wasm (E) vs Wine baseline (A)",
  },
  {
    fromCondition: "A_upstream_execute_standard",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    note: "Same-N paired delta: kwemu-entry Wasm (G) vs Wine baseline (A)",
  },
  {
    fromCondition: "C_upstream_execute_plus_win32_mbt",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    note: "Same-N paired delta: kwemu-entry Wasm (G) vs INT3 JS trampoline (C)",
  },
  {
    fromCondition: "E_upstream_execute_plus_win32_mbt_direct",
    toCondition: "G_upstream_execute_plus_win32_mbt_nontrap",
    note: "Same-N paired delta: kwemu-entry Wasm (G) vs INT3 direct Wasm (E)",
  },
];

function isFiniteNum(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

/**
 * Pairs each (condition, roundIndex, N) trial against the exact same-round, same-condition N=0 trial.
 * Rejects missing, duplicate, non-finite, failed, or metadata-mismatched pairs.
 * Never clamps negative deltas to 0.
 */
export function computePairedSweepStats(
  sweepTrials: ReadonlyArray<SweepTrialRecord>,
  conditions: ReadonlyArray<string>,
  iterationsList: ReadonlyArray<number>,
): PairedSweepPointStats[] {
  const results: PairedSweepPointStats[] = [];

  for (const cond of conditions) {
    const condTrials = sweepTrials.filter((t) => t.condition === cond);
    const byNAndRound = new Map<string, SweepTrialRecord[]>();
    const allRounds = new Set<number>();

    for (const t of condTrials) {
      const key = `${t.iterations}:${t.roundIndex}`;
      const list = byNAndRound.get(key) ?? [];
      list.push(t);
      byNAndRound.set(key, list);
      allRounds.add(t.roundIndex);
    }
    const sortedRounds = Array.from(allRounds).sort((a, b) => a - b);

    for (const n of iterationsList) {
      const subTrials = condTrials
        .filter((t) => t.iterations === n)
        .sort((a, b) => a.roundIndex - b.roundIndex || a.executionOrder - b.executionOrder);
      const passed = subTrials.filter((t) => t.ok);
      const validPerf = subTrials.filter((t) => t.ok && t.perfVerdict === "VALID");
      const subTrialFailures = subTrials
        .filter((t) => !t.ok || t.perfVerdict !== "VALID")
        .map((t) => `${t.trialId}:${[...t.judgmentReasons, ...t.perfInvalidReasons].join(",")}`);

      const guestDeltas: number[] = [];
      const wallDeltas: number[] = [];
      const nsPerIterDeltas: number[] = [];
      const rejectedReasons: string[] = [];

      for (const r of sortedRounds) {
        const baseList = byNAndRound.get(`0:${r}`) ?? [];
        const curList = byNAndRound.get(`${n}:${r}`) ?? [];
        if (baseList.length === 0 || curList.length === 0) {
          rejectedReasons.push(
            baseList.length === 0
              ? `MISSING_N0_ROUND:${cond}:round=${r}`
              : `MISSING_N_ROUND:${cond}:N=${n}:round=${r}`,
          );
          continue;
        }
        if (baseList.length > 1 || curList.length > 1) {
          rejectedReasons.push(
            `DUPLICATE_SWEEP_ROUND:${cond}:N=${n}:round=${r}:base=${baseList.length}:cur=${curList.length}`,
          );
          continue;
        }
        const b = baseList[0]!;
        const c = curList[0]!;
        if (b.fixtureId !== c.fixtureId) {
          rejectedReasons.push(`FIXTURE_MISMATCH:${cond}:N=${n}:round=${r}:${b.fixtureId}!=${c.fixtureId}`);
          continue;
        }
        if (b.seed !== c.seed || b.branch !== c.branch) {
          rejectedReasons.push(`INPUT_MISMATCH:${cond}:N=${n}:round=${r}:${b.inputKey}!=${c.inputKey}`);
          continue;
        }
        if (b.cacheState !== c.cacheState || b.profileDirId !== c.profileDirId || b.pulmuConfig !== c.pulmuConfig) {
          rejectedReasons.push(`ENV_MISMATCH:${cond}:N=${n}:round=${r}`);
          continue;
        }
        if (!b.ok || b.perfVerdict !== "VALID" || !c.ok || c.perfVerdict !== "VALID") {
          rejectedReasons.push(`INVALID_TRIAL_IN_PAIR:${cond}:N=${n}:round=${r}`);
          continue;
        }
        if (
          !isFiniteNum(b.guestDurationMs) ||
          !isFiniteNum(c.guestDurationMs) ||
          !isFiniteNum(b.totalWallClockMs) ||
          !isFiniteNum(c.totalWallClockMs)
        ) {
          rejectedReasons.push(`NON_FINITE_METRIC:${cond}:N=${n}:round=${r}`);
          continue;
        }

        const gDelta = c.guestDurationMs - b.guestDurationMs;
        const wDelta = c.totalWallClockMs - b.totalWallClockMs;
        guestDeltas.push(gDelta);
        wallDeltas.push(wDelta);
        if (n > 0) {
          nsPerIterDeltas.push((gDelta * 1_000_000) / n);
        }
      }

      const medGuestDelta = medianNullable(guestDeltas);
      const medNsPerIter = n > 0 ? medianNullable(nsPerIterDeltas) : null;
      const sample = subTrials[0];

      results.push({
        condition: cond,
        executeVariant: sample?.executeVariant ?? "unknown",
        iterations: n,
        expectedMulDivCalls: sample?.expectedMulDivCalls ?? 0,
        expectedGuestMulDivCalls: sample?.expectedGuestMulDivCalls ?? n + 10,
        trials: subTrials.length,
        passCount: passed.length,
        validPerfCount: validPerf.length,
        medianDeliveryPrepMs: medianNullable(validPerf.map((t) => t.deliveryPrepMs)),
        medianFirstResponseMs: medianNullable(validPerf.map((t) => t.firstResponseMs)),
        medianGuestDurationMs: medianNullable(validPerf.map((t) => t.guestDurationMs)),
        iqrGuestDurationMs: iqrNullable(validPerf.map((t) => t.guestDurationMs)),
        medianTotalWallClockMs: medianNullable(validPerf.map((t) => t.totalWallClockMs)),
        iqrTotalWallClockMs: iqrNullable(validPerf.map((t) => t.totalWallClockMs)),
        validPairCount: guestDeltas.length,
        rejectedPairCount: rejectedReasons.length,
        rejectedReasons,
        medianPairedGuestLoopDeltaMs: medGuestDelta,
        iqrPairedGuestLoopDeltaMs: iqrNullable(guestDeltas),
        medianPairedWallLoopDeltaMs: medianNullable(wallDeltas),
        iqrPairedWallLoopDeltaMs: iqrNullable(wallDeltas),
        positiveGuestDeltaCount: guestDeltas.filter((d) => d > 0).length,
        negativeGuestDeltaCount: guestDeltas.filter((d) => d < 0).length,
        zeroGuestDeltaCount: guestDeltas.filter((d) => d === 0).length,
        medianPairedNsPerIteration: medNsPerIter,
        iqrPairedNsPerIteration: n > 0 ? iqrNullable(nsPerIterDeltas) : null,
        guestLoopOverZeroMs: medGuestDelta,
        nsPerCall: medNsPerIter,
        subTrialIds: subTrials.map((t) => t.trialId),
        subTrialFailures,
      });
    }
  }

  return results;
}

/**
 * Primary N-sweep evaluation: same-N paired comparison of guestDurationMs and totalWallClockMs
 * across conditions matched by exact roundIndex, fixtureId, inputKey, cacheState, and pulmuConfig.
 */
export function computeSameNConditionComparisons(
  sweepTrials: ReadonlyArray<SweepTrialRecord>,
  iterationsList: ReadonlyArray<number>,
  pairs: ReadonlyArray<{ fromCondition: string; toCondition: string; note: string }> = STANDARD_SWEEP_CONDITION_PAIRS,
  minRequiredPairs = 5,
): SameNConditionComparison[] {
  const results: SameNConditionComparison[] = [];
  const presentConditions = new Set(sweepTrials.map((t) => t.condition));

  for (const spec of pairs) {
    if (!presentConditions.has(spec.fromCondition) || !presentConditions.has(spec.toCondition)) {
      continue;
    }
    for (const n of iterationsList) {
      const fromTrials = sweepTrials.filter((t) => t.condition === spec.fromCondition && t.iterations === n);
      const toTrials = sweepTrials.filter((t) => t.condition === spec.toCondition && t.iterations === n);
      const fromByRound = new Map<number, SweepTrialRecord[]>();
      const toByRound = new Map<number, SweepTrialRecord[]>();
      const allRounds = new Set<number>();

      for (const t of fromTrials) {
        const list = fromByRound.get(t.roundIndex) ?? [];
        list.push(t);
        fromByRound.set(t.roundIndex, list);
        allRounds.add(t.roundIndex);
      }
      for (const t of toTrials) {
        const list = toByRound.get(t.roundIndex) ?? [];
        list.push(t);
        toByRound.set(t.roundIndex, list);
        allRounds.add(t.roundIndex);
      }

      const guestDeltas: number[] = [];
      const wallDeltas: number[] = [];
      const rejectedReasons: string[] = [];
      const invalidReasons: string[] = [];

      for (const r of Array.from(allRounds).sort((a, b) => a - b)) {
        const fList = fromByRound.get(r) ?? [];
        const tList = toByRound.get(r) ?? [];
        if (fList.length > 1 || tList.length > 1) {
          const msg = `DUPLICATE_SAME_N_ROUND:N=${n}:round=${r}:from=${fList.length}:to=${tList.length}`;
          rejectedReasons.push(msg);
          invalidReasons.push(msg);
          continue;
        }
        const f = fList[0];
        const t = tList[0];
        if (!f || !t) {
          const msg = `MISSING_PAIR_MEMBER:N=${n}:round=${r}`;
          rejectedReasons.push(msg);
          invalidReasons.push(msg);
          continue;
        }
        if (f.fixtureId !== t.fixtureId || f.inputKey !== t.inputKey) {
          const msg = `FIXTURE_OR_INPUT_MISMATCH:N=${n}:round=${r}:${f.fixtureId}/${f.inputKey}!=${t.fixtureId}/${t.inputKey}`;
          rejectedReasons.push(msg);
          invalidReasons.push(msg);
          continue;
        }
        if (f.cacheState !== t.cacheState || f.pulmuConfig !== t.pulmuConfig) {
          const msg = `ENV_MISMATCH:N=${n}:round=${r}`;
          rejectedReasons.push(msg);
          invalidReasons.push(msg);
          continue;
        }
        if (!f.ok || f.perfVerdict !== "VALID" || !t.ok || t.perfVerdict !== "VALID") {
          const msg = `INVALID_TRIAL:N=${n}:round=${r}`;
          rejectedReasons.push(msg);
          invalidReasons.push(msg);
          continue;
        }
        if (
          !isFiniteNum(f.guestDurationMs) ||
          !isFiniteNum(t.guestDurationMs) ||
          !isFiniteNum(f.totalWallClockMs) ||
          !isFiniteNum(t.totalWallClockMs)
        ) {
          const msg = `NON_FINITE_METRIC:N=${n}:round=${r}`;
          rejectedReasons.push(msg);
          invalidReasons.push(msg);
          continue;
        }
        guestDeltas.push(t.guestDurationMs - f.guestDurationMs);
        wallDeltas.push(t.totalWallClockMs - f.totalWallClockMs);
      }

      if (guestDeltas.length < minRequiredPairs) {
        invalidReasons.push(
          `INSUFFICIENT_SAME_N_PAIRS:N=${n}:actual=${guestDeltas.length}:required=${minRequiredPairs}`,
        );
      }
      const sufficient = invalidReasons.length === 0;

      results.push({
        fromCondition: spec.fromCondition,
        toCondition: spec.toCondition,
        iterations: n,
        validPairCount: guestDeltas.length,
        rejectedPairCount: rejectedReasons.length,
        rejectedReasons,
        verdict: sufficient ? "VALID" : "INVALID",
        invalidReasons,
        medianGuestDeltaMs: guestDeltas.length > 0 ? medianNullable(guestDeltas) : null,
        iqrGuestDeltaMs: guestDeltas.length > 0 ? iqrNullable(guestDeltas) : null,
        guestImprovedCount: guestDeltas.filter((d) => d < 0).length,
        guestWorsenedCount: guestDeltas.filter((d) => d > 0).length,
        guestEqualCount: guestDeltas.filter((d) => d === 0).length,
        medianWallDeltaMs: wallDeltas.length > 0 ? medianNullable(wallDeltas) : null,
        iqrWallDeltaMs: wallDeltas.length > 0 ? iqrNullable(wallDeltas) : null,
        wallImprovedCount: wallDeltas.filter((d) => d < 0).length,
        wallWorsenedCount: wallDeltas.filter((d) => d > 0).length,
        wallEqualCount: wallDeltas.filter((d) => d === 0).length,
        note: spec.note,
      });
    }
  }

  return results;
}

export interface ReaggregatedSweepDiagnostics {
  mode: "CURRENT_PAIRED_V6" | "LEGACY_MEDIAN_DIFF_ESTIMATE" | "MISSING_SWEEP_TRIALS_V6";
  note: string;
  pairedSweepPoints: PairedSweepPointStats[] | null;
  sameNConditionComparisons: SameNConditionComparison[] | null;
  legacyUnpairedEstimatePoints: Array<{
    condition: string;
    iterations: number;
    medianGuestDurationMs: number | null;
    legacyUnpairedGuestLoopOverZeroMs: number | null;
    legacyUnpairedNsPerCall: number | null;
  }> | null;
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
    diagnostics?: {
      sweepTrials?: SweepTrialRecord[];
      sweepMetadata?: {
        conditions?: string[];
        iterations?: number[];
      };
      iterationSweep?: Array<{
        condition: string;
        iterations: number;
        medianGuestDurationMs: number | null;
        guestLoopOverZeroMs: number | null;
        nsPerCall: number | null;
      }>;
    };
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
  const coldStartupBreakdownSummary = summarizeColdStartupBreakdowns(obj.trials);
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

  let sweepPairingCompatibility: ReaggregatedEvalReport["sweepPairingCompatibility"] = "NOT_PRESENT";
  let diagnosticsSweepReaggregation: ReaggregatedSweepDiagnostics | null = null;
  if (obj.diagnostics && Array.isArray(obj.diagnostics.sweepTrials) && obj.diagnostics.sweepTrials.length > 0) {
    sweepPairingCompatibility = "CURRENT_PAIRED_V6";
    const conds =
      obj.diagnostics.sweepMetadata?.conditions ??
      Array.from(new Set(obj.diagnostics.sweepTrials.map((t) => t.condition)));
    const iters =
      obj.diagnostics.sweepMetadata?.iterations ??
      Array.from(new Set(obj.diagnostics.sweepTrials.map((t) => t.iterations))).sort((a, b) => a - b);
    diagnosticsSweepReaggregation = {
      mode: "CURRENT_PAIRED_V6",
      note: "Re-computed paired per-round N-vs-N0 deltas and same-N cross-condition deltas from persisted sweepTrials",
      pairedSweepPoints: computePairedSweepStats(obj.diagnostics.sweepTrials, conds, iters),
      sameNConditionComparisons: computeSameNConditionComparisons(
        obj.diagnostics.sweepTrials,
        iters,
        STANDARD_SWEEP_CONDITION_PAIRS,
        minPairs,
      ),
      legacyUnpairedEstimatePoints: null,
    };
  } else if (obj.diagnostics && Array.isArray(obj.diagnostics.iterationSweep) && obj.diagnostics.iterationSweep.length > 0) {
    if (sourceSchemaVersion !== null && sourceSchemaVersion >= 6) {
      sweepPairingCompatibility = "MISSING_SWEEP_TRIALS_V6";
      diagnosticsSweepReaggregation = {
        mode: "MISSING_SWEEP_TRIALS_V6",
        note: "schemaVersion >= 6 report is missing required diagnostics.sweepTrials; refusing to treat as legacy or fabricate paired deltas",
        pairedSweepPoints: null,
        sameNConditionComparisons: null,
        legacyUnpairedEstimatePoints: null,
      };
    } else {
      sweepPairingCompatibility = "LEGACY_MEDIAN_DIFF_ESTIMATE";
      diagnosticsSweepReaggregation = {
        mode: "LEGACY_MEDIAN_DIFF_ESTIMATE",
        note: "Legacy report (schemaVersion <= 5) lacks per-round sweepTrials; retained only as unpaired median(N) - median(0) estimate without fabricating paired deltas",
        pairedSweepPoints: null,
        sameNConditionComparisons: null,
        legacyUnpairedEstimatePoints: obj.diagnostics.iterationSweep.map((pt) => ({
          condition: pt.condition,
          iterations: pt.iterations,
          medianGuestDurationMs: pt.medianGuestDurationMs,
          legacyUnpairedGuestLoopOverZeroMs: pt.guestLoopOverZeroMs,
          legacyUnpairedNsPerCall: pt.nsPerCall,
        })),
      };
    }
  } else if (obj.diagnostics && sourceSchemaVersion !== null && sourceSchemaVersion >= 6) {
    sweepPairingCompatibility = "MISSING_SWEEP_TRIALS_V6";
    diagnosticsSweepReaggregation = {
      mode: "MISSING_SWEEP_TRIALS_V6",
      note: "schemaVersion >= 6 report includes diagnostics without sweepTrials; missing-evidence condition flagged",
      pairedSweepPoints: null,
      sameNConditionComparisons: null,
      legacyUnpairedEstimatePoints: null,
    };
  }

  return {
    reaggregatedAt: new Date().toISOString(),
    sourceSchemaVersion,
    sourceTimestamp: typeof obj.timestamp === "string" ? obj.timestamp : null,
    legacyObservationCompatibility,
    sweepPairingCompatibility,
    totalTrials: obj.trials.length,
    eligibleTrialCount: obj.trials.length - excludedTrials.length,
    excludedTrialCount: excludedTrials.length,
    hasDuplicateTrialKeys: duplicateTrialKeys.length > 0,
    duplicateTrialKeys,
    allTransferInvariantsOk: transferInvariantFailures.length === 0,
    transferInvariantFailures,
    summary,
    coldStartupBreakdownSummary,
    excludedTrials,
    pairedEffectDecomposition,
    diagnosticsSweepReaggregation,
  };
}
