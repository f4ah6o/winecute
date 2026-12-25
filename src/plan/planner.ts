import { createHash } from "node:crypto";
import type { Pe32PlusInfo } from "../pe/parser.ts";
import type { RuntimeInventory } from "../inventory/inventory.ts";
import type { TraceEvent } from "../trace/tracer.ts";
import { normalizeDllName, resolveDllInInventory } from "../resolver/dll-resolver.ts";

export type LoadPhase = "eager" | "deferred" | "excluded";
export type PlanProfile = "online" | "offline";

export interface PlannedFile {
  relativePath: string;
  size: number;
  sha256: string;
  reason: string;
  dependents: string[];
  loadPhase: LoadPhase;
}

export interface UnresolvedItem {
  dll: string;
  kind:
    | "static_import"
    | "delay_import"
    | "dynamic_load"
    | "forwarded_export"
    | "transitive_dep"
    | "ambiguous";
  reason: string;
  candidates: string[];
}

export interface CapabilityUsage {
  contractVersion: number | null;
  win32MbtCommit: string | null;
  wasmSha256: string | null;
  enabledCapabilities: string[];
}

export interface DeliveryPlanV1 {
  schemaVersion: 1;
  profile: PlanProfile;
  targetPeSha256: string;
  inventorySha256: string;
  runtimeRevision: string;
  capabilities: CapabilityUsage;
  optionalProbes: string[];
  files: PlannedFile[];
  unresolved: UnresolvedItem[];
  summary: {
    eagerCount: number;
    eagerBytes: number;
    deferredCount: number;
    deferredBytes: number;
    excludedCount: number;
    excludedBytes: number;
    totalRuntimeBytes: number;
  };
}

export class PlanGenerationError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`[${code}] ${message}`);
    this.name = "PlanGenerationError";
    this.code = code;
  }
}

export interface PlanOptions {
  profile: PlanProfile;
  targetPeSha256: string;
  runtimeRevision: string;
  excludeUnobservedOptional?: boolean;
  capabilities?: CapabilityUsage;
  traceMode?: "dynamic" | "static_only";
  /**
   * Explicitly declared branch-only or dynamically loaded DLLs that MUST be
   * present in offline plans (e.g. probe_helper.dll or branch_b.dll).
   */
  requiredDynamicDlls?: string[];
  /**
   * Optional DLL -> dependent DLLs map (transitive imports and forwarded export targets).
   */
  dllDependencies?: Record<string, string[]>;
}

export function generatePlanV1(
  pe: Pe32PlusInfo,
  inventory: RuntimeInventory,
  traceEvents: TraceEvent[],
  options: PlanOptions,
): DeliveryPlanV1 {
  if (options.traceMode === "static_only") {
    throw new PlanGenerationError(
      "STATIC_ONLY_TRACE_FORBIDDEN_FOR_DYNAMIC_PLAN",
      "A static-only trace cannot be passed to `winecute plan` as dynamically observed data",
    );
  }

  if (options.profile === "offline" && options.excludeUnobservedOptional) {
    throw new PlanGenerationError(
      "OFFLINE_UNOBSERVED_EXCLUSION_FORBIDDEN",
      "Offline profile forbids excluding unobserved files solely because they were not hit in training",
    );
  }

  const eagerPaths = new Map<string, { reason: string; dependents: Set<string> }>();
  const deferredPaths = new Map<string, { reason: string; dependents: Set<string> }>();
  const unresolved: UnresolvedItem[] = [];
  const optionalProbes = new Set<string>();

  const markEager = (relPath: string, reason: string, dependent: string): void => {
    const existing = eagerPaths.get(relPath);
    if (existing) {
      existing.dependents.add(dependent);
      return;
    }
    eagerPaths.set(relPath, { reason, dependents: new Set([dependent]) });
    deferredPaths.delete(relPath);
  };

  const markDeferred = (relPath: string, reason: string, dependent: string): void => {
    if (eagerPaths.has(relPath)) {
      eagerPaths.get(relPath)!.dependents.add(dependent);
      return;
    }
    const existing = deferredPaths.get(relPath);
    if (existing) {
      existing.dependents.add(dependent);
      return;
    }
    deferredPaths.set(relPath, { reason, dependents: new Set([dependent]) });
  };

  // Queue of normalized DLL names whose transitive dependencies must be expanded
  const depQueue: Array<{ dll: string; eager: boolean; origin: string }> = [];
  const expandedDeps = new Set<string>();

  const enqueueDeps = (dllName: string, eager: boolean, origin: string): void => {
    const norm = normalizeDllName(dllName);
    const key = `${norm}:${eager ? "E" : "D"}`;
    if (expandedDeps.has(key)) return;
    expandedDeps.add(key);
    depQueue.push({ dll: norm, eager, origin });
  };

  // 1. Always keep non-strippable boot-essential, Wasm, registry, and archive files eager
  for (const entry of inventory.files) {
    if (!entry.individuallyStrippable) {
      markEager(entry.relativePath, `runtime_${entry.category}`, "runtime-boot");
    }
  }

  // 2. Standard static imports are synchronous at process load -> eager
  for (const imp of pe.imports) {
    const res = resolveDllInInventory(imp.dll, inventory.files);
    if (res.inventoryPath) {
      markEager(res.inventoryPath, `static_import:${res.reason}`, "target-pe");
      enqueueDeps(res.canonicalName, true, "target-pe");
    } else if (res.source === "ambiguous") {
      unresolved.push({
        dll: imp.dll,
        kind: "ambiguous",
        reason: res.reason,
        candidates: res.candidates,
      });
    } else {
      unresolved.push({
        dll: imp.dll,
        kind: "static_import",
        reason: res.reason,
        candidates: [],
      });
    }
  }

  // 3. Delay imports -> deferred in online profile, eager in offline profile
  for (const imp of pe.delayImports) {
    const res = resolveDllInInventory(imp.dll, inventory.files);
    if (res.inventoryPath) {
      if (options.profile === "offline") {
        markEager(res.inventoryPath, `delay_import_offline:${res.reason}`, "target-pe");
        enqueueDeps(res.canonicalName, true, "delay-import");
      } else {
        markDeferred(res.inventoryPath, `delay_import:${res.reason}`, "target-pe");
        enqueueDeps(res.canonicalName, false, "delay-import");
      }
    } else {
      unresolved.push({
        dll: imp.dll,
        kind: res.source === "ambiguous" ? "ambiguous" : "delay_import",
        reason: res.reason,
        candidates: res.candidates,
      });
    }
  }

  // 4. Export forwarder targets declared on the PE itself
  for (const exp of pe.exports) {
    if (!exp.forwarder) continue;
    const dot = exp.forwarder.lastIndexOf(".");
    if (dot <= 0) continue;
    const fwdDll = normalizeDllName(exp.forwarder.slice(0, dot));
    const res = resolveDllInInventory(fwdDll, inventory.files);
    if (res.inventoryPath) {
      markEager(res.inventoryPath, `forwarded_export:${res.reason}`, `export:${exp.name ?? exp.ordinal}`);
      enqueueDeps(res.canonicalName, true, `export:${exp.name ?? exp.ordinal}`);
    } else {
      unresolved.push({
        dll: fwdDll,
        kind: res.source === "ambiguous" ? "ambiguous" : "forwarded_export",
        reason: res.reason,
        candidates: res.candidates,
      });
    }
  }

  // 5. Explicitly declared required dynamic / branch-only DLLs
  for (const reqDll of options.requiredDynamicDlls ?? []) {
    const res = resolveDllInInventory(reqDll, inventory.files);
    if (res.inventoryPath) {
      markEager(res.inventoryPath, `required_dynamic:${res.reason}`, "required-dynamic");
      enqueueDeps(res.canonicalName, true, "required-dynamic");
    } else {
      unresolved.push({
        dll: reqDll,
        kind: res.source === "ambiguous" ? "ambiguous" : "dynamic_load",
        reason: res.reason,
        candidates: res.candidates,
      });
    }
  }

  // 6. Observed loads, dynamic loads, and optional existence-probe misses from trace
  for (const ev of traceEvents) {
    if (ev.kind === "missing_load") {
      // Existence-probe DLLs (e.g. optional feature checks) are recorded separately and
      // never treated as missing required dependencies.
      optionalProbes.add(normalizeDllName(ev.dll));
      continue;
    }
    if (ev.kind === "actual_load" || ev.kind === "dynamic_load") {
      const res = resolveDllInInventory(ev.dll, inventory.files);
      if (res.inventoryPath) {
        if (ev.synchronous || options.profile === "offline") {
          markEager(res.inventoryPath, `traced_${ev.kind}_sync:${res.reason}`, "runtime-trace");
          enqueueDeps(res.canonicalName, true, "runtime-trace");
        } else {
          markDeferred(res.inventoryPath, `traced_${ev.kind}:${res.reason}`, "runtime-trace");
          enqueueDeps(res.canonicalName, false, "runtime-trace");
        }
      } else if (ev.kind === "dynamic_load") {
        unresolved.push({
          dll: ev.dll,
          kind: res.source === "ambiguous" ? "ambiguous" : "dynamic_load",
          reason: res.reason,
          candidates: res.candidates,
        });
      }
    }
  }

  // 7. Expand transitive DLL -> DLL dependencies and forwarders (BFS)
  const normalizedDepMap = new Map<string, string[]>();
  for (const [k, deps] of Object.entries(options.dllDependencies ?? {})) {
    normalizedDepMap.set(
      normalizeDllName(k),
      deps.map((d) => normalizeDllName(d)),
    );
  }
  while (depQueue.length > 0) {
    const cur = depQueue.shift()!;
    const children = normalizedDepMap.get(cur.dll) ?? [];
    for (const childDll of children) {
      const res = resolveDllInInventory(childDll, inventory.files);
      if (res.inventoryPath) {
        if (cur.eager || options.profile === "offline") {
          markEager(res.inventoryPath, `transitive_dep_of_${cur.dll}:${res.reason}`, cur.dll);
          enqueueDeps(res.canonicalName, true, cur.dll);
        } else {
          markDeferred(res.inventoryPath, `transitive_dep_of_${cur.dll}:${res.reason}`, cur.dll);
          enqueueDeps(res.canonicalName, false, cur.dll);
        }
      } else {
        unresolved.push({
          dll: childDll,
          kind: res.source === "ambiguous" ? "ambiguous" : "transitive_dep",
          reason: `transitive_of_${cur.dll}:${res.reason}`,
          candidates: res.candidates,
        });
      }
    }
  }

  // Offline profile must fail if ANY required static, delay, dynamic, forwarded,
  // transitive, or ambiguous dependency cannot be supplied.
  if (options.profile === "offline" && unresolved.length > 0) {
    throw new PlanGenerationError(
      "OFFLINE_UNRESOLVED_REQUIRED",
      `Offline plan failed: ${unresolved.length} required/ambiguous dependencies unresolved (${unresolved.map((b) => `${b.dll}[${b.kind}]`).join(", ")})`,
    );
  }

  // 8. Assign remaining inventory files conservatively:
  //    - Offline profile conservatively keeps all uncertain/unobserved files eager
  //      so branch-only DLLs not hit in training are never dropped.
  //    - Online profile keeps unobserved files deferred by default, excluding only
  //      when `excludeUnobservedOptional` is explicitly requested.
  const files: PlannedFile[] = [];
  let eagerCount = 0;
  let eagerBytes = 0;
  let deferredCount = 0;
  let deferredBytes = 0;
  let excludedCount = 0;
  let excludedBytes = 0;

  for (const entry of inventory.files) {
    let loadPhase: LoadPhase;
    let reason: string;
    let dependents: string[];

    const eagerInfo = eagerPaths.get(entry.relativePath);
    const deferredInfo = deferredPaths.get(entry.relativePath);

    if (eagerInfo) {
      loadPhase = "eager";
      reason = eagerInfo.reason;
      dependents = Array.from(eagerInfo.dependents).sort();
    } else if (deferredInfo) {
      loadPhase = options.profile === "offline" ? "eager" : "deferred";
      reason = deferredInfo.reason;
      dependents = Array.from(deferredInfo.dependents).sort();
    } else if (options.profile === "offline") {
      loadPhase = "eager";
      reason = "offline_conservative_keep_unobserved";
      dependents = [];
    } else if (options.excludeUnobservedOptional && entry.individuallyStrippable) {
      loadPhase = "excluded";
      reason = "unobserved_optional_excluded_explicitly";
      dependents = [];
    } else {
      loadPhase = "deferred";
      reason = "conservative_keep_unobserved";
      dependents = [];
    }

    if (loadPhase === "eager") {
      eagerCount++;
      eagerBytes += entry.size;
    } else if (loadPhase === "deferred") {
      deferredCount++;
      deferredBytes += entry.size;
    } else {
      excludedCount++;
      excludedBytes += entry.size;
    }

    files.push({
      relativePath: entry.relativePath,
      size: entry.size,
      sha256: entry.sha256,
      reason,
      dependents,
      loadPhase,
    });
  }

  files.sort((a, b) => (a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0));
  unresolved.sort((a, b) => (a.dll < b.dll ? -1 : a.dll > b.dll ? 1 : 0));

  return {
    schemaVersion: 1,
    profile: options.profile,
    targetPeSha256: options.targetPeSha256,
    inventorySha256: inventory.runtimeRootHash,
    runtimeRevision: options.runtimeRevision,
    capabilities: options.capabilities ?? {
      contractVersion: null,
      win32MbtCommit: null,
      wasmSha256: null,
      enabledCapabilities: [],
    },
    optionalProbes: Array.from(optionalProbes).sort(),
    files,
    unresolved,
    summary: {
      eagerCount,
      eagerBytes,
      deferredCount,
      deferredBytes,
      excludedCount,
      excludedBytes,
      totalRuntimeBytes: inventory.totalBytes,
    },
  };
}

export function serializeCanonicalJson(value: unknown): string {
  return JSON.stringify(value, null, 2) + "\n";
}

export function hashCanonicalJson(value: unknown): string {
  return createHash("sha256").update(serializeCanonicalJson(value), "utf8").digest("hex");
}
