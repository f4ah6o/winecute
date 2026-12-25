import { createHash } from "node:crypto";
import type { Pe32PlusInfo } from "../pe/parser.ts";
import type { RuntimeInventory } from "../inventory/inventory.ts";
import type { TraceEvent } from "../trace/tracer.ts";
import { resolveDllInInventory } from "../resolver/dll-resolver.ts";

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
  kind: "static_import" | "delay_import" | "dynamic_load" | "ambiguous";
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
}

export function generatePlanV1(
  pe: Pe32PlusInfo,
  inventory: RuntimeInventory,
  traceEvents: TraceEvent[],
  options: PlanOptions,
): DeliveryPlanV1 {
  const eagerPaths = new Map<string, { reason: string; dependents: Set<string> }>();
  const deferredPaths = new Map<string, { reason: string; dependents: Set<string> }>();
  const unresolved: UnresolvedItem[] = [];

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
      } else {
        markDeferred(res.inventoryPath, `delay_import:${res.reason}`, "target-pe");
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

  // 4. Actual observed loads and dynamic loads from trace
  for (const ev of traceEvents) {
    if (ev.kind === "actual_load" || ev.kind === "dynamic_load") {
      const res = resolveDllInInventory(ev.dll, inventory.files);
      if (res.inventoryPath) {
        if (ev.synchronous || options.profile === "offline") {
          // Synchronous-only load paths must be fetched before execution starts
          markEager(res.inventoryPath, `traced_${ev.kind}_sync:${res.reason}`, "runtime-trace");
        } else {
          markDeferred(res.inventoryPath, `traced_${ev.kind}:${res.reason}`, "runtime-trace");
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

  // Offline profile must fail if any required static/ambiguous dependency is unresolved
  if (options.profile === "offline") {
    const blocking = unresolved.filter((u) => u.kind === "static_import" || u.kind === "ambiguous");
    if (blocking.length > 0) {
      throw new PlanGenerationError(
        "OFFLINE_UNRESOLVED_REQUIRED",
        `Offline plan failed: ${blocking.length} required/ambiguous dependencies unresolved (${blocking.map((b) => b.dll).join(", ")})`,
      );
    }
  }

  // 5. Assign remaining inventory files conservatively:
  //    By default, unobserved files are kept as `deferred` (never silently stripped solely
  //    because they were unobserved). Only when `excludeUnobservedOptional` is explicitly
  //    enabled are unobserved strippable optional files marked `excluded`.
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
      loadPhase = "deferred";
      reason = deferredInfo.reason;
      dependents = Array.from(deferredInfo.dependents).sort();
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
