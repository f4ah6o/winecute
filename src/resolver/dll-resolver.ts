import { readFileSync } from "node:fs";
import { parsePe32Plus } from "../pe/parser.ts";
import type { Pe32PlusInfo } from "../pe/parser.ts";
import type { InventoryEntry } from "../inventory/inventory.ts";

/**
 * Wine x86-64 DLL resolver modeling:
 * - Search order: app directory -> Wine system32 (x86_64)
 * - Case-insensitive matching with explicit ambiguity errors on collisions
 * - API Set redirection (`api-ms-win-*` / `ext-ms-win-*`)
 * - Export forwarder chain traversal with visited-set cycle detection
 * - Dynamic LoadLibrary / GetProcAddress edge recording
 */

const DEFAULT_API_SET_MAP: Record<string, string> = {
  "api-ms-win-core-processthreads-l1-1-0.dll": "kernelbase.dll",
  "api-ms-win-core-processthreads-l1-1-1.dll": "kernelbase.dll",
  "api-ms-win-core-sysinfo-l1-1-0.dll": "kernelbase.dll",
  "api-ms-win-core-libraryloader-l1-2-0.dll": "kernelbase.dll",
  "api-ms-win-core-errorhandling-l1-1-0.dll": "kernelbase.dll",
  "api-ms-win-core-heap-l1-1-0.dll": "kernelbase.dll",
  "api-ms-win-core-file-l1-1-0.dll": "kernelbase.dll",
  "api-ms-win-core-console-l1-1-0.dll": "kernelbase.dll",
  "api-ms-win-crt-runtime-l1-1-0.dll": "ucrtbase.dll",
  "api-ms-win-crt-stdio-l1-1-0.dll": "ucrtbase.dll",
  "api-ms-win-crt-heap-l1-1-0.dll": "ucrtbase.dll",
  "api-ms-win-crt-math-l1-1-0.dll": "ucrtbase.dll",
  "api-ms-win-crt-string-l1-1-0.dll": "ucrtbase.dll",
};

const MAX_FORWARDER_HOPS = 16;

export interface ResolvedDll {
  requestedName: string;
  canonicalName: string;
  viaApiSet: string | null;
  inventoryPath: string | null;
  source: "app_dir" | "system32" | "unresolved" | "ambiguous";
  candidates: string[];
  reason: string;
}

export interface ForwarderResolution {
  originDll: string;
  originSymbol: string;
  chain: string[];
  resolvedTarget: string | null;
  cycleDetected: boolean;
}

export function normalizeDllName(name: string): string {
  const base = name.replace(/\\/g, "/").split("/").pop() ?? name;
  const lower = base.toLowerCase();
  return lower.endsWith(".dll") ? lower : `${lower}.dll`;
}

export function resolveApiSet(
  dllName: string,
  customMap?: Record<string, string>,
): { target: string; apiSet: string | null } {
  const norm = normalizeDllName(dllName);
  if (customMap && norm in customMap) {
    return { target: normalizeDllName(customMap[norm]!), apiSet: norm };
  }
  if (norm in DEFAULT_API_SET_MAP) {
    return { target: DEFAULT_API_SET_MAP[norm]!, apiSet: norm };
  }
  if (norm.startsWith("api-ms-win-core-")) {
    return { target: "kernelbase.dll", apiSet: norm };
  }
  if (norm.startsWith("api-ms-win-crt-")) {
    return { target: "ucrtbase.dll", apiSet: norm };
  }
  return { target: norm, apiSet: null };
}

export function resolveDllInInventory(
  requestedName: string,
  inventory: InventoryEntry[],
  appDirPrefix = "app/",
  apiSetMap?: Record<string, string>,
): ResolvedDll {
  const { target, apiSet } = resolveApiSet(requestedName, apiSetMap);

  const byBasename = inventory.filter((entry) => {
    const base = entry.relativePath.split("/").pop()?.toLowerCase() ?? "";
    return base === target;
  });

  // 1. Application directory takes precedence over system32 in Wine default search order
  const appMatches = byBasename.filter((e) => e.relativePath.toLowerCase().startsWith(appDirPrefix.toLowerCase()));
  if (appMatches.length === 1) {
    return {
      requestedName,
      canonicalName: target,
      viaApiSet: apiSet,
      inventoryPath: appMatches[0]!.relativePath,
      source: "app_dir",
      candidates: [appMatches[0]!.relativePath],
      reason: apiSet ? `api-set(${apiSet}) -> app_dir` : "app_dir",
    };
  }
  if (appMatches.length > 1) {
    return {
      requestedName,
      canonicalName: target,
      viaApiSet: apiSet,
      inventoryPath: null,
      source: "ambiguous",
      candidates: appMatches.map((m) => m.relativePath).sort(),
      reason: "multiple_case_or_path_candidates_in_app_dir",
    };
  }

  // 2. System32 (64-bit PE32+ only; never silently match syswow64)
  const sysMatches = byBasename.filter((e) => {
    const lower = e.relativePath.toLowerCase();
    return !lower.includes("syswow64/") && !lower.includes("i386-windows/");
  });
  if (sysMatches.length === 1) {
    return {
      requestedName,
      canonicalName: target,
      viaApiSet: apiSet,
      inventoryPath: sysMatches[0]!.relativePath,
      source: "system32",
      candidates: [sysMatches[0]!.relativePath],
      reason: apiSet ? `api-set(${apiSet}) -> system32` : "system32",
    };
  }
  if (sysMatches.length > 1) {
    return {
      requestedName,
      canonicalName: target,
      viaApiSet: apiSet,
      inventoryPath: null,
      source: "ambiguous",
      candidates: sysMatches.map((m) => m.relativePath).sort(),
      reason: "multiple_candidates_refuse_silent_pick",
    };
  }

  return {
    requestedName,
    canonicalName: target,
    viaApiSet: apiSet,
    inventoryPath: null,
    source: "unresolved",
    candidates: [],
    reason: "not_found_in_inventory",
  };
}

export function resolveForwarderChain(
  startDll: string,
  startSymbol: string,
  lookupExport: (dll: string, symbol: string) => string | null,
): ForwarderResolution {
  const visited = new Set<string>();
  const chain: string[] = [];
  let curDll = normalizeDllName(startDll);
  let curSym = startSymbol;

  for (let hop = 0; hop <= MAX_FORWARDER_HOPS; hop++) {
    const key = `${curDll}!${curSym}`;
    if (visited.has(key)) {
      chain.push(key);
      return {
        originDll: normalizeDllName(startDll),
        originSymbol: startSymbol,
        chain,
        resolvedTarget: null,
        cycleDetected: true,
      };
    }
    visited.add(key);
    chain.push(key);

    const fwd = lookupExport(curDll, curSym);
    if (!fwd) {
      return {
        originDll: normalizeDllName(startDll),
        originSymbol: startSymbol,
        chain,
        resolvedTarget: key,
        cycleDetected: false,
      };
    }
    const dot = fwd.lastIndexOf(".");
    if (dot <= 0 || dot === fwd.length - 1) {
      return {
        originDll: normalizeDllName(startDll),
        originSymbol: startSymbol,
        chain,
        resolvedTarget: null,
        cycleDetected: false,
      };
    }
    const nextDllRaw = fwd.slice(0, dot);
    const nextSym = fwd.slice(dot + 1);
    const { target } = resolveApiSet(nextDllRaw);
    curDll = target;
    curSym = nextSym;
  }

  return {
    originDll: normalizeDllName(startDll),
    originSymbol: startSymbol,
    chain,
    resolvedTarget: null,
    cycleDetected: true,
  };
}

export function inspectPeFile(filePath: string): Pe32PlusInfo {
  const bytes = new Uint8Array(readFileSync(filePath));
  return parsePe32Plus(bytes);
}
