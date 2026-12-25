import { readFileSync } from "node:fs";
import { performance } from "node:perf_hooks";
import { sha256Bytes } from "../inventory/inventory.ts";
import { normalizeDllName } from "../resolver/dll-resolver.ts";

export interface Win32CapabilityEntry {
  id: string;
  dll: string;
  forwardedFrom: string[];
  name: string;
  ordinal: number | null;
  signature: string;
  callingConvention: string;
  wasmExport: string | null;
  conditions: Record<string, unknown>;
  stateDependency: string;
  defaultEnabled: boolean;
  optInRuntimeReplacement: boolean;
  notes: string;
}

export interface Win32CapabilitiesV1 {
  schemaVersion: 1;
  library: string;
  targetMachine: "AMD64";
  wasmArtifact: {
    target: string;
    relativePath: string;
    importsRequired: string[];
  };
  capabilities: Win32CapabilityEntry[];
}

export class Win32BridgeError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`[${code}] ${message}`);
    this.name = "Win32BridgeError";
    this.code = code;
  }
}

export function loadAndValidateCapabilities(capabilitiesPath: string): Win32CapabilitiesV1 {
  const raw = JSON.parse(readFileSync(capabilitiesPath, "utf8")) as Win32CapabilitiesV1;
  if (raw.schemaVersion !== 1) {
    throw new Win32BridgeError("INVALID_SCHEMA", `Expected schemaVersion 1, got ${String(raw.schemaVersion)}`);
  }
  if (raw.targetMachine !== "AMD64") {
    throw new Win32BridgeError("UNSUPPORTED_MACHINE", `Expected AMD64, got ${String(raw.targetMachine)}`);
  }
  if (!Array.isArray(raw.capabilities)) {
    throw new Win32BridgeError("INVALID_SCHEMA", "capabilities must be an array");
  }
  for (const cap of raw.capabilities) {
    if (cap.callingConvention !== "win64") {
      throw new Win32BridgeError("INVALID_ABI", `Capability ${cap.id} must use win64 calling convention`);
    }
    if (cap.stateDependency !== "pure" && cap.optInRuntimeReplacement) {
      throw new Win32BridgeError(
        "STATEFUL_API_DISALLOWED",
        `Stateful capability ${cap.id} must not allow runtime replacement`,
      );
    }
  }
  return raw;
}

export function validateEnabledCapabilities(
  contract: Win32CapabilitiesV1,
  requestedIds: string[],
): Win32CapabilityEntry[] {
  const byId = new Map(contract.capabilities.map((c) => [c.id, c]));
  const enabled: Win32CapabilityEntry[] = [];
  for (const id of requestedIds) {
    const cap = byId.get(id);
    if (!cap) {
      throw new Win32BridgeError("UNKNOWN_CAPABILITY", `Unknown capability ID: ${id}`);
    }
    if (!cap.optInRuntimeReplacement || cap.stateDependency !== "pure") {
      throw new Win32BridgeError(
        "STATEFUL_API_DISALLOWED",
        `Capability ${id} is disabled for runtime replacement (stateDependency=${cap.stateDependency})`,
      );
    }
    if (!cap.wasmExport) {
      throw new Win32BridgeError("MISSING_WASM_EXPORT", `Capability ${id} has no wasmExport`);
    }
    enabled.push(cap);
  }
  return enabled;
}

interface Win32WasmExports {
  win32_mul_div?: (a: number, b: number, c: number) => number;
}

export interface ProbeWasmExecutionResult {
  checksum: string;
  mulDivCalls: number;
  wasmDispatchMs: number;
  replacedApiCalls: number;
  delegatedApiCalls: number;
  unsupportedApiCalls: number;
}

function fnv1aU32(h: number, v: number): number {
  let out = h >>> 0;
  out = Math.imul((out ^ (v & 0xff)) >>> 0, 16777619) >>> 0;
  out = Math.imul((out ^ ((v >>> 8) & 0xff)) >>> 0, 16777619) >>> 0;
  out = Math.imul((out ^ ((v >>> 16) & 0xff)) >>> 0, 16777619) >>> 0;
  out = Math.imul((out ^ ((v >>> 24) & 0xff)) >>> 0, 16777619) >>> 0;
  return out >>> 0;
}

/**
 * Host-side opt-in bridge to the pinned `f4ah6o/win32.mbt` WebAssembly module.
 *
 * Enforces:
 * - Zero Wasm imports (standalone execution in Node.js and Chromium)
 * - Strict capability contract validation (stateful APIs remain non-replaceable)
 * - Explicit counters distinguishing replaced, delegated, and unsupported calls
 */
export class Win32WasmBridge {
  readonly wasmSha256: string;
  readonly wasmBytes: number;
  readonly contract: Win32CapabilitiesV1;
  readonly enabledIds: string[];
  private readonly mulDivFn: ((a: number, b: number, c: number) => number) | null;
  private readonly mulDivDlls: Set<string>;
  private replacedApiCalls = 0;
  private delegatedApiCalls = 0;
  private unsupportedApiCalls = 0;

  private constructor(
    wasmSha256: string,
    wasmBytes: number,
    contract: Win32CapabilitiesV1,
    enabledCaps: Win32CapabilityEntry[],
    exportsObj: Win32WasmExports,
  ) {
    this.wasmSha256 = wasmSha256;
    this.wasmBytes = wasmBytes;
    this.contract = contract;
    this.enabledIds = enabledCaps.map((c) => c.id);

    const mulDivCap = enabledCaps.find((c) => c.name === "MulDiv");
    if (mulDivCap) {
      if (typeof exportsObj.win32_mul_div !== "function") {
        throw new Win32BridgeError("MISSING_WASM_EXPORT", "Wasm module missing expected export win32_mul_div");
      }
      this.mulDivFn = exportsObj.win32_mul_div;
      this.mulDivDlls = new Set([
        normalizeDllName(mulDivCap.dll),
        ...mulDivCap.forwardedFrom.map((d) => normalizeDllName(d)),
      ]);
    } else {
      this.mulDivFn = null;
      this.mulDivDlls = new Set();
    }
  }

  static async load(
    wasmPath: string,
    capabilitiesPath: string,
    enabledIds: string[],
  ): Promise<Win32WasmBridge> {
    const contract = loadAndValidateCapabilities(capabilitiesPath);
    const enabledCaps = validateEnabledCapabilities(contract, enabledIds);

    const rawBytes = new Uint8Array(readFileSync(wasmPath));
    const wasmSha256 = sha256Bytes(rawBytes);
    const mod = await WebAssembly.compile(rawBytes);
    const imports = WebAssembly.Module.imports(mod);
    if (imports.length !== 0) {
      throw new Win32BridgeError(
        "NON_ZERO_WASM_IMPORTS",
        `win32.mbt Wasm must have 0 imports, found ${imports.length}`,
      );
    }
    const instance = await WebAssembly.instantiate(mod, {});
    return new Win32WasmBridge(
      wasmSha256,
      rawBytes.byteLength,
      contract,
      enabledCaps,
      instance.exports as unknown as Win32WasmExports,
    );
  }

  resetCounters(): void {
    this.replacedApiCalls = 0;
    this.delegatedApiCalls = 0;
    this.unsupportedApiCalls = 0;
  }

  callMulDiv(dll: string, a: number, b: number, c: number): { handled: boolean; value: number } {
    const norm = normalizeDllName(dll);
    if (this.mulDivFn && this.mulDivDlls.has(norm)) {
      const value = this.mulDivFn(a | 0, b | 0, c | 0) | 0;
      this.replacedApiCalls++;
      return { handled: true, value };
    }
    this.delegatedApiCalls++;
    return { handled: false, value: 0 };
  }

  recordGuestDelegation(_dll: string, _symbol: string): void {
    this.delegatedApiCalls++;
  }

  recordUnsupported(_dll: string, _symbol: string): void {
    this.unsupportedApiCalls++;
  }

  getCounters(): {
    replacedApiCalls: number;
    delegatedApiCalls: number;
    unsupportedApiCalls: number;
  } {
    return {
      replacedApiCalls: this.replacedApiCalls,
      delegatedApiCalls: this.delegatedApiCalls,
      unsupportedApiCalls: this.unsupportedApiCalls,
    };
  }

  /**
   * Executes the exact `fixtures/probe/probe.c` MulDiv + FNV-1a workload
   * through the live `win32.mbt` Wasm export (`win32_mul_div`), delegating
   * stateful `GetTickCount64` calls to the guest runtime counter.
   */
  executeProbeWorkload(
    seed: number,
    iterations: number,
    branch: "a" | "b",
  ): ProbeWasmExecutionResult {
    this.resetCounters();
    const t0 = performance.now();

    let checksum = 2166136261 >>> 0;
    let acc = seed | 0;

    // Unreplaced stateful API (GetTickCount64 #1) -> explicitly delegated to guest
    this.recordGuestDelegation("kernel32.dll", "GetTickCount64");

    for (let i = 1; i <= iterations; i++) {
      const a = (acc ^ Math.imul(i, 2654435761 | 0)) | 0;
      const b = ((i % 997) - 498) | 0;
      const c = ((i % 251) + 1) | 0;
      const res = this.callMulDiv("kernel32.dll", a, b, c);
      if (!res.handled) {
        throw new Win32BridgeError("MULDIV_NOT_HANDLED", "Expected kernel32!MulDiv to be handled by win32.mbt Wasm");
      }
      checksum = fnv1aU32(checksum, res.value >>> 0);
      acc = (res.value ^ i) | 0;
    }

    // Match fixtures/probe/helper.c helper_mix / helper_alt
    const mixed =
      branch === "b"
        ? (Math.imul(acc, 131) + (seed ^ 0x5a5a)) | 0
        : (Math.imul(acc, 31) ^ ((seed + 17) | 0)) | 0;
    checksum = fnv1aU32(checksum, mixed >>> 0);

    // Unreplaced stateful API (GetTickCount64 #2) -> explicitly delegated to guest
    this.recordGuestDelegation("kernel32.dll", "GetTickCount64");

    const wasmDispatchMs = performance.now() - t0;
    const counters = this.getCounters();
    return {
      checksum: `0x${(checksum >>> 0).toString(16).padStart(8, "0")}`,
      mulDivCalls: iterations,
      wasmDispatchMs,
      replacedApiCalls: counters.replacedApiCalls,
      delegatedApiCalls: counters.delegatedApiCalls,
      unsupportedApiCalls: counters.unsupportedApiCalls,
    };
  }
}
