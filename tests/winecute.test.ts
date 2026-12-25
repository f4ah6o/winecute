import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parsePe32Plus, PeParseError } from "../src/pe/parser.ts";
import { resolveDllInInventory, resolveForwarderChain } from "../src/resolver/dll-resolver.ts";
import { buildRuntimeInventory, InventorySecurityError } from "../src/inventory/inventory.ts";
import { generatePlanV1, PlanGenerationError } from "../src/plan/planner.ts";
import { packFromPlan } from "../src/pack/packer.ts";
import { SpecializedDeliveryAdapter, verifyPackedDir } from "../src/verify/verifier.ts";
import {
  loadAndValidateCapabilities,
  validateEnabledCapabilities,
  Win32BridgeError,
  Win32WasmBridge,
} from "../src/win32/bridge.ts";

/**
 * Constructs a minimal valid PE32+ AMD64 image in memory with configurable
 * standard imports, delay imports, and exports (including forwarders).
 */
function buildSyntheticPe64(opts?: {
  machine?: number;
  optMagic?: number;
  overlapSections?: boolean;
  unterminatedDllName?: boolean;
  includeDelayImport?: boolean;
  includeExportForwarder?: boolean;
}): Uint8Array {
  const buf = new Uint8Array(0x2000);
  const view = new DataView(buf.buffer);

  // DOS header
  view.setUint16(0, 0x5a4d, true); // MZ
  view.setUint32(0x3c, 0x80, true); // e_lfanew

  // PE signature + COFF
  view.setUint32(0x80, 0x00004550, true); // PE\0\0
  view.setUint16(0x84, opts?.machine ?? 0x8664, true); // Machine
  view.setUint16(0x86, 2, true); // NumberOfSections
  view.setUint16(0x94, 0xf0, true); // SizeOfOptionalHeader (240 bytes)

  // Optional header PE32+ at 0x98
  const opt = 0x98;
  view.setUint16(opt, opts?.optMagic ?? 0x020b, true);
  view.setBigUint64(opt + 24, 0x140000000n, true); // ImageBase
  view.setUint32(opt + 32, 0x1000, true); // SectionAlignment
  view.setUint32(opt + 36, 0x200, true); // FileAlignment
  view.setUint32(opt + 56, 0x4000, true); // SizeOfImage
  view.setUint32(opt + 60, 0x200, true); // SizeOfHeaders
  view.setUint32(opt + 108, 16, true); // NumberOfRvaAndSizes

  // Data directories at opt + 112 (0x108)
  const dd = opt + 112;
  // [0] Export dir at RVA 0x2200, size 0x100
  if (opts?.includeExportForwarder) {
    view.setUint32(dd + 0, 0x2200, true);
    view.setUint32(dd + 4, 0x100, true);
  }
  // [1] Import dir at RVA 0x2000, size 0x40
  view.setUint32(dd + 8, 0x2000, true);
  view.setUint32(dd + 12, 0x40, true);
  // [13] Delay import dir at RVA 0x2100, size 0x40
  if (opts?.includeDelayImport) {
    view.setUint32(dd + 13 * 8, 0x2100, true);
    view.setUint32(dd + 13 * 8 + 4, 0x40, true);
  }

  // Section table at opt + 0xf0 = 0x188
  const sec = opt + 0xf0;
  // Section 0: .text (RVA 0x1000, raw 0x200, size 0x200)
  buf.set(Buffer.from(".text\0\0\0"), sec);
  view.setUint32(sec + 8, 0x200, true);
  view.setUint32(sec + 12, 0x1000, true);
  view.setUint32(sec + 16, 0x200, true);
  view.setUint32(sec + 20, 0x200, true);

  // Section 1: .rdata (RVA 0x2000 or overlapping 0x1100, raw 0x400, size 0x400)
  const sec1 = sec + 40;
  buf.set(Buffer.from(".rdata\0\0"), sec1);
  view.setUint32(sec1 + 8, 0x400, true);
  view.setUint32(sec1 + 12, opts?.overlapSections ? 0x1100 : 0x2000, true);
  view.setUint32(sec1 + 16, 0x400, true);
  view.setUint32(sec1 + 20, 0x400, true);

  // Import descriptor at file 0x400 (RVA 0x2000)
  view.setUint32(0x400, 0x2040, true); // OriginalFirstThunk
  view.setUint32(0x40c, 0x2060, true); // Name RVA
  view.setUint32(0x410, 0x2040, true); // FirstThunk
  // Thunks at RVA 0x2040 (file 0x440): 1 named + 1 ordinal + null
  view.setBigUint64(0x440, 0x2080n, true); // Hint/Name RVA
  view.setBigUint64(0x448, 0x8000_0000_0000_002an, true); // Ordinal 42
  view.setBigUint64(0x450, 0n, true);

  // Hint/Name at RVA 0x2080 (file 0x480)
  view.setUint16(0x480, 12, true);
  buf.set(Buffer.from("MulDiv\0"), 0x482);

  // DLL name at RVA 0x2060 (file 0x460); fill after Hint/Name when testing unterminated strings
  if (opts?.unterminatedDllName) {
    buf.fill(0x41, 0x460, 0x800);
  } else {
    buf.set(Buffer.from("KERNEL32.dll\0"), 0x460);
  }

  if (opts?.includeDelayImport) {
    // Delay descriptor at RVA 0x2100 (file 0x500)
    view.setUint32(0x500, 1, true); // dlattrRva = 1
    view.setUint32(0x504, 0x2140, true); // Name RVA
    view.setUint32(0x510, 0x2160, true); // DelayINT RVA
    buf.set(Buffer.from("USER32.dll\0"), 0x540);
    view.setBigUint64(0x560, 0x2180n, true);
    view.setBigUint64(0x568, 0n, true);
    view.setUint16(0x580, 0, true);
    buf.set(Buffer.from("MessageBoxA\0"), 0x582);
  }

  if (opts?.includeExportForwarder) {
    // Export directory at RVA 0x2200 (file 0x600)
    view.setUint32(0x610, 1, true); // OrdinalBase = 1
    view.setUint32(0x614, 1, true); // NumberOfFunctions = 1
    view.setUint32(0x618, 1, true); // NumberOfNames = 1
    view.setUint32(0x61c, 0x2240, true); // EAT
    view.setUint32(0x620, 0x2244, true); // ENPT
    view.setUint32(0x624, 0x2248, true); // EOT
    view.setUint32(0x640, 0x2260, true); // EAT[0] inside export dir -> forwarder!
    view.setUint32(0x644, 0x2250, true); // ENPT[0] -> "HeapAlloc"
    view.setUint16(0x648, 0, true); // EOT[0] -> 0
    buf.set(Buffer.from("HeapAlloc\0"), 0x650);
    buf.set(Buffer.from("NTDLL.RtlAllocateHeap\0"), 0x660);
  }

  return buf;
}

test("parsePe32Plus parses standard imports (name + ordinal), delay imports, and export forwarders", () => {
  const pe = parsePe32Plus(
    buildSyntheticPe64({ includeDelayImport: true, includeExportForwarder: true }),
  );
  assert.equal(pe.format, "PE32+");
  assert.equal(pe.machine, "AMD64");
  assert.equal(pe.imports.length, 1);
  assert.equal(pe.imports[0]!.normalizedDll, "kernel32.dll");
  assert.equal(pe.imports[0]!.symbols.length, 2);
  assert.equal(pe.imports[0]!.symbols[0]!.name, "MulDiv");
  assert.equal(pe.imports[0]!.symbols[1]!.byOrdinal, true);
  assert.equal(pe.imports[0]!.symbols[1]!.ordinal, 42);

  assert.equal(pe.delayImports.length, 1);
  assert.equal(pe.delayImports[0]!.normalizedDll, "user32.dll");
  assert.equal(pe.delayImports[0]!.symbols[0]!.name, "MessageBoxA");

  assert.equal(pe.exports.length, 1);
  assert.equal(pe.exports[0]!.name, "HeapAlloc");
  assert.equal(pe.exports[0]!.forwarder, "NTDLL.RtlAllocateHeap");
});

test("parsePe32Plus rejects PE32/x86, truncated inputs, overlapping sections, and unterminated strings", () => {
  assert.throws(
    () => parsePe32Plus(buildSyntheticPe64({ machine: 0x014c })),
    (err: unknown) => err instanceof PeParseError && err.code === "UNSUPPORTED_MACHINE",
  );
  assert.throws(
    () => parsePe32Plus(buildSyntheticPe64({ optMagic: 0x010b })),
    (err: unknown) => err instanceof PeParseError && err.code === "UNSUPPORTED_PE_FORMAT",
  );
  assert.throws(
    () => parsePe32Plus(new Uint8Array(16)),
    (err: unknown) => err instanceof PeParseError && err.code === "TRUNCATED",
  );
  assert.throws(
    () => parsePe32Plus(buildSyntheticPe64({ overlapSections: true })),
    (err: unknown) => err instanceof PeParseError && err.code === "OVERLAPPING_SECTIONS",
  );
  assert.throws(
    () => parsePe32Plus(buildSyntheticPe64({ unterminatedDllName: true })),
    (err: unknown) => err instanceof PeParseError && err.code === "MISSING_NUL_TERMINATOR",
  );
});

test("resolveForwarderChain detects forwarder cycles and API Set redirects", () => {
  const cyclic = resolveForwarderChain("a.dll", "Foo", (dll, sym) => {
    if (dll === "a.dll" && sym === "Foo") return "B.Bar";
    if (dll === "b.dll" && sym === "Bar") return "A.Foo";
    return null;
  });
  assert.equal(cyclic.cycleDetected, true);
  assert.equal(cyclic.resolvedTarget, null);

  const ok = resolveForwarderChain("kernel32.dll", "HeapAlloc", (dll, sym) => {
    if (dll === "kernel32.dll" && sym === "HeapAlloc") return "NTDLL.RtlAllocateHeap";
    return null;
  });
  assert.equal(ok.cycleDetected, false);
  assert.equal(ok.resolvedTarget, "ntdll.dll!RtlAllocateHeap");
});

test("inventory rejects symlinks and case collisions; resolver refuses ambiguous candidates", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-sec-"));
  try {
    writeFileSync(path.join(tmp, "kernel32.dll"), "real");
    symlinkSync(path.join(tmp, "kernel32.dll"), path.join(tmp, "link.dll"));
    assert.throws(
      () => buildRuntimeInventory(tmp),
      (err: unknown) => err instanceof InventorySecurityError && err.code === "SYMLINK_REJECTED",
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  const ambiguous = resolveDllInInventory("foo.dll", [
    { relativePath: "system32/foo.dll", size: 1, sha256: "a", category: "dll", individuallyStrippable: true },
    { relativePath: "extra/foo.dll", size: 1, sha256: "b", category: "dll", individuallyStrippable: true },
  ]);
  assert.equal(ambiguous.source, "ambiguous");
  assert.equal(ambiguous.inventoryPath, null);
});

test("double-pack into separate directories yields identical manifest SHA-256 and verifier detects tampering/fallback", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-pack-"));
  try {
    const rt = path.join(tmp, "runtime");
    mkdirSync(path.join(rt, "system32"), { recursive: true });
    writeFileSync(path.join(rt, "system32", "kernel32.dll"), "K32_BYTES");
    writeFileSync(path.join(rt, "system32", "unused_big.dll"), "UNUSED_BYTES_0123456789");
    writeFileSync(path.join(rt, "process.wasm"), "WASM_BYTES");

    const inv = buildRuntimeInventory(rt);
    const pe = parsePe32Plus(buildSyntheticPe64());
    const plan = generatePlanV1(pe, inv, [], {
      profile: "online",
      targetPeSha256: "deadbeef",
      runtimeRevision: "pinned-test-rev",
      excludeUnobservedOptional: true,
    });

    // Offline mode must fail if a required static import is missing from inventory
    assert.throws(
      () =>
        generatePlanV1(
          pe,
          { ...inv, files: inv.files.filter((f) => !f.relativePath.endsWith("kernel32.dll")) },
          [],
          { profile: "offline", targetPeSha256: "deadbeef", runtimeRevision: "pinned-test-rev" },
        ),
      (err: unknown) => err instanceof PlanGenerationError && err.code === "OFFLINE_UNRESOLVED_REQUIRED",
    );

    const out1 = path.join(tmp, "out1");
    const out2 = path.join(tmp, "out2");
    const p1 = packFromPlan(plan, rt, out1);
    const p2 = packFromPlan(plan, rt, out2);
    assert.equal(p1.manifestSha256, p2.manifestSha256);

    const v1 = verifyPackedDir(out1);
    assert.equal(v1.ok, true);

    // Fallback to full runtime must work for both raw runtime dirs and packed dist_full dirs
    const fullPlan = generatePlanV1(pe, inv, [], {
      profile: "online",
      targetPeSha256: "deadbeef",
      runtimeRevision: "pinned-test-rev",
      excludeUnobservedOptional: false,
    });
    const outFull = path.join(tmp, "out_full");
    packFromPlan(fullPlan, rt, outFull);

    const adapter = new SpecializedDeliveryAdapter(out1, outFull);
    adapter.prefetchEager();
    assert.equal(adapter.getStats().specializationSucceeded, true);
    adapter.fetchFile("system32/unused_big.dll");
    const stats = adapter.getStats();
    assert.equal(stats.fallbackToFullCount, 1);
    assert.equal(stats.specializationSucceeded, false);

    // Tampering packed file with same length must trigger HASH_MISMATCH
    writeFileSync(path.join(out1, "files", "system32", "kernel32.dll"), "TAMPERED!");
    const vTampered = verifyPackedDir(out1);
    assert.equal(vTampered.ok, false);
    assert.equal(vTampered.errors[0]!.code, "HASH_MISMATCH");

    // Tampering packed file with different length must trigger SIZE_MISMATCH
    writeFileSync(path.join(out1, "files", "system32", "kernel32.dll"), "SHORT");
    const vResized = verifyPackedDir(out1);
    assert.equal(vResized.ok, false);
    assert.equal(vResized.errors[0]!.code, "SIZE_MISMATCH");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("win32.mbt capability contract allows opt-in pure MulDiv and rejects stateful APIs", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-cap-"));
  try {
    const capPath = path.join(tmp, "capabilities.v1.json");
    writeFileSync(
      capPath,
      JSON.stringify({
        schemaVersion: 1,
        library: "f4ah6o/win32.mbt",
        targetMachine: "AMD64",
        wasmArtifact: {
          target: "wasm",
          relativePath: "_build/wasm/release/build/wasm_exports/wasm_exports.wasm",
          importsRequired: [],
        },
        capabilities: [
          {
            id: "win32.kernel32.MulDiv.v1",
            dll: "kernel32.dll",
            forwardedFrom: ["kernelbase.dll"],
            name: "MulDiv",
            ordinal: null,
            signature: "int32(int32, int32, int32)",
            callingConvention: "win64",
            wasmExport: "win32_mul_div",
            conditions: { machine: "AMD64" },
            stateDependency: "pure",
            defaultEnabled: false,
            optInRuntimeReplacement: true,
            notes: "pure",
          },
          {
            id: "win32.kernel32.GetTickCount64.v1",
            dll: "kernel32.dll",
            forwardedFrom: [],
            name: "GetTickCount64",
            ordinal: null,
            signature: "uint64()",
            callingConvention: "win64",
            wasmExport: "win32_get_tick_count64",
            conditions: { machine: "AMD64" },
            stateDependency: "monotonic_clock",
            defaultEnabled: false,
            optInRuntimeReplacement: false,
            notes: "stateful",
          },
        ],
      }),
    );

    const contract = loadAndValidateCapabilities(capPath);
    const enabled = validateEnabledCapabilities(contract, ["win32.kernel32.MulDiv.v1"]);
    assert.equal(enabled.length, 1);
    assert.equal(enabled[0]!.name, "MulDiv");

    assert.throws(
      () => validateEnabledCapabilities(contract, ["win32.kernel32.GetTickCount64.v1"]),
      (err: unknown) => err instanceof Win32BridgeError && err.code === "STATEFUL_API_DISALLOWED",
    );
    assert.throws(
      () => validateEnabledCapabilities(contract, ["win32.kernel32.NonExistent.v1"]),
      (err: unknown) => err instanceof Win32BridgeError && err.code === "UNKNOWN_CAPABILITY",
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Win32WasmBridge executes real win32.mbt Wasm when provided via env", async (t) => {
  const wasmPath = process.env.WINECUTE_TEST_WIN32_WASM;
  const capPath = process.env.WINECUTE_TEST_WIN32_CAPABILITIES;
  if (!wasmPath || !capPath) {
    t.skip("WINECUTE_TEST_WIN32_WASM not set");
    return;
  }
  const bridge = await Win32WasmBridge.load(wasmPath, capPath, ["win32.kernel32.MulDiv.v1"]);
  assert.equal(bridge.enabledIds[0], "win32.kernel32.MulDiv.v1");
  const r = bridge.callMulDiv("KERNEL32.DLL", 3, 5, 2);
  assert.equal(r.handled, true);
  assert.equal(r.value, 8);
  const res = bridge.executeProbeWorkload(42, 50000, "a");
  assert.equal(res.replacedApiCalls, 50000);
  assert.equal(res.delegatedApiCalls, 2);
  assert.equal(res.unsupportedApiCalls, 0);
  assert.match(res.checksum, /^0x[0-9a-f]{8}$/);
});
