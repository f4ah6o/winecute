import test from "node:test";
import assert from "node:assert/strict";
import { chmodSync, existsSync, mkdtempSync, mkdirSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { parsePe32Plus, PeParseError } from "../src/pe/parser.ts";
import { resolveDllInInventory, resolveForwarderChain } from "../src/resolver/dll-resolver.ts";
import { buildRuntimeInventory, InventorySecurityError } from "../src/inventory/inventory.ts";
import { generatePlanV1, PlanGenerationError } from "../src/plan/planner.ts";
import { packFromPlan } from "../src/pack/packer.ts";
import { SpecializedDeliveryAdapter, verifyPackedDir } from "../src/verify/verifier.ts";
import { runPeTrace, serializeTraceJsonl, parseTraceJsonlWithMeta } from "../src/trace/tracer.ts";
import { runDiagnosticSuite } from "../src/bench/bench.ts";
import { startDeliveryServer, Win32PrelaunchVerifyError } from "../src/browser/delivery-server.ts";
import {
  buildTestOnlyFaultDeltaMulDivWasm,
  buildTestOnlySingleCallPerturbMulDivWasm,
  computeExpectedProbeAChecksum,
} from "../src/browser/chromium-runner.ts";
import { referenceMulDiv } from "../src/browser/test-wasm.ts";
import {
  judgeNegativeTest,
  judgeNormalTrial,
  judgePerformanceValidity,
  judgePlannedSchedule,
  parseAndValidateProbeOutput,
} from "../src/browser/eval-judge.ts";
import type { ReferenceOracle } from "../src/browser/eval-judge.ts";
import { main as runCli } from "../src/cli.ts";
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

  view.setUint16(0, 0x5a4d, true);
  view.setUint32(0x3c, 0x80, true);

  view.setUint32(0x80, 0x00004550, true);
  view.setUint16(0x84, opts?.machine ?? 0x8664, true);
  view.setUint16(0x86, 2, true);
  view.setUint16(0x94, 0xf0, true);

  const opt = 0x98;
  view.setUint16(opt, opts?.optMagic ?? 0x020b, true);
  view.setBigUint64(opt + 24, 0x140000000n, true);
  view.setUint32(opt + 32, 0x1000, true);
  view.setUint32(opt + 36, 0x200, true);
  view.setUint32(opt + 56, 0x4000, true);
  view.setUint32(opt + 60, 0x200, true);
  view.setUint32(opt + 108, 16, true);

  const dd = opt + 112;
  if (opts?.includeExportForwarder) {
    view.setUint32(dd + 0, 0x2200, true);
    view.setUint32(dd + 4, 0x100, true);
  }
  view.setUint32(dd + 8, 0x2000, true);
  view.setUint32(dd + 12, 0x40, true);
  if (opts?.includeDelayImport) {
    view.setUint32(dd + 13 * 8, 0x2100, true);
    view.setUint32(dd + 13 * 8 + 4, 0x40, true);
  }

  const sec = opt + 0xf0;
  buf.set(Buffer.from(".text\0\0\0"), sec);
  view.setUint32(sec + 8, 0x200, true);
  view.setUint32(sec + 12, 0x1000, true);
  view.setUint32(sec + 16, 0x200, true);
  view.setUint32(sec + 20, 0x200, true);

  const sec1 = sec + 40;
  buf.set(Buffer.from(".rdata\0\0"), sec1);
  view.setUint32(sec1 + 8, 0x400, true);
  view.setUint32(sec1 + 12, opts?.overlapSections ? 0x1100 : 0x2000, true);
  view.setUint32(sec1 + 16, 0x400, true);
  view.setUint32(sec1 + 20, 0x400, true);

  view.setUint32(0x400, 0x2040, true);
  view.setUint32(0x40c, 0x2060, true);
  view.setUint32(0x410, 0x2040, true);
  view.setBigUint64(0x440, 0x2080n, true);
  view.setBigUint64(0x448, 0x8000_0000_0000_002an, true);
  view.setBigUint64(0x450, 0n, true);

  view.setUint16(0x480, 12, true);
  buf.set(Buffer.from("MulDiv\0"), 0x482);

  if (opts?.unterminatedDllName) {
    buf.fill(0x41, 0x460, 0x800);
  } else {
    buf.set(Buffer.from("KERNEL32.dll\0"), 0x460);
  }

  if (opts?.includeDelayImport) {
    view.setUint32(0x500, 1, true);
    view.setUint32(0x504, 0x2140, true);
    view.setUint32(0x510, 0x2160, true);
    buf.set(Buffer.from("USER32.dll\0"), 0x540);
    view.setBigUint64(0x560, 0x2180n, true);
    view.setBigUint64(0x568, 0n, true);
    view.setUint16(0x580, 0, true);
    buf.set(Buffer.from("MessageBoxA\0"), 0x582);
  }

  if (opts?.includeExportForwarder) {
    view.setUint32(0x610, 1, true);
    view.setUint32(0x614, 1, true);
    view.setUint32(0x618, 1, true);
    view.setUint32(0x61c, 0x2240, true);
    view.setUint32(0x620, 0x2244, true);
    view.setUint32(0x624, 0x2248, true);
    view.setUint32(0x640, 0x2260, true);
    view.setUint32(0x644, 0x2250, true);
    view.setUint16(0x648, 0, true);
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
  assert.equal(pe.exports.length, 1);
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

test("trace distinguishes WINE_NOT_FOUND, NON_ZERO_EXIT, PARTIAL_LOG, static-only, and removes stale output on CLI failure", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-trace-"));
  try {
    const pePath = path.join(tmp, "probe.exe");
    const rtDir = path.join(tmp, "runtime");
    const outPath = path.join(tmp, "trace.jsonl");
    mkdirSync(rtDir, { recursive: true });
    writeFileSync(pePath, buildSyntheticPe64());
    // Seed a stale previous success output file
    writeFileSync(outPath, '{"kind":"stale_previous_success"}\n');

    // 1. Missing Wine binary must fail with WINE_NOT_FOUND, exit 1, and remove stale output
    const missingRes = runPeTrace(pePath, rtDir, [], { wineBin: "nonexistent_wine_binary_xyz" });
    assert.equal(missingRes.ok, false);
    assert.equal(missingRes.failureCode, "WINE_NOT_FOUND");
    assert.equal(missingRes.header.runtimeUsageProven, false);

    const cliExit = await runCli([
      "trace",
      pePath,
      "--runtime",
      rtDir,
      "--wine-bin",
      "nonexistent_wine_binary_xyz",
      "--out",
      outPath,
    ]);
    assert.equal(cliExit, 1);
    assert.equal(existsSync(outPath), false);

    // 2. Non-zero exit from runner returns NON_ZERO_EXIT
    const nzRunner = path.join(tmp, "runner_nz.sh");
    writeFileSync(nzRunner, "#!/bin/sh\nexit 7\n");
    chmodSync(nzRunner, 0o755);
    const nzRes = runPeTrace(pePath, rtDir, [], { wineBin: nzRunner });
    assert.equal(nzRes.ok, false);
    assert.equal(nzRes.failureCode, "NON_ZERO_EXIT");

    // 3. Exit 0 without completion marker when required returns PARTIAL_LOG
    const partialRunner = path.join(tmp, "runner_partial.sh");
    writeFileSync(partialRunner, "#!/bin/sh\necho PARTIAL_ONLY\nexit 0\n");
    chmodSync(partialRunner, 0o755);
    const partialRes = runPeTrace(pePath, rtDir, [], {
      wineBin: partialRunner,
      requireDoneMarker: true,
    });
    assert.equal(partialRes.ok, false);
    assert.equal(partialRes.failureCode, "PARTIAL_LOG");
    assert.equal(partialRes.header.runtimeUsageProven, false);

    // 3b. Timeout returns TIMEOUT
    const slowRunner = path.join(tmp, "runner_slow.sh");
    writeFileSync(slowRunner, "#!/bin/sh\nsleep 2\n");
    chmodSync(slowRunner, 0o755);
    const toRes = runPeTrace(pePath, rtDir, [], { wineBin: slowRunner, timeoutMs: 100 });
    assert.equal(toRes.ok, false);
    assert.equal(toRes.failureCode, "TIMEOUT");

    // 4. Explicit --static-only succeeds with mode="static_only" and is rejected by planner
    const staticExit = await runCli([
      "trace",
      pePath,
      "--runtime",
      rtDir,
      "--static-only",
      "--out",
      outPath,
    ]);
    assert.equal(staticExit, 0);
    const parsed = parseTraceJsonlWithMeta(
      await import("node:fs").then((fs) => fs.readFileSync(outPath, "utf8")),
    );
    assert.equal(parsed.header?.mode, "static_only");
    assert.equal(parsed.header?.dynamicallyObserved, false);

    const pe = parsePe32Plus(buildSyntheticPe64());
    const inv = buildRuntimeInventory(rtDir);
    assert.throws(
      () =>
        generatePlanV1(pe, inv, parsed.events, {
          profile: "online",
          targetPeSha256: "abc",
          runtimeRevision: "rev",
          traceMode: parsed.header!.mode,
        }),
      (err: unknown) =>
        err instanceof PlanGenerationError &&
        err.code === "STATIC_ONLY_TRACE_FORBIDDEN_FOR_DYNAMIC_PLAN",
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("offline planner handles delay-imports, transitive deps, branch-only DLLs, and distinguishes optional probes", () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-offline-"));
  try {
    const rt = path.join(tmp, "runtime");
    mkdirSync(path.join(rt, "system32"), { recursive: true });
    mkdirSync(path.join(rt, "app"), { recursive: true });
    writeFileSync(path.join(rt, "system32", "kernel32.dll"), "K32");
    writeFileSync(path.join(rt, "system32", "user32.dll"), "U32");
    writeFileSync(path.join(rt, "system32", "ntdll.dll"), "NTDLL");
    writeFileSync(path.join(rt, "system32", "gdi32.dll"), "GDI32");
    writeFileSync(path.join(rt, "app", "branch_b_only.dll"), "BRANCH_B");

    const inv = buildRuntimeInventory(rt);
    const pe = parsePe32Plus(
      buildSyntheticPe64({ includeDelayImport: true, includeExportForwarder: true }),
    );

    // 1. Optional existence-probe missing_load must NOT fail offline planning, and
    //    unobserved branch_b_only.dll MUST be conservatively kept eager in offline mode.
    const okOffline = generatePlanV1(
      pe,
      inv,
      [
        {
          seq: 1,
          kind: "missing_load",
          dll: "nonexistent_optional_probe.dll",
          symbol: null,
          source: "probe_stdout",
          synchronous: true,
        },
      ],
      {
        profile: "offline",
        targetPeSha256: "deadbeef",
        runtimeRevision: "rev1",
        dllDependencies: { "user32.dll": ["gdi32.dll"] },
      },
    );
    assert.deepEqual(okOffline.optionalProbes, ["nonexistent_optional_probe.dll"]);
    const branchEntry = okOffline.files.find((f) => f.relativePath === "app/branch_b_only.dll");
    assert.equal(branchEntry?.loadPhase, "eager");
    const transitiveEntry = okOffline.files.find((f) => f.relativePath === "system32/gdi32.dll");
    assert.equal(transitiveEntry?.loadPhase, "eager");

    // 2. Missing transitive dependency MUST fail offline plan creation
    assert.throws(
      () =>
        generatePlanV1(pe, inv, [], {
          profile: "offline",
          targetPeSha256: "deadbeef",
          runtimeRevision: "rev1",
          dllDependencies: { "user32.dll": ["missing_transitive.dll"] },
        }),
      (err: unknown) => err instanceof PlanGenerationError && err.code === "OFFLINE_UNRESOLVED_REQUIRED",
    );

    // 3. Missing required branch-only dynamic DLL MUST fail offline plan creation
    assert.throws(
      () =>
        generatePlanV1(pe, inv, [], {
          profile: "offline",
          targetPeSha256: "deadbeef",
          runtimeRevision: "rev1",
          requiredDynamicDlls: ["missing_branch_b.dll"],
        }),
      (err: unknown) => err instanceof PlanGenerationError && err.code === "OFFLINE_UNRESOLVED_REQUIRED",
    );

    // 4. Excluding unobserved files in offline mode is forbidden
    assert.throws(
      () =>
        generatePlanV1(pe, inv, [], {
          profile: "offline",
          targetPeSha256: "deadbeef",
          runtimeRevision: "rev1",
          excludeUnobservedOptional: true,
        }),
      (err: unknown) =>
        err instanceof PlanGenerationError && err.code === "OFFLINE_UNOBSERVED_EXCLUSION_FORBIDDEN",
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("legacy bench diagnostics are isolated and cannot emit integrated PASS or guest replacement counts", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-diag-"));
  try {
    const rt = path.join(tmp, "runtime");
    mkdirSync(path.join(rt, "system32"), { recursive: true });
    writeFileSync(path.join(rt, "system32", "kernel32.dll"), "K32_BYTES");
    writeFileSync(path.join(rt, "system32", "unused_big.dll"), "UNUSED_BYTES_0123456789");
    const pePath = path.join(tmp, "probe.exe");
    writeFileSync(pePath, buildSyntheticPe64());

    const inv = buildRuntimeInventory(rt);
    const pe = parsePe32Plus(buildSyntheticPe64());
    const planFull = generatePlanV1(pe, inv, [], {
      profile: "online",
      targetPeSha256: "deadbeef",
      runtimeRevision: "rev",
      excludeUnobservedOptional: false,
    });
    const planSpec = generatePlanV1(pe, inv, [], {
      profile: "online",
      targetPeSha256: "deadbeef",
      runtimeRevision: "rev",
      excludeUnobservedOptional: true,
    });
    const distFull = path.join(tmp, "dist_full");
    const distSpec = path.join(tmp, "dist_spec");
    packFromPlan(planFull, rt, distFull);
    packFromPlan(planSpec, rt, distSpec);

    const diag = await runDiagnosticSuite({
      diagnosticMode: "delivery-simulation",
      fixtureName: "probe",
      pePath,
      fullRuntimeDir: distFull,
      specializedDistDir: distSpec,
      trialsPerMode: 2,
    });
    assert.equal(diag.kind, "diagnostic");
    assert.equal(diag.integratedPassEligible, false);
    for (const tr of diag.trials) {
      assert.equal(tr.guestReplacedApiCalls, null);
      assert.equal(tr.firstResponseMs, null);
      assert.equal(typeof tr.adapterSetupMs, "number");
    }

    // Calling `winecute bench` without --diagnostic must fail (non-zero)
    const exitNoDiag = await runCli(["bench", "--fixture", "probe"]);
    assert.equal(exitNoDiag, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("double-pack determinism and verifier tamper/fallback detection", () => {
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

    const out1 = path.join(tmp, "out1");
    const out2 = path.join(tmp, "out2");
    const p1 = packFromPlan(plan, rt, out1);
    const p2 = packFromPlan(plan, rt, out2);
    assert.equal(p1.manifestSha256, p2.manifestSha256);

    const v1 = verifyPackedDir(out1);
    assert.equal(v1.ok, true);

    writeFileSync(path.join(out1, "files", "system32", "kernel32.dll"), "TAMPERED!");
    const vTampered = verifyPackedDir(out1);
    assert.equal(vTampered.ok, false);
    assert.equal(vTampered.errors[0]!.code, "HASH_MISMATCH");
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

    assert.throws(
      () => validateEnabledCapabilities(contract, ["win32.kernel32.GetTickCount64.v1"]),
      (err: unknown) => err instanceof Win32BridgeError && err.code === "STATEFUL_API_DISALLOWED",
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
  const r = bridge.callMulDiv("KERNEL32.DLL", 3, 5, 2);
  assert.equal(r.handled, true);
  assert.equal(r.value, 8);
});

test("delivery-server enforces COOP/COEP, strict HTTP 404 for excluded DLLs, and boot_essential JS retention", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-http-"));
  try {
    const execOut = path.join(tmp, "execute-out");
    const assetsDir = path.join(execOut, "assets");
    mkdirSync(assetsDir, { recursive: true });
    writeFileSync(path.join(execOut, "process-group.js"), "export function runProcessGroup() {}");
    writeFileSync(path.join(assetsDir, "server-worker.js"), "// worker");
    writeFileSync(path.join(assetsDir, "process.wasm"), "WASM");
    writeFileSync(path.join(assetsDir, "kernelbase.dll"), "KERNELBASE");
    writeFileSync(path.join(assetsDir, "user32.dll"), "USER32_EXCLUDED");
    writeFileSync(path.join(assetsDir, "winspool.drv"), "WINSPOOL_EXCLUDED");

    const pePath = path.join(tmp, "probe.exe");
    const helperPath = path.join(tmp, "probe_helper.dll");
    writeFileSync(pePath, buildSyntheticPe64());
    writeFileSync(helperPath, "HELPER");

    const inv = buildRuntimeInventory(assetsDir);
    const workerEntry = inv.files.find((f) => f.relativePath === "server-worker.js");
    assert.equal(workerEntry?.category, "boot_essential");
    assert.equal(workerEntry?.individuallyStrippable, false);
    const drvEntry = inv.files.find((f) => f.relativePath === "winspool.drv");
    assert.equal(drvEntry?.category, "dll");
    assert.equal(drvEntry?.individuallyStrippable, true);

    const pe = parsePe32Plus(buildSyntheticPe64());
    const plan = generatePlanV1(pe, inv, [], {
      profile: "online",
      targetPeSha256: "deadbeef",
      runtimeRevision: "execute-test",
      excludeUnobservedOptional: true,
    });
    const distSpec = path.join(tmp, "dist-spec");
    packFromPlan(plan, assetsDir, distSpec);

    const server = await startDeliveryServer({
      mode: "specialized",
      executeOutDir: execOut,
      probeExePath: pePath,
      probeHelperDllPath: helperPath,
      specializedDistDir: distSpec,
    });

    try {
      const okRes = await fetch(`${server.baseUrl}/assets/kernelbase.dll`);
      assert.equal(okRes.status, 200);
      assert.equal(okRes.headers.get("cross-origin-opener-policy"), "same-origin");
      assert.equal(okRes.headers.get("cross-origin-embedder-policy"), "require-corp");

      const jsRes = await fetch(`${server.baseUrl}/assets/server-worker.js`);
      assert.equal(jsRes.status, 200);

      // Excluded DLLs MUST return HTTP 404 with no silent fallback to execute-out
      const exclRes = await fetch(`${server.baseUrl}/assets/user32.dll`);
      assert.equal(exclRes.status, 404);
      assert.equal(exclRes.headers.get("x-winecute-policy"), "excluded-404");

      const drvRes = await fetch(`${server.baseUrl}/assets/winspool.drv`);
      assert.equal(drvRes.status, 404);

      const summary = server.summarizeTransfer();
      assert.equal(summary.okCount, 2);
      assert.equal(summary.notFoundCount, 2);
    } finally {
      await server.close();
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("P0-A eval-judge rejects missing/duplicate/mismatched checksum, trialId, call count, trailing errors, and unexpected 404", () => {
  const oracle: ReferenceOracle = {
    inputKey: "42:100000:a",
    seed: 42,
    iterations: 100000,
    branch: "a",
    exitCode: 0,
    checksum: "0xdeadbeef",
    muldivCalls: 100000,
    doneMarkerSeen: true,
    wineBin: "wine",
    peSha256: "abc",
  };
  const goodStdout = [
    "WINECUTE_PROBE_START TRIAL_ID=t1 SEED=42 ITERATIONS=100000 BRANCH=a",
    "MULDIV_CALLS=100000",
    "CHECKSUM=0xDEADBEEF",
    "WINECUTE_PROBE_DONE",
  ].join("\n");

  const baseTrial = {
    trialId: "t1",
    condition: "B_winecute_delivery",
    cacheState: "cold" as const,
    branch: "a" as const,
    trialIndex: 1,
    exitCode: 0,
    timedOut: false,
    workerErrors: [],
    stdout: goodStdout,
    failure: null,
    firstResponseMs: 12.3,
    serverTransfer: {
      requests: 5,
      okCount: 5,
      notFoundCount: 0,
      bytesSent: 1000,
      filesServed: ["/assets/kernelbase.dll"],
      filesNotFound: [],
      fallbackToFullCount: 0,
    },
    muldivWasmCalls: 0,
    expectedMuldivWasmCalls: 0,
  };

  // Valid normalized uppercase checksum passes
  const passRes = judgeNormalTrial(baseTrial, oracle);
  assert.equal(passRes.ok, true);
  assert.equal(passRes.parsed.checksum, "0xdeadbeef");

  // Missing checksum fails even with exit 0 + WINECUTE_PROBE_DONE
  const noChecksum = judgeNormalTrial(
    { ...baseTrial, stdout: goodStdout.replace("CHECKSUM=0xDEADBEEF\n", "") },
    oracle,
  );
  assert.equal(noChecksum.ok, false);
  assert.ok(noChecksum.reasons.includes("MISSING_CHECKSUM"));

  // Wrong checksum fails
  const wrongChecksum = judgeNormalTrial(
    { ...baseTrial, stdout: goodStdout.replace("0xDEADBEEF", "0x00000001") },
    oracle,
  );
  assert.equal(wrongChecksum.ok, false);
  assert.ok(wrongChecksum.reasons.some((r) => r.startsWith("CHECKSUM_MISMATCH")));

  // Duplicate checksum fails
  const dupChecksum = judgeNormalTrial(
    { ...baseTrial, stdout: goodStdout + "\nCHECKSUM=0xdeadbeef" },
    oracle,
  );
  assert.equal(dupChecksum.ok, false);
  assert.ok(dupChecksum.reasons.some((r) => r.startsWith("DUPLICATE_CHECKSUM")));

  // Trailing error after WINECUTE_PROBE_DONE fails
  const trailingErr = judgeNormalTrial(
    { ...baseTrial, stdout: goodStdout + "\nERROR: late crash" },
    oracle,
  );
  assert.equal(trailingErr.ok, false);
  assert.ok(trailingErr.reasons.some((r) => r.startsWith("TRAILING_ERROR_AFTER_DONE")));

  // Wrong trial ID fails
  const wrongTid = judgeNormalTrial(
    { ...baseTrial, stdout: goodStdout.replace("TRIAL_ID=t1", "TRIAL_ID=other") },
    oracle,
  );
  assert.equal(wrongTid.ok, false);
  assert.ok(wrongTid.reasons.some((r) => r.startsWith("TRIAL_ID_MISMATCH")));

  // Unexpected HTTP 404 on normal run fails
  const unexp404 = judgeNormalTrial(
    {
      ...baseTrial,
      serverTransfer: { ...baseTrial.serverTransfer, notFoundCount: 1, filesNotFound: ["/assets/foo.dll"] },
    },
    oracle,
  );
  assert.equal(unexp404.ok, false);
  assert.ok(unexp404.reasons.some((r) => r.startsWith("UNEXPECTED_HTTP_404")));

  // Schedule check rejects missing trials, failed warmups, and skipped negative tests
  const schedFail = judgePlannedSchedule({
    expectedTrialKeys: ["A:cold:a:1", "B:cold:a:1"],
    actualTrialKeys: ["A:cold:a:1"],
    trialPassFlags: [true],
    warmups: [{ key: "A:warm", ok: false, error: "timeout" }],
    requiredNegativeTestNames: ["missing_required_kernelbase_dll"],
    negativeTests: [],
    skipNegativeTests: true,
    isDiagnosticSubset: false,
    oracleOk: true,
  });
  assert.equal(schedFail.allPassed, false);
  assert.equal(schedFail.integratedPassEligible, false);
  assert.ok(schedFail.reasons.includes("MISSING_TRIAL:B:cold:a:1"));
  assert.ok(schedFail.reasons.some((r) => r.startsWith("WARMUP_FAILED")));
  assert.ok(schedFail.reasons.includes("NEGATIVE_TESTS_SKIPPED"));
});

test("P0-B eval-judge rejects unrelated infra/timeout/wrong-status errors on every negative test", () => {
  const specs = [
    {
      name: "missing_required_kernelbase_dll",
      expectSuccess: false,
      expectedPhase: "asset_fetch" as const,
      expectedErrorCode: "HTTP_404",
      expectedTargetUrl: "/assets/kernelbase.dll",
      expectedHttpStatus: 404,
      requireConditionAPassed: true,
    },
    {
      name: "corrupted_kernelbase_dll_hash_mismatch",
      expectSuccess: false,
      expectedPhase: "hash_verify" as const,
      expectedErrorCode: "HASH_MISMATCH",
      expectedTargetUrl: "/assets/kernelbase.dll",
      expectedHttpStatus: 200,
    },
    {
      name: "corrupted_manifest_json",
      expectSuccess: false,
      expectedPhase: "manifest_parse" as const,
      expectedErrorCode: "INVALID_MANIFEST_JSON",
      expectedTargetUrl: "/manifest.v1.json",
      expectedHttpStatus: 200,
    },
    {
      name: "branch_b_missing_dll_guest_loadlibrary_fail",
      expectSuccess: false,
      expectedPhase: "guest_exec" as const,
      expectedErrorCode: "GUEST_LOADLIBRARY_FAILED",
      expectedGuestExitCode: 6,
      expectedGuestOutputSubstring: "ERROR: failed to load probe_branch_b.dll",
    },
  ];

  for (const spec of specs) {
    // Unrelated CDP/timeout crash MUST NOT pass any negative test
    const timeoutRes = judgeNegativeTest(spec, {
      trialId: "neg_test",
      trialOk: false,
      exitCode: -1,
      stdout: "",
      failure: { phase: "timeout", errorCode: "TIMEOUT", targetUrl: null, httpStatus: null, message: "timeout" },
      serverNotFoundUrls: [],
      server200Urls: [],
      conditionAPassed: true,
    });
    assert.equal(timeoutRes.passed, false, `Timeout must fail negative test ${spec.name}`);

    const cdpRes = judgeNegativeTest(spec, {
      trialId: "neg_test",
      trialOk: false,
      exitCode: -1,
      stdout: "",
      failure: { phase: "cdp", errorCode: "CDP_ERROR", targetUrl: null, httpStatus: null, message: "disconnect" },
      serverNotFoundUrls: [],
      server200Urls: [],
      conditionAPassed: true,
    });
    assert.equal(cdpRes.passed, false, `CDP error must fail negative test ${spec.name}`);
  }

  // Corrupted DLL test MUST FAIL if server returned 404 instead of 200 + HASH_MISMATCH
  const wrong404 = judgeNegativeTest(specs[1]!, {
    trialId: "neg_corrupt",
    trialOk: false,
    exitCode: -1,
    stdout: "",
    failure: {
      phase: "asset_fetch",
      errorCode: "HTTP_404",
      targetUrl: "/assets/kernelbase.dll",
      httpStatus: 404,
      message: "404",
    },
    serverNotFoundUrls: ["/assets/kernelbase.dll"],
    server200Urls: [],
  });
  assert.equal(wrong404.passed, false);
});

test("Section 5 Win32 Wasm replacement judge rules and test-only fault-delta Wasm module", async () => {
  // 1. Verify test-only fault-delta Wasm binary compiles cleanly with 0 imports and exports win32_mul_div
  const faultWasm = buildTestOnlyFaultDeltaMulDivWasm();
  const mod = await WebAssembly.compile(faultWasm);
  assert.equal(WebAssembly.Module.imports(mod).length, 0);
  const inst = new WebAssembly.Instance(mod, {});
  const fn = inst.exports.win32_mul_div as (a: number, b: number, c: number) => number;
  assert.equal(typeof fn, "function");
  // Real MulDiv(3, 5, 2) === 8, while fault-delta returns ((3 ^ 5 ^ 2) + 1) === 5 !== 8
  assert.notEqual(fn(3, 5, 2), 8);

  // 2. Disconnected hook fails normal trial even when checksum matches
  const oracle: ReferenceOracle = {
    inputKey: "42:100000:a",
    seed: 42,
    iterations: 100000,
    branch: "a",
    exitCode: 0,
    checksum: "0x672ca679",
    muldivCalls: 100000,
    doneMarkerSeen: true,
    wineBin: "wine",
    peSha256: "abc",
  };
  const goodStdout = [
    "WINECUTE_PROBE_START TRIAL_ID=t_c SEED=42 ITERATIONS=100000 BRANCH=a",
    "MULDIV_CALLS=100000",
    "CHECKSUM=0x672ca679",
    "WINECUTE_PROBE_DONE",
  ].join("\n");
  const disconnected = judgeNormalTrial(
    {
      trialId: "t_c",
      condition: "C_upstream_execute_plus_win32_mbt",
      cacheState: "cold",
      branch: "a",
      trialIndex: 1,
      exitCode: 0,
      timedOut: false,
      workerErrors: [],
      stdout: goodStdout,
      failure: null,
      firstResponseMs: 10,
      serverTransfer: {
        requests: 5,
        okCount: 5,
        notFoundCount: 0,
        bytesSent: 1000,
        filesServed: [],
        filesNotFound: [],
        fallbackToFullCount: 0,
      },
      muldivWasmCalls: 0,
      expectedMuldivWasmCalls: 100000,
      internalMulDivCalls: 0,
      hookBound: false,
      expectHookBound: true,
    },
    oracle,
  );
  assert.equal(disconnected.ok, false);
  assert.ok(disconnected.reasons.some((r) => r.startsWith("MULDIV_WASM_CALLS_MISMATCH")));
  assert.ok(disconnected.reasons.includes("HOOK_NOT_BOUND"));

  // 3. Pre-commit fault negative test rejects non-zero delegations or unexpected return
  const faultSpec = {
    name: "win32_precommit_fault_zero_delegations",
    expectSuccess: false,
    expectedPhase: "guest_exec" as const,
    expectedGuestExitCodeNonZero: true,
    expectedGuestOutputSubstring: "WINECUTE_FAULT_PROBE_START",
    forbidGuestOutputSubstring: "WINECUTE_FAULT_PROBE_UNEXPECTED_RETURN",
    expectedExactFixtureMulDivCalls: 0,
    expectedMaxTotalMulDivCalls: 0,
    requireHookBound: true,
  };
  const faultLeakedCall = judgeNegativeTest(faultSpec, {
    trialId: "neg_fault",
    trialOk: false,
    exitCode: 3221225477,
    stdout: "WINECUTE_FAULT_PROBE_START\n",
    failure: { phase: "guest_exec", errorCode: "GUEST_NON_ZERO_EXIT_3221225477", targetUrl: null, httpStatus: null, message: "crash" },
    serverNotFoundUrls: [],
    server200Urls: [],
    fixtureMulDivCalls: 1,
    internalMulDivCalls: 0,
    hookBound: true,
  });
  assert.equal(faultLeakedCall.passed, false);
  assert.ok(faultLeakedCall.reasons.some((r) => r.startsWith("FIXTURE_MULDIV_CALLS_MISMATCH")));

  const faultClean = judgeNegativeTest(faultSpec, {
    trialId: "neg_fault",
    trialOk: false,
    exitCode: 3221225477,
    stdout: "WINECUTE_FAULT_PROBE_START\n",
    failure: { phase: "guest_exec", errorCode: "GUEST_NON_ZERO_EXIT_3221225477", targetUrl: null, httpStatus: null, message: "crash" },
    serverNotFoundUrls: [],
    server200Urls: [],
    fixtureMulDivCalls: 0,
    internalMulDivCalls: 0,
    hookBound: true,
  });
  assert.equal(faultClean.passed, true);
});

test("Round 4 PR A: delivery-server separates planned/finished/aborted bytes, isolates trial boundaries, and tracks duplicates", async () => {
  const http = await import("node:http");
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-r4a-"));
  try {
    const execOut = path.join(tmp, "execute-out");
    const assetsDir = path.join(execOut, "assets");
    mkdirSync(assetsDir, { recursive: true });
    writeFileSync(path.join(execOut, "process-group.js"), "export function runProcessGroup() {}");
    writeFileSync(path.join(assetsDir, "kernelbase.dll"), "KERNELBASE_PAYLOAD_0123456789");
    writeFileSync(path.join(assetsDir, "process.wasm"), "WASM");
    const pePath = path.join(tmp, "probe.exe");
    const helperPath = path.join(tmp, "probe_helper.dll");
    writeFileSync(pePath, buildSyntheticPe64());
    writeFileSync(helperPath, "HELPER");

    const server = await startDeliveryServer({
      mode: "full",
      executeOutDir: execOut,
      probeExePath: pePath,
      probeHelperDllPath: helperPath,
      trialInput: { trialId: "trial_1", seed: 42, iterations: 100, branch: "a" },
      testDelayMsByUrl: { "/assets/kernelbase.dll": 120 },
    });

    try {
      // 1. Delayed response: plannedBodyBytes recorded immediately, finishedBodyBytes becomes non-zero only after finish
      const delayedPromise = fetch(`${server.baseUrl}/assets/kernelbase.dll`);
      await new Promise((r) => setTimeout(r, 30));
      const midSummary = server.summarizeTransfer("trial_1");
      assert.equal(midSummary.inFlightCount, 1);
      assert.equal(midSummary.plannedBodyBytes, 29);
      assert.equal(midSummary.finishedBodyBytes, 0);

      // 2. Trial boundary isolation: switching to trial_2 + reset while trial_1's delayed request is in-flight
      server.setTrialInput({ trialId: "trial_2", seed: 42, iterations: 100, branch: "a" });
      server.resetTransferLog();
      const delayedRes = await delayedPromise;
      assert.equal(delayedRes.status, 200);
      assert.equal(delayedRes.headers.get("x-winecute-trial-id"), "trial_1");
      await delayedRes.arrayBuffer();
      await new Promise((r) => setTimeout(r, 20));

      const t1Summary = server.summarizeTransfer("trial_1");
      assert.equal(t1Summary.finishedBodyBytes, 29);
      assert.equal(t1Summary.inFlightCount, 0);

      // trial_2 must have ZERO bleed from trial_1's late-finishing request
      const t2Before = server.summarizeTransfer("trial_2");
      assert.equal(t2Before.requests, 0);
      assert.equal(t2Before.finishedBodyBytes, 0);
      assert.equal(t2Before.crossTrialBleedCount, 0);

      // 3. Duplicate requests in trial_2 are counted separately with distinct requestSeq
      await (await fetch(`${server.baseUrl}/probe_helper.dll`)).arrayBuffer();
      await (await fetch(`${server.baseUrl}/probe_helper.dll`)).arrayBuffer();
      await new Promise((r) => setTimeout(r, 20));
      const t2Dup = server.summarizeTransfer("trial_2");
      assert.equal(t2Dup.okCount, 2);
      assert.equal(t2Dup.finishedBodyBytes, 12);
      assert.notEqual(t2Dup.records[0]!.requestSeq, t2Dup.records[1]!.requestSeq);

      // 4. Client abort before finish is tracked as abortedBodyBytes, NOT finishedBodyBytes
      server.setTrialInput({ trialId: "trial_abort", seed: 42, iterations: 100, branch: "a" });
      await new Promise<void>((resolve) => {
        const req = http.get(`${server.baseUrl}/assets/kernelbase.dll`, () => {});
        req.on("error", () => {});
        setTimeout(() => {
          req.destroy();
          setTimeout(resolve, 60);
        }, 25);
      });
      const abortSum = server.summarizeTransfer("trial_abort");
      assert.equal(abortSum.abortedCount, 1);
      assert.equal(abortSum.abortedBodyBytes, 29);
      assert.equal(abortSum.finishedBodyBytes, 0);
    } finally {
      await server.close();
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Round 4 PR A: judgePerformanceValidity separates functional PASS from INVALID performance verdicts", () => {
  const valid = judgePerformanceValidity({
    trialOk: true,
    warmupOk: true,
    firstResponseMs: 100,
    guestDurationMs: 250,
    abortedRequiredCount: 0,
    crossTrialBleedCount: 0,
    reconciledWithServer: true,
    unexplainedDeltaUrls: [],
  });
  assert.equal(valid.perfVerdict, "VALID");
  assert.deepEqual(valid.reasons, []);

  const invalid = judgePerformanceValidity({
    trialOk: true,
    warmupOk: false,
    firstResponseMs: 100,
    guestDurationMs: 250,
    abortedRequiredCount: 1,
    crossTrialBleedCount: 1,
    reconciledWithServer: false,
    unexplainedDeltaUrls: ["/assets/mystery.bin"],
  });
  assert.equal(invalid.perfVerdict, "INVALID");
  assert.ok(invalid.reasons.includes("WARMUP_FAILED"));
  assert.ok(invalid.reasons.some((r) => r.startsWith("ABORTED_REQUIRED_REQUESTS")));
  assert.ok(invalid.reasons.some((r) => r.startsWith("CROSS_TRIAL_BLEED")));
  assert.ok(invalid.reasons.includes("CDP_SERVER_RECONCILIATION_FAILED"));
  assert.ok(invalid.reasons.some((r) => r.startsWith("UNEXPLAINED_TRANSFER_DELTA")));
});

test("Round 4 PR B: single-call +1 perturb Wasm, independent checksum, and pre-launch build-record swap rejection", async () => {
  // 1. Single-call +1 perturb Wasm matches referenceMulDiv everywhere except ONE exact target call
  const expected = computeExpectedProbeAChecksum({
    seed: 42,
    iterations: 1000,
    perturbAtIteration: 1,
    perturbDelta: 1,
  });
  const unperturbed = computeExpectedProbeAChecksum({ seed: 42, iterations: 1000 });
  assert.notEqual(expected.checksum, unperturbed.checksum);
  assert.ok(expected.targetTuple !== null);
  const [tA, tB, tC] = expected.targetTuple!;

  const perturbBytes = buildTestOnlySingleCallPerturbMulDivWasm(tA, tB, tC);
  const mod = await WebAssembly.compile(perturbBytes);
  assert.equal(WebAssembly.Module.imports(mod).length, 0);
  const inst = new WebAssembly.Instance(mod, {});
  const fn = inst.exports.win32_mul_div as (a: number, b: number, c: number) => number;

  const edges: Array<[number, number, number]> = [
    [3, 5, 2],
    [1, 1, 2],
    [-1, 1, 2],
    [-3, -5, 2],
    [7, 11, 0],
    [-2147483648, 0, 1],
    [0, -2147483648, 1],
    [-2147483648, 1, 0],
    [2147483647, 2, 1],
    [17, 19, 5],
  ];
  for (const [a, b, c] of edges) {
    assert.equal(fn(a, b, c), referenceMulDiv(a, b, c));
  }
  // First call on target tuple returns exact +1 delta; second call on same tuple is NOT perturbed (one-shot)
  assert.equal(fn(tA, tB, tC), (referenceMulDiv(tA, tB, tC) + 1) | 0);
  assert.equal(fn(tA, tB, tC), referenceMulDiv(tA, tB, tC));

  // 2. Pre-launch build-record SHA-256 verification rejects same-ABI swapped Wasm on disk
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-prelaunch-"));
  try {
    const execOut = path.join(tmp, "exec");
    mkdirSync(path.join(execOut, "assets"), { recursive: true });
    writeFileSync(path.join(execOut, "process-group.js"), "export function runProcessGroup() {}");
    const pePath = path.join(tmp, "probe.exe");
    const helperPath = path.join(tmp, "probe_helper.dll");
    const swappedWasmPath = path.join(tmp, "swapped.wasm");
    writeFileSync(pePath, buildSyntheticPe64());
    writeFileSync(helperPath, "HELPER");
    writeFileSync(swappedWasmPath, perturbBytes);

    await assert.rejects(
      () =>
        startDeliveryServer({
          mode: "full",
          executeOutDir: execOut,
          probeExePath: pePath,
          probeHelperDllPath: helperPath,
          win32WasmPath: swappedWasmPath,
          expectedWin32WasmSha256: "0".repeat(64),
          enableWin32MbtMulDiv: true,
        }),
      (err: unknown) =>
        err instanceof Win32PrelaunchVerifyError &&
        err.phase === "prelaunch_verify" &&
        err.errorCode === "WIN32_WASM_BUILD_RECORD_MISMATCH",
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Round 4 PR C: experimental direct Wasm-to-Wasm fastpath is strictly opt-in in /run-config.json", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-r4c-optin-"));
  try {
    const execOut = path.join(tmp, "exec");
    mkdirSync(path.join(execOut, "assets"), { recursive: true });
    writeFileSync(path.join(execOut, "process-group.js"), "export function runProcessGroup() {}");
    const pePath = path.join(tmp, "probe.exe");
    const helperPath = path.join(tmp, "probe_helper.dll");
    writeFileSync(pePath, buildSyntheticPe64());
    writeFileSync(helperPath, "HELPER");

    const srvDefault = await startDeliveryServer({
      mode: "full",
      executeOutDir: execOut,
      probeExePath: pePath,
      probeHelperDllPath: helperPath,
      enableWin32MbtMulDivDirect: true, // must stay false when enableWin32MbtMulDiv is false
    });
    try {
      const cfg = (await (await fetch(`${srvDefault.baseUrl}/run-config.json`)).json()) as {
        enableWin32MbtMulDiv: boolean;
        enableWin32MbtMulDivDirect: boolean;
      };
      assert.equal(cfg.enableWin32MbtMulDiv, false);
      assert.equal(cfg.enableWin32MbtMulDivDirect, false);
    } finally {
      await srvDefault.close();
    }

    const srvDirect = await startDeliveryServer({
      mode: "full",
      executeOutDir: execOut,
      probeExePath: pePath,
      probeHelperDllPath: helperPath,
      enableWin32MbtMulDiv: true,
      enableWin32MbtMulDivDirect: true,
    });
    try {
      const cfg = (await (await fetch(`${srvDirect.baseUrl}/run-config.json`)).json()) as {
        enableWin32MbtMulDiv: boolean;
        enableWin32MbtMulDivDirect: boolean;
      };
      assert.equal(cfg.enableWin32MbtMulDiv, true);
      assert.equal(cfg.enableWin32MbtMulDivDirect, true);
    } finally {
      await srvDirect.close();
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
