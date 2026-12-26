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
  judgeDiagnostics,
  judgeNegativeTest,
  judgeNormalTrial,
  judgePerformanceValidity,
  judgePlannedSchedule,
  parseAndValidateProbeOutput,
} from "../src/browser/eval-judge.ts";
import type { ReferenceOracle } from "../src/browser/eval-judge.ts";
import {
  buildBalancedSweepSchedule,
  classifyTransferUrl,
  computeExclusiveTransferBreakdown,
  computePairedEffectDecomposition,
  computePairedSweepStats,
  computeSameNConditionComparisons,
  normalizeTransferPathname,
  reaggregateEvalReport,
  summarizeColdStartupBreakdowns,
  summarizeConditionGroups,
} from "../src/browser/eval-stats.ts";
import type { ColdStartupBreakdown, SweepTrialRecord, TrialStatsInput } from "../src/browser/eval-stats.ts";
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

function makeSyntheticTrial(overrides: Partial<TrialStatsInput> = {}): TrialStatsInput {
  const baseRecords = overrides.serverTransfer?.records ?? [
    {
      url: "/run-config.json?trial=1",
      status: 200,
      plannedBodyBytes: 400,
      finishedBodyBytes: 400,
      completed: true,
      aborted: false,
      acceptedAtEpochMs: 10,
      finishedAtEpochMs: 15,
    },
    {
      url: "/assets/kernelbase.dll",
      status: 200,
      plannedBodyBytes: 500000,
      finishedBodyBytes: 500000,
      completed: true,
      aborted: false,
      acceptedAtEpochMs: 20,
      finishedAtEpochMs: 40,
    },
  ];
  const bd = computeExclusiveTransferBreakdown(baseRecords);
  return {
    trialId: "t_1",
    condition: "A_upstream_execute_standard",
    executeVariant: "patched_hook_disabled",
    cacheState: "cold",
    trialIndex: 1,
    ok: true,
    judgmentReasons: [],
    perfVerdict: "VALID",
    perfInvalidReasons: [],
    checksum: "0xdeadbeef",
    fixtureMulDivCalls: 0,
    internalMulDivCalls: 0,
    deliveryPrepMs: 10,
    firstResponseMs: 50,
    guestDurationMs: 200,
    totalWallClockMs: 500,
    networkSettledMs: 550,
    serverTransfer: {
      finishedBodyBytes: bd.completedBodyBytes,
      variableControlBytes: bd.controlCompletedBytes,
      fixedAssetFinishedBytes: bd.completedBodyBytes - bd.controlCompletedBytes,
      completedBodyBytes: bd.completedBodyBytes,
      controlCompletedBytes: bd.controlCompletedBytes,
      asyncPulmuCompletedBytes: bd.asyncPulmuCompletedBytes,
      otherAssetsCompletedBytes: bd.otherAssetsCompletedBytes,
      classificationInvariantOk: bd.classificationInvariantOk,
      records: baseRecords,
    },
    browserTransfer: {
      encodedBytesWithHeaders: bd.completedBodyBytes + 200,
      cachedRequests: 0,
    },
    ...overrides,
  };
}

test("Round 5 PR A: mutually exclusive transfer classification handles query strings, refetches, non-200, aborted, and post-finish", () => {
  assert.equal(normalizeTransferPathname("/run-config.json?trial=9&v=2"), "/run-config.json");
  assert.equal(classifyTransferUrl("/run-config.json?trial=9"), "control");
  assert.equal(classifyTransferUrl("/assets/pulmu-x86_64.bin?cache=1"), "asyncPulmu");
  assert.equal(classifyTransferUrl("/assets/kernelbase.dll?v=1"), "otherAssets");

  const records = [
    // control
    { url: "/run-config.json?t=1", status: 200, plannedBodyBytes: 420, finishedBodyBytes: 420, completed: true, aborted: false, finishedAtEpochMs: 10 },
    // asyncPulmu with query string
    { url: "/assets/pulmu-x86_64.bin?v=1", status: 200, plannedBodyBytes: 927954, finishedBodyBytes: 927954, completed: true, aborted: false, finishedAtEpochMs: 120 },
    // otherAssets + duplicate refetch with different query string
    { url: "/assets/kernelbase.dll?a=1", status: 200, plannedBodyBytes: 100000, finishedBodyBytes: 100000, completed: true, aborted: false, finishedAtEpochMs: 30 },
    { url: "/assets/kernelbase.dll?a=2", status: 200, plannedBodyBytes: 100000, finishedBodyBytes: 100000, completed: true, aborted: false, finishedAtEpochMs: 60 },
    // non-200 completed (must NOT enter completedBodyBytes)
    { url: "/assets/d3d9.dll", status: 404, plannedBodyBytes: 50, finishedBodyBytes: 50, completed: true, aborted: false, finishedAtEpochMs: 40 },
    // aborted 200 (must NOT enter completedBodyBytes)
    { url: "/assets/user32.dll", status: 200, plannedBodyBytes: 80000, finishedBodyBytes: 0, completed: false, aborted: true, finishedAtEpochMs: null },
    // still in-flight 200 (must NOT enter completedBodyBytes)
    { url: "/assets/gdi32.dll", status: 200, plannedBodyBytes: 60000, finishedBodyBytes: 0, completed: false, aborted: false, finishedAtEpochMs: null },
  ];

  const full = computeExclusiveTransferBreakdown(records);
  assert.equal(full.classificationInvariantOk, true);
  assert.equal(full.completedRequests, 4);
  assert.equal(full.controlCompletedBytes, 420);
  assert.equal(full.asyncPulmuCompletedBytes, 927954);
  assert.equal(full.otherAssetsCompletedBytes, 200000);
  assert.equal(full.completedBodyBytes, 420 + 927954 + 200000);
  assert.equal(full.non200CompletedBytes, 50);
  assert.equal(full.abortedBodyBytes, 80000);
  assert.equal(full.inFlightPlannedBytes, 60000);
  assert.equal(full.duplicateCompletedUrlCount, 1);

  // Cutoff before post-finish asyncPulmu excludes pulmu from that window
  const beforePulmu = computeExclusiveTransferBreakdown(records, 80);
  assert.equal(beforePulmu.classificationInvariantOk, true);
  assert.equal(beforePulmu.asyncPulmuCompletedBytes, 0);
  assert.equal(beforePulmu.completedBodyBytes, 420 + 200000);
});

test("Round 5 PR A: invalid/failed trials are excluded, all-invalid yields null (never 0), valid slow trials are retained", () => {
  const trials: TrialStatsInput[] = [
    // Valid slow trial (must NEVER be dropped as outlier)
    makeSyntheticTrial({ trialId: "a_1", trialIndex: 1, guestDurationMs: 4200, totalWallClockMs: 5000 }),
    makeSyntheticTrial({ trialId: "a_2", trialIndex: 2, guestDurationMs: 210, totalWallClockMs: 510 }),
    // Extreme INVALID trial (must be excluded from summary and recorded in excludedTrials)
    makeSyntheticTrial({
      trialId: "a_3_bad",
      trialIndex: 3,
      ok: true,
      perfVerdict: "INVALID",
      perfInvalidReasons: ["CROSS_TRIAL_BLEED:1"],
      guestDurationMs: 999999,
      totalWallClockMs: 999999,
    }),
    // All-invalid group B (medians MUST be null, never 0)
    makeSyntheticTrial({
      trialId: "b_1_fail",
      condition: "B_winecute_delivery",
      trialIndex: 1,
      ok: false,
      judgmentReasons: ["CHECKSUM_MISMATCH"],
      perfVerdict: "INVALID",
      perfInvalidReasons: ["FUNCTIONAL_TRIAL_FAILED"],
      guestDurationMs: null,
      totalWallClockMs: 888,
    }),
  ];

  const { summary, excludedTrials } = summarizeConditionGroups(trials);
  assert.equal(excludedTrials.length, 2);
  assert.equal(summary["A_upstream_execute_standard:cold"]!.comparisonEligibleCount, 2);
  // Median of [210, 4200] is 2205 — proves valid slow trial was retained and 999999 invalid trial was excluded
  assert.equal(summary["A_upstream_execute_standard:cold"]!.medianGuestDurationMs, 2205);

  const bSum = summary["B_winecute_delivery:cold"]!;
  assert.equal(bSum.comparisonEligibleCount, 0);
  assert.equal(bSum.medianGuestDurationMs, null);
  assert.equal(bSum.medianTotalWallClockMs, null);
  assert.equal(bSum.medianCompletedBodyBytes, null);

  // Paired comparison A->B has 0 valid pairs -> INVALID, all deltas null (never 0)
  const pairs = computePairedEffectDecomposition(trials, undefined, 2);
  const ab = pairs.find(
    (p) => p.fromCondition === "A_upstream_execute_standard" && p.toCondition === "B_winecute_delivery",
  )!;
  assert.equal(ab.comparisonVerdict, "INVALID");
  assert.equal(ab.validPairCount, 0);
  assert.equal(ab.serverFinishedByteDelta, null);
  assert.equal(ab.guestDurationMsDelta, null);
});

test("Round 5 PR A: paired decomposition drops one-sided missing/invalid pairs and separates one-sided asyncPulmu", () => {
  const mkRecords = (withPulmu: boolean, otherBytes: number) => [
    { url: "/run-config.json", status: 200, plannedBodyBytes: 400, finishedBodyBytes: 400, completed: true, aborted: false },
    { url: "/assets/core.dll", status: 200, plannedBodyBytes: otherBytes, finishedBodyBytes: otherBytes, completed: true, aborted: false },
    ...(withPulmu
      ? [{ url: "/assets/pulmu-x86_64.bin", status: 200, plannedBodyBytes: 927954, finishedBodyBytes: 927954, completed: true, aborted: false }]
      : []),
  ];

  const trials: TrialStatsInput[] = [];
  // Rounds 1..3: A has asyncPulmu, C does NOT have asyncPulmu, C adds +5517 B (win32_mbt.wasm)
  for (let r = 1; r <= 3; r++) {
    trials.push(
      makeSyntheticTrial({
        trialId: `A_${r}`,
        condition: "A_upstream_execute_standard",
        trialIndex: r,
        guestDurationMs: 200 + r * 10,
        serverTransfer: {
          finishedBodyBytes: 400 + 500000 + 927954,
          variableControlBytes: 400,
          fixedAssetFinishedBytes: 500000 + 927954,
          records: mkRecords(true, 500000),
        },
      }),
    );
    trials.push(
      makeSyntheticTrial({
        trialId: `C_${r}`,
        condition: "C_upstream_execute_plus_win32_mbt",
        trialIndex: r,
        guestDurationMs: 300 + r * 10,
        serverTransfer: {
          finishedBodyBytes: 400 + 505517,
          variableControlBytes: 400,
          fixedAssetFinishedBytes: 505517,
          records: mkRecords(false, 505517),
        },
      }),
    );
  }
  // Round 4: A exists, C is missing (one-sided missing pair -> dropped)
  trials.push(
    makeSyntheticTrial({
      trialId: "A_4",
      condition: "A_upstream_execute_standard",
      trialIndex: 4,
      guestDurationMs: 240,
      serverTransfer: {
        finishedBodyBytes: 400 + 500000 + 927954,
        variableControlBytes: 400,
        fixedAssetFinishedBytes: 500000 + 927954,
        records: mkRecords(true, 500000),
      },
    }),
  );

  // With minRequiredPairs=3, 3 valid pairs pass and round 4 is dropped
  const pairs3 = computePairedEffectDecomposition(trials, undefined, 3);
  const ac3 = pairs3.find(
    (p) => p.fromCondition === "A_upstream_execute_standard" && p.toCondition === "C_upstream_execute_plus_win32_mbt",
  )!;
  assert.equal(ac3.comparisonVerdict, "VALID");
  assert.equal(ac3.validPairCount, 3);
  assert.equal(ac3.droppedPairCount, 1);
  assert.equal(ac3.pairedAsyncPulmuBytes.medianDelta, -927954);
  assert.equal(ac3.pairedOtherAssetsExclPulmuBytes.medianDelta, 5517);
  assert.equal(ac3.pairedTotalCompletedBytes.medianDelta, 5517 - 927954);
  assert.equal(ac3.pairedGuestDurationMs.medianDelta, 100);
  assert.ok(ac3.urlByteDiffs.some((d) => d.normalizedPath === "/assets/pulmu-x86_64.bin" && d.deltaBytes === -927954));

  // With minRequiredPairs=4, 3 valid pairs -> INVALID
  const pairs4 = computePairedEffectDecomposition(trials, undefined, 4);
  const ac4 = pairs4.find(
    (p) => p.fromCondition === "A_upstream_execute_standard" && p.toCondition === "C_upstream_execute_plus_win32_mbt",
  )!;
  assert.equal(ac4.comparisonVerdict, "INVALID");
  assert.ok(ac4.invalidReasons.some((r) => r.startsWith("INSUFFICIENT_VALID_PAIRS")));
});

test("Round 5 PR A: judgeDiagnostics distinguishes NOT_RUN, PASS, and FAIL on N-sweep-only failures", () => {
  const notRun = judgeDiagnostics({
    requested: false,
    expectedConditions: ["A"],
    expectedIterations: [0, 1000],
    expectedTrialsPerPoint: 2,
    warmups: [],
    points: [],
  });
  assert.equal(notRun.status, "NOT_RUN");
  assert.equal(notRun.passed, null);

  const failSweep = judgeDiagnostics({
    requested: true,
    expectedConditions: ["A"],
    expectedIterations: [0, 1000],
    expectedTrialsPerPoint: 2,
    warmups: [{ key: "DIAG_A:warm", ok: false, error: "timeout" }],
    points: [
      {
        condition: "A",
        iterations: 0,
        expectedMulDivCalls: 10,
        expectedTrialsPerPoint: 2,
        trials: 2,
        passCount: 1,
        validPerfCount: 1,
        medianGuestDurationMs: 100,
        medianTotalWallClockMs: 300,
        guestLoopOverZeroMs: 0,
        nsPerCall: null,
        subTrialIds: ["diag_A_N0_1", "diag_A_N0_1"],
        subTrialFailures: ["diag_A_N0_2:CHECKSUM_MISMATCH"],
      },
      // Missing N=1000 point!
    ],
  });
  assert.equal(failSweep.status, "FAIL");
  assert.equal(failSweep.passed, false);
  assert.ok(failSweep.reasons.some((r) => r.startsWith("DIAG_WARMUP_FAILED")));
  assert.ok(failSweep.reasons.some((r) => r.startsWith("DIAG_TRIAL_FAILED")));
  assert.ok(failSweep.reasons.some((r) => r.startsWith("DIAG_DUPLICATE_TRIAL")));
  assert.ok(failSweep.reasons.some((r) => r.startsWith("DIAG_MISSING_POINT:A:N1000")));
});

test("Round 5 PR A: CLI reaggregate re-computes paired stats from legacy schemaVersion 3 report JSON", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-reagg-"));
  try {
    const legacyReport = {
      schemaVersion: 3,
      timestamp: "2026-12-25T00:00:00Z",
      trials: [
        makeSyntheticTrial({ trialId: "a1", condition: "A_upstream_execute_standard", trialIndex: 1 }),
        makeSyntheticTrial({ trialId: "b1", condition: "B_winecute_delivery", trialIndex: 1, guestDurationMs: 195 }),
      ],
    };
    const inPath = path.join(tmp, "legacy_v3.json");
    const outPath = path.join(tmp, "reagg.json");
    writeFileSync(inPath, JSON.stringify(legacyReport));

    const code = await runCli(["reaggregate", inPath, "--min-pairs", "1", "--out", outPath]);
    assert.equal(code, 0);
    const reagg = reaggregateEvalReport(legacyReport, { minRequiredPairs: 1 });
    assert.equal(reagg.sourceSchemaVersion, 3);
    assert.equal(reagg.legacyObservationCompatibility, "LEGACY_UNOBSERVED_NONTRAP");
    assert.equal(reagg.hasDuplicateTrialKeys, false);
    assert.equal(reagg.allTransferInvariantsOk, true);
    assert.equal(reagg.pairedEffectDecomposition[0]!.comparisonVerdict, "VALID");
    assert.equal(reagg.pairedEffectDecomposition[0]!.pairedGuestDurationMs.medianDelta, -5);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Round 6 Section 4: rejects duplicate rounds, enforces per-metric validity, and distinguishes missing delivery logs from real warm 0B", () => {
  // 1. Duplicate (condition, cacheState, trialIndex) MUST be rejected before Map overwrite
  const dupTrials: TrialStatsInput[] = [
    makeSyntheticTrial({ trialId: "a_1a", condition: "A_upstream_execute_standard", trialIndex: 1, guestDurationMs: 200 }),
    makeSyntheticTrial({ trialId: "a_1b", condition: "A_upstream_execute_standard", trialIndex: 1, guestDurationMs: 250 }),
    makeSyntheticTrial({ trialId: "b_1", condition: "B_winecute_delivery", trialIndex: 1, guestDurationMs: 190 }),
  ];
  const dupPairs = computePairedEffectDecomposition(dupTrials, undefined, 1);
  const dupAb = dupPairs.find(
    (p) => p.fromCondition === "A_upstream_execute_standard" && p.toCondition === "B_winecute_delivery",
  )!;
  assert.equal(dupAb.comparisonVerdict, "INVALID");
  assert.equal(dupAb.validPairCount, 0);
  assert.ok(dupAb.invalidReasons.some((r) => r.startsWith("DUPLICATE_FROM_ROUND")));
  const dupReagg = reaggregateEvalReport({ schemaVersion: 4, trials: dupTrials }, { minRequiredPairs: 1 });
  assert.equal(dupReagg.hasDuplicateTrialKeys, true);
  assert.equal(dupReagg.duplicateTrialKeys.length, 1);
  assert.equal(dupReagg.legacyObservationCompatibility, "LEGACY_UNOBSERVED_NONTRAP");

  // 2. Mixed branches in same pair MUST be rejected
  const mixedBranchTrials: TrialStatsInput[] = [
    makeSyntheticTrial({ trialId: "a_1", condition: "A_upstream_execute_standard", branch: "a", trialIndex: 1 }),
    makeSyntheticTrial({ trialId: "b_1", condition: "B_winecute_delivery", branch: "b", trialIndex: 1 }),
  ];
  const mixedPairs = computePairedEffectDecomposition(mixedBranchTrials, undefined, 1);
  assert.equal(mixedPairs[0]!.comparisonVerdict, "INVALID");
  assert.ok(mixedPairs[0]!.invalidReasons.some((r) => r.startsWith("MIXED_BRANCHES_IN_PAIR")));

  // 3. Per-metric validity: one-sided missing firstResponseMs or non-finite totalWallClockMs marks that metric & overall comparison INVALID
  const metricMissingTrials: TrialStatsInput[] = [
    makeSyntheticTrial({ trialId: "a_1", condition: "A_upstream_execute_standard", trialIndex: 1, firstResponseMs: 50, totalWallClockMs: 500 }),
    makeSyntheticTrial({ trialId: "b_1", condition: "B_winecute_delivery", trialIndex: 1, firstResponseMs: null, totalWallClockMs: Number.NaN }),
  ];
  const metricPairs = computePairedEffectDecomposition(metricMissingTrials, undefined, 1);
  const mAb = metricPairs[0]!;
  assert.equal(mAb.comparisonVerdict, "INVALID");
  assert.equal(mAb.pairedGuestDurationMs.verdict, "VALID");
  assert.equal(mAb.pairedFirstResponseMs.verdict, "INVALID");
  assert.equal(mAb.pairedFirstResponseMs.medianDelta, null);
  assert.equal(mAb.pairedWallClockMs.verdict, "INVALID");
  assert.equal(mAb.pairedWallClockMs.medianDelta, null);
  assert.ok(mAb.invalidReasons.some((r) => r.includes("first_response_ms")));
  assert.ok(mAb.invalidReasons.some((r) => r.includes("wall_clock_ms")));

  // 4. Missing delivery log (cold 0 records / 0 bytes) MUST NOT be treated as 0B -> INVALID transfer metrics
  const missingLogTrials: TrialStatsInput[] = [
    makeSyntheticTrial({
      trialId: "a_1",
      condition: "A_upstream_execute_standard",
      cacheState: "cold",
      trialIndex: 1,
      serverTransfer: {
        finishedBodyBytes: 0,
        variableControlBytes: 0,
        fixedAssetFinishedBytes: 0,
        records: [],
      },
      browserTransfer: { encodedBytesWithHeaders: 0, cachedRequests: 0 },
    }),
    makeSyntheticTrial({
      trialId: "b_1",
      condition: "B_winecute_delivery",
      cacheState: "cold",
      trialIndex: 1,
    }),
  ];
  const missingLogPairs = computePairedEffectDecomposition(missingLogTrials, undefined, 1);
  assert.equal(missingLogPairs[0]!.comparisonVerdict, "INVALID");
  assert.equal(missingLogPairs[0]!.pairedTotalCompletedBytes.verdict, "INVALID");
  assert.equal(missingLogPairs[0]!.pairedTotalCompletedBytes.medianDelta, null);

  // 5. Real warm 0-byte run (warm + records: [] + cachedRequests > 0) IS valid with 0B delta
  const warmZeroTrials: TrialStatsInput[] = [
    makeSyntheticTrial({
      trialId: "a_w1",
      condition: "A_upstream_execute_standard",
      cacheState: "warm",
      trialIndex: 1,
      serverTransfer: {
        finishedBodyBytes: 0,
        variableControlBytes: 0,
        fixedAssetFinishedBytes: 0,
        completedBodyBytes: 0,
        controlCompletedBytes: 0,
        asyncPulmuCompletedBytes: 0,
        otherAssetsCompletedBytes: 0,
        records: [],
      },
      browserTransfer: { encodedBytesWithHeaders: 0, cachedRequests: 42 },
    }),
    makeSyntheticTrial({
      trialId: "b_w1",
      condition: "B_winecute_delivery",
      cacheState: "warm",
      trialIndex: 1,
      serverTransfer: {
        finishedBodyBytes: 0,
        variableControlBytes: 0,
        fixedAssetFinishedBytes: 0,
        completedBodyBytes: 0,
        controlCompletedBytes: 0,
        asyncPulmuCompletedBytes: 0,
        otherAssetsCompletedBytes: 0,
        records: [],
      },
      browserTransfer: { encodedBytesWithHeaders: 0, cachedRequests: 12 },
    }),
  ];
  const warmZeroPairs = computePairedEffectDecomposition(warmZeroTrials, undefined, 1);
  assert.equal(warmZeroPairs[0]!.comparisonVerdict, "VALID");
  assert.equal(warmZeroPairs[0]!.pairedTotalCompletedBytes.verdict, "VALID");
  assert.equal(warmZeroPairs[0]!.pairedTotalCompletedBytes.medianDelta, 0);
});

test("Round 6 Section 3: mode-independent INT3 observer, zero coercion of missing telemetry, and prologue integrity", () => {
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
    "WINECUTE_PROBE_START TRIAL_ID=t_g SEED=42 ITERATIONS=100000 BRANCH=a",
    "MULDIV_CALLS=100000",
    "CHECKSUM=0xDEADBEEF",
    "WINECUTE_PROBE_DONE",
  ].join("\n");

  const validNonTrapBase = {
    trialId: "t_g",
    condition: "G_upstream_execute_plus_win32_mbt_nontrap",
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
    muldivWasmCalls: 100000,
    expectedMuldivWasmCalls: 100000,
    internalMulDivCalls: 0,
    hookBound: true,
    expectHookBound: true,
    expectNonTrap: true,
    observerArmed: true,
    targetInt3Observed: 0,
    unrelatedInt3Observed: 3,
    kwemuEntryFallbacks: 0,
    int3Traps: 0,
    nonTrapCalls: 100000,
    entryByteBefore: 0x48,
    entryByteAfterBind: 0x48,
    entryByteAfterRun: 0x48,
    entryPrologueBeforeHex: "4883ec284c8bc248",
    entryPrologueAfterBindHex: "4883ec284c8bc248",
    entryPrologueAfterRunHex: "4883ec284c8bc248",
    staleBindingDetected: false,
    schemaVersion: 5,
  };

  assert.equal(judgeNormalTrial(validNonTrapBase, oracle).ok, true);

  const missingObs = judgeNormalTrial(
    { ...validNonTrapBase, observerArmed: false, targetInt3Observed: null },
    oracle,
  );
  assert.equal(missingObs.ok, false);
  assert.ok(missingObs.reasons.includes("OBSERVER_NOT_ARMED"));
  assert.ok(missingObs.reasons.includes("MISSING_TARGET_INT3_OBSERVATION"));

  const oneTargetInt3 = judgeNormalTrial({ ...validNonTrapBase, targetInt3Observed: 1 }, oracle);
  assert.equal(oneTargetInt3.ok, false);
  assert.ok(oneTargetInt3.reasons.includes("UNEXPECTED_TARGET_INT3_IN_KWEMU_ENTRY:1"));

  const mutatedByte = judgeNormalTrial(
    { ...validNonTrapBase, entryByteBefore: 0x48, entryByteAfterBind: 0x90, entryByteAfterRun: 0x90 },
    oracle,
  );
  assert.equal(mutatedByte.ok, false);
  assert.ok(mutatedByte.reasons.some((r) => r.startsWith("ENTRY_BYTE_MUTATED_IN_KWEMU_ENTRY")));

  const badAfterRun = judgeNormalTrial({ ...validNonTrapBase, entryByteAfterRun: -1 }, oracle);
  assert.equal(badAfterRun.ok, false);
  assert.ok(badAfterRun.reasons.some((r) => r.startsWith("INVALID_ENTRY_BYTE_AFTER_RUN")));

  const mutatedPrologue = judgeNormalTrial(
    { ...validNonTrapBase, entryPrologueAfterRunHex: "489090904c8bc248" },
    oracle,
  );
  assert.equal(mutatedPrologue.ok, false);
  assert.ok(mutatedPrologue.reasons.some((r) => r.startsWith("ENTRY_PROLOGUE_MUTATED_IN_KWEMU_ENTRY")));

  const fallbackContam = judgeNormalTrial({ ...validNonTrapBase, kwemuEntryFallbacks: 1 }, oracle);
  assert.equal(fallbackContam.ok, false);
  assert.ok(fallbackContam.reasons.includes("UNEXPECTED_KWEMU_ENTRY_FALLBACKS:1"));

  const posCtrlFail = judgeNormalTrial(
    {
      ...validNonTrapBase,
      condition: "E_upstream_execute_plus_win32_mbt_direct",
      expectNonTrap: false,
      expectInt3PositiveControl: true,
      targetInt3Observed: 0,
    },
    oracle,
  );
  assert.equal(posCtrlFail.ok, false);
  assert.ok(posCtrlFail.reasons.some((r) => r.startsWith("POSITIVE_CONTROL_INT3_MISMATCH")));

  const legacyFail = judgeNormalTrial({ ...validNonTrapBase, schemaVersion: 4 }, oracle);
  assert.equal(legacyFail.ok, false);
  assert.ok(legacyFail.reasons.some((r) => r.startsWith("LEGACY_SCHEMA_NOT_OBSERVED")));

  const negMissing = judgeNegativeTest(
    {
      name: "win32_nontrap_precommit_fault_zero_delegations",
      expectSuccess: false,
      expectedPhase: "guest_exec",
      expectedGuestExitCodeNonZero: true,
      expectedExactCommitted: 0,
      expectedExactDelegated: 0,
      requireObserverArmed: true,
      expectedExactTargetInt3Observed: 0,
      expectedExactInt3Traps: 0,
      expectedExactNonTrapCalls: 0,
      forbidInt3EntryByte: true,
      requireHookBound: true,
    },
    {
      trialId: "neg_missing",
      trialOk: false,
      exitCode: 3221225477,
      stdout: "WINECUTE_FAULT_PROBE_START\n",
      failure: { phase: "guest_exec", errorCode: "GUEST_NON_ZERO_EXIT", targetUrl: null, httpStatus: null, message: "fault" },
      serverNotFoundUrls: [],
      server200Urls: [],
      hookBound: true,
    },
  );
  assert.equal(negMissing.passed, false);
  assert.ok(negMissing.reasons.includes("MISSING_COMMITTED_MULDIV_CALLS"));
  assert.ok(negMissing.reasons.includes("MISSING_DELEGATED_MULDIV_CALLS"));
  assert.ok(negMissing.reasons.includes("OBSERVER_NOT_ARMED"));
  assert.ok(negMissing.reasons.includes("MISSING_TARGET_INT3_OBSERVATION"));
  assert.ok(negMissing.reasons.includes("MISSING_INT3_TRAPS_OBSERVATION"));
  assert.ok(negMissing.reasons.includes("MISSING_NONTRAP_CALLS_OBSERVATION"));
  assert.ok(negMissing.reasons.includes("MISSING_ENTRY_BYTE_BEFORE"));
  assert.ok(negMissing.reasons.includes("MISSING_ENTRY_BYTE_AFTER_BIND"));
  assert.ok(negMissing.reasons.includes("MISSING_ENTRY_BYTE_AFTER_RUN"));
});

test("Round 7 PR A: balanced N-sweep schedule, per-round paired deltas (no negative clamping), same-N comparisons, and legacy schema compatibility", () => {
  const conds = [
    "A_upstream_execute_standard",
    "C_upstream_execute_plus_win32_mbt",
    "E_upstream_execute_plus_win32_mbt_direct",
    "G_upstream_execute_plus_win32_mbt_nontrap",
  ];
  const iters = [0, 1000, 10000, 100000, 500000];

  // 1. Balanced schedule is deterministic, covers every (cond, N, round) once, and balances N order (not monotonic ascending)
  const s1 = buildBalancedSweepSchedule({ conditions: conds, iterations: iters, rounds: 5, rngSeed: 42385 });
  const s2 = buildBalancedSweepSchedule({ conditions: conds, iterations: iters, rounds: 5, rngSeed: 42385 });
  assert.deepEqual(s1, s2);
  assert.equal(s1.length, conds.length * iters.length * 5);
  const seenKeys = new Set<string>();
  const firstNPerRound: number[] = [];
  for (let r = 1; r <= 5; r++) {
    const rSlots = s1.filter((x) => x.roundIndex === r);
    firstNPerRound.push(rSlots[0]!.iterations);
    for (const sl of rSlots) {
      const k = `${sl.condition}:N${sl.iterations}:r${sl.roundIndex}`;
      assert.equal(seenKeys.has(k), false, `duplicate slot ${k}`);
      seenKeys.add(k);
    }
  }
  // N=0 must not be stuck as the first N in every round
  assert.ok(new Set(firstNPerRound).size >= 3);

  // 2. Paired N-vs-N0 deltas preserve negative deltas (never clamped to 0) and reject missing/duplicate/mismatched/non-finite pairs
  const mkSweep = (overrides: Partial<SweepTrialRecord>): SweepTrialRecord => ({
    trialId: "diag_test",
    executionOrder: 1,
    roundIndex: 1,
    condition: "A_upstream_execute_standard",
    executeVariant: "patched_hook_disabled",
    fixtureId: "probe_muldiv",
    inputKey: "42:1000:a",
    seed: 42,
    iterations: 1000,
    branch: "a",
    cacheState: "warm",
    profileDirId: "diag-sweep-A",
    pulmuConfig: "default",
    ok: true,
    perfVerdict: "VALID",
    judgmentReasons: [],
    perfInvalidReasons: [],
    deliveryPrepMs: 5,
    firstResponseMs: 30,
    guestDurationMs: 100,
    totalWallClockMs: 250,
    fixtureMulDivCalls: 0,
    expectedMulDivCalls: 0,
    expectedGuestMulDivCalls: 1010,
    ...overrides,
  });

  const sweepTrials: SweepTrialRecord[] = [
    // Round 1: N=1000 is FASTER than N=0 (negative delta = -4 ms MUST be preserved, NOT clamped to 0)
    mkSweep({ trialId: "a_n0_r1", roundIndex: 1, iterations: 0, inputKey: "42:0:a", guestDurationMs: 104, totalWallClockMs: 254 }),
    mkSweep({ trialId: "a_n1k_r1", roundIndex: 1, iterations: 1000, inputKey: "42:1000:a", guestDurationMs: 100, totalWallClockMs: 250 }),
    // Round 2: normal positive delta (+6 ms)
    mkSweep({ trialId: "a_n0_r2", roundIndex: 2, iterations: 0, inputKey: "42:0:a", guestDurationMs: 100, totalWallClockMs: 250 }),
    mkSweep({ trialId: "a_n1k_r2", roundIndex: 2, iterations: 1000, inputKey: "42:1000:a", guestDurationMs: 106, totalWallClockMs: 256 }),
    // Round 3: fixture mismatch (MUST be rejected)
    mkSweep({ trialId: "a_n0_r3", roundIndex: 3, iterations: 0, inputKey: "42:0:a", fixtureId: "probe_muldiv", guestDurationMs: 100 }),
    mkSweep({ trialId: "a_n1k_r3", roundIndex: 3, iterations: 1000, inputKey: "42:1000:a", fixtureId: "other_fixture", guestDurationMs: 110 }),
    // Round 4: non-finite guestDurationMs (MUST be rejected)
    mkSweep({ trialId: "a_n0_r4", roundIndex: 4, iterations: 0, inputKey: "42:0:a", guestDurationMs: 100 }),
    mkSweep({ trialId: "a_n1k_r4", roundIndex: 4, iterations: 1000, inputKey: "42:1000:a", guestDurationMs: Number.NaN }),
    // Round 5: duplicate N=1000 entry (MUST be rejected)
    mkSweep({ trialId: "a_n0_r5", roundIndex: 5, iterations: 0, inputKey: "42:0:a", guestDurationMs: 100 }),
    mkSweep({ trialId: "a_n1k_r5a", roundIndex: 5, iterations: 1000, inputKey: "42:1000:a", guestDurationMs: 105 }),
    mkSweep({ trialId: "a_n1k_r5b", roundIndex: 5, iterations: 1000, inputKey: "42:1000:a", guestDurationMs: 107 }),
    // Condition G for rounds 1..2 at N=1000 (same-N comparison A->G)
    mkSweep({
      trialId: "g_n0_r1",
      roundIndex: 1,
      condition: "G_upstream_execute_plus_win32_mbt_nontrap",
      executeVariant: "patched_hook_nontrap",
      profileDirId: "diag-sweep-G",
      iterations: 0,
      inputKey: "42:0:a",
      guestDurationMs: 102,
      totalWallClockMs: 248,
    }),
    mkSweep({
      trialId: "g_n1k_r1",
      roundIndex: 1,
      condition: "G_upstream_execute_plus_win32_mbt_nontrap",
      executeVariant: "patched_hook_nontrap",
      profileDirId: "diag-sweep-G",
      iterations: 1000,
      inputKey: "42:1000:a",
      guestDurationMs: 92,
      totalWallClockMs: 240,
    }),
    mkSweep({
      trialId: "g_n0_r2",
      roundIndex: 2,
      condition: "G_upstream_execute_plus_win32_mbt_nontrap",
      executeVariant: "patched_hook_nontrap",
      profileDirId: "diag-sweep-G",
      iterations: 0,
      inputKey: "42:0:a",
      guestDurationMs: 98,
      totalWallClockMs: 246,
    }),
    mkSweep({
      trialId: "g_n1k_r2",
      roundIndex: 2,
      condition: "G_upstream_execute_plus_win32_mbt_nontrap",
      executeVariant: "patched_hook_nontrap",
      profileDirId: "diag-sweep-G",
      iterations: 1000,
      inputKey: "42:1000:a",
      guestDurationMs: 96,
      totalWallClockMs: 244,
    }),
  ];

  const pairedPts = computePairedSweepStats(sweepTrials, ["A_upstream_execute_standard"], [0, 1000]);
  const a1k = pairedPts.find((p) => p.iterations === 1000)!;
  assert.equal(a1k.validPairCount, 2);
  assert.equal(a1k.rejectedPairCount, 3);
  assert.equal(a1k.negativeGuestDeltaCount, 1);
  assert.equal(a1k.positiveGuestDeltaCount, 1);
  // Median of [-4, +6] = +1 ms (proves -4 was NOT clamped to 0, which would have yielded +3 ms)
  assert.equal(a1k.medianPairedGuestLoopDeltaMs, 1);
  assert.equal(a1k.medianPairedNsPerIteration, 1000);
  assert.ok(a1k.rejectedReasons.some((r) => r.startsWith("FIXTURE_MISMATCH")));
  assert.ok(a1k.rejectedReasons.some((r) => r.startsWith("NON_FINITE_METRIC")));
  assert.ok(a1k.rejectedReasons.some((r) => r.startsWith("DUPLICATE_SWEEP_ROUND")));

  // 3. Same-N cross-condition comparison (A -> G at N=1000, rounds 1..2: deltas -8 and -10 => median -9)
  const sameN = computeSameNConditionComparisons(
    sweepTrials.filter((t) => t.roundIndex <= 2),
    [1000],
    undefined,
    2,
  );
  const ag1k = sameN.find(
    (c) =>
      c.fromCondition === "A_upstream_execute_standard" &&
      c.toCondition === "G_upstream_execute_plus_win32_mbt_nontrap" &&
      c.iterations === 1000,
  )!;
  assert.equal(ag1k.verdict, "VALID");
  assert.equal(ag1k.validPairCount, 2);
  assert.equal(ag1k.guestImprovedCount, 2);
  assert.equal(ag1k.medianGuestDeltaMs, -9);
  assert.equal(ag1k.medianWallDeltaMs, -11);

  // 4. Legacy schemaVersion 5 report without sweepTrials MUST be labeled LEGACY_MEDIAN_DIFF_ESTIMATE without fabricating paired deltas
  const legacyV5 = {
    schemaVersion: 5,
    timestamp: "2026-12-26T00:00:00Z",
    trials: [
      makeSyntheticTrial({ trialId: "a1", condition: "A_upstream_execute_standard", trialIndex: 1 }),
      makeSyntheticTrial({ trialId: "b1", condition: "B_winecute_delivery", trialIndex: 1 }),
    ],
    diagnostics: {
      iterationSweep: [
        {
          condition: "A_upstream_execute_standard",
          iterations: 500000,
          medianGuestDurationMs: 250,
          guestLoopOverZeroMs: 110,
          nsPerCall: 220,
        },
      ],
    },
  };
  const reaggV5 = reaggregateEvalReport(legacyV5, { minRequiredPairs: 1 });
  assert.equal(reaggV5.sweepPairingCompatibility, "LEGACY_MEDIAN_DIFF_ESTIMATE");
  assert.equal(reaggV5.diagnosticsSweepReaggregation?.pairedSweepPoints, null);
  assert.equal(reaggV5.diagnosticsSweepReaggregation?.sameNConditionComparisons, null);
  assert.equal(reaggV5.diagnosticsSweepReaggregation?.legacyUnpairedEstimatePoints?.length, 1);

  // 5. Current schemaVersion 6 report with sweepTrials re-computes paired stats cleanly
  const currentV6 = {
    schemaVersion: 6,
    timestamp: "2026-12-26T01:00:00Z",
    trials: legacyV5.trials,
    diagnostics: {
      sweepMetadata: {
        conditions: ["A_upstream_execute_standard", "G_upstream_execute_plus_win32_mbt_nontrap"],
        iterations: [0, 1000],
      },
      sweepTrials: sweepTrials.filter((t) => t.roundIndex <= 2),
    },
  };
  const reaggV6 = reaggregateEvalReport(currentV6, { minRequiredPairs: 2 });
  assert.equal(reaggV6.sweepPairingCompatibility, "CURRENT_PAIRED_V6");
  assert.ok(Array.isArray(reaggV6.diagnosticsSweepReaggregation?.pairedSweepPoints));
  assert.ok(Array.isArray(reaggV6.diagnosticsSweepReaggregation?.sameNConditionComparisons));

  // 6. Regression for Subagent E review findings:
  //    (a) schemaVersion 6 with missing/empty sweepTrials MUST be flagged MISSING_SWEEP_TRIALS_V6 (not LEGACY)
  const truncatedV6 = {
    schemaVersion: 6,
    timestamp: "2026-12-26T01:00:00Z",
    trials: legacyV5.trials,
    diagnostics: {
      sweepTrials: [],
      iterationSweep: legacyV5.diagnostics.iterationSweep,
    },
  };
  const reaggTruncV6 = reaggregateEvalReport(truncatedV6, { minRequiredPairs: 1 });
  assert.equal(reaggTruncV6.sweepPairingCompatibility, "MISSING_SWEEP_TRIALS_V6");
  assert.equal(reaggTruncV6.diagnosticsSweepReaggregation?.pairedSweepPoints, null);

  //    (b) judgeDiagnostics with requirePairedV6 MUST reject wrong expectedMulDivCalls for A and omitted paired fields
  const badDiag = judgeDiagnostics({
    requested: true,
    expectedConditions: ["A_upstream_execute_standard"],
    expectedIterations: [0, 1000],
    expectedTrialsPerPoint: 1,
    warmups: [{ key: "DIAG_A:warm", ok: true, error: null }],
    requirePairedV6: true,
    sweepTrialCount: 0,
    points: [
      {
        condition: "A_upstream_execute_standard",
        iterations: 0,
        expectedMulDivCalls: 10, // WRONG for baseline A (must be 0)
        expectedTrialsPerPoint: 1,
        trials: 1,
        passCount: 1,
        validPerfCount: 1,
        medianGuestDurationMs: 100,
        medianTotalWallClockMs: 250,
        guestLoopOverZeroMs: 0,
        nsPerCall: null,
        subTrialIds: ["d1"],
        subTrialFailures: [],
      },
      {
        condition: "A_upstream_execute_standard",
        iterations: 1000,
        expectedMulDivCalls: 0,
        expectedTrialsPerPoint: 1,
        trials: 1,
        passCount: 1,
        validPerfCount: 1,
        medianGuestDurationMs: 105,
        medianTotalWallClockMs: 255,
        guestLoopOverZeroMs: 5,
        nsPerCall: 5000,
        subTrialIds: ["d2"],
        subTrialFailures: [],
      },
    ],
  });
  assert.equal(badDiag.status, "FAIL");
  assert.ok(badDiag.reasons.some((r) => r.startsWith("DIAG_EXPECTED_MULDIV_CALLS_MISMATCH")));
  assert.ok(badDiag.reasons.some((r) => r.startsWith("DIAG_MISSING_VALID_PAIR_COUNT")));
  assert.ok(badDiag.reasons.some((r) => r.startsWith("DIAG_SWEEP_TRIAL_COUNT_MISMATCH")));
  assert.ok(badDiag.reasons.includes("DIAG_MISSING_SAME_N_COMPARISONS"));
});

test("Round 7 PR B: startupOpt is strictly opt-in and coldStartupBreakdown keeps Node and Browser clock domains separated", async () => {
  const tmp = mkdtempSync(path.join(os.tmpdir(), "winecute-r7b-"));
  try {
    const execOut = path.join(tmp, "exec");
    mkdirSync(path.join(execOut, "assets"), { recursive: true });
    writeFileSync(path.join(execOut, "process-group.js"), "export function runProcessGroup() {}");
    const pePath = path.join(tmp, "probe.exe");
    const helperPath = path.join(tmp, "probe_helper.dll");
    writeFileSync(pePath, buildSyntheticPe64());
    writeFileSync(helperPath, "HELPER");

    // 1. Default server has enableStartupOpt = false
    const srvOff = await startDeliveryServer({
      mode: "full",
      executeOutDir: execOut,
      probeExePath: pePath,
      probeHelperDllPath: helperPath,
    });
    try {
      const cfgOff = (await (await fetch(`${srvOff.baseUrl}/run-config.json`)).json()) as {
        enableStartupOpt: boolean;
      };
      assert.equal(cfgOff.enableStartupOpt, false);
    } finally {
      await srvOff.close();
    }

    // 2. Opt-in server exposes enableStartupOpt = true
    const srvOn = await startDeliveryServer({
      mode: "full",
      executeOutDir: execOut,
      probeExePath: pePath,
      probeHelperDllPath: helperPath,
      enableStartupOpt: true,
    });
    try {
      const cfgOn = (await (await fetch(`${srvOn.baseUrl}/run-config.json`)).json()) as {
        enableStartupOpt: boolean;
      };
      assert.equal(cfgOn.enableStartupOpt, true);
    } finally {
      await srvOn.close();
    }

    // 3. summarizeColdStartupBreakdowns aggregates eligible trials per clock domain without cross-clock subtraction
    const mkBreakdown = (devReady: number, assetsMs: number, prepMs: number): ColdStartupBreakdown => ({
      clockSeparationRule: "node_and_browser_clocks_are_never_subtracted_across_domains",
      nodeClock: {
        clockDomain: "node_perf_hooks_now",
        chromeSpawnedMs: 2,
        devToolsReadyMs: devReady,
        cdpTargetListMs: devReady + 5,
        cdpConnectedMs: devReady + 10,
        cdpSetupDoneMs: devReady + 15,
        navigateSentMs: devReady + 18,
        workerAttachCount: 2,
        workerAttachSetupMaxMs: 6,
        resultObservedMs: devReady + 500,
        networkSettleWaitMs: 80,
        networkSettledMs: devReady + 580,
      },
      browserClock: {
        clockDomain: "browser_main_performance_now",
        configFetchMs: 3,
        manifestFetchAndParseMs: 0,
        assetsFetchAndVerifyMs: assetsMs,
        processWasmFetchVerifyMs: 20,
        processWasmCompileMs: 40,
        win32CapFetchAndValidateMs: 2,
        win32WasmFetchVerifyCompileMs: 12,
        deliveryPrepMs: prepMs,
        firstResponseMs: prepMs + 250,
        startupToFirstResponseMs: 250,
        guestDurationMs: 400,
        totalPageMs: prepMs + 400,
        overlaps: {
          win32ParallelWithAssets: true,
          win32CapAndWasmParallel: true,
          processWasmCompileOverlappedWithAssets: true,
          cdpWorkerAttachPipelined: true,
        },
      },
    });

    const summary = summarizeColdStartupBreakdowns([
      {
        condition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
        cacheState: "cold",
        ok: true,
        perfVerdict: "VALID",
        coldStartupBreakdown: mkBreakdown(100, 90, 120),
      },
      {
        condition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
        cacheState: "cold",
        ok: true,
        perfVerdict: "VALID",
        coldStartupBreakdown: mkBreakdown(120, 110, 140),
      },
      // Invalid trial MUST be excluded from breakdown medians
      {
        condition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
        cacheState: "cold",
        ok: true,
        perfVerdict: "INVALID",
        coldStartupBreakdown: mkBreakdown(9999, 9999, 9999),
      },
    ]);
    assert.equal(summary.length, 1);
    assert.equal(summary[0]!.eligibleCount, 2);
    assert.equal(summary[0]!.nodeClockMedians.devToolsReadyMs, 110);
    assert.equal(summary[0]!.browserClockMedians.assetsFetchAndVerifyMs, 100);
    assert.equal(summary[0]!.browserClockMedians.deliveryPrepMs, 130);
    assert.equal(summary[0]!.overlaps?.win32CapAndWasmParallel, true);
    assert.equal(summary[0]!.overlaps?.processWasmCompileOverlappedWithAssets, true);
    assert.equal(summary[0]!.overlaps?.cdpWorkerAttachPipelined, true);

    // 4. STANDARD_EFFECT_PAIRS computes G->I and A->I paired deltas cleanly
    const pairTrials: TrialStatsInput[] = [
      makeSyntheticTrial({ trialId: "a1", condition: "A_upstream_execute_standard", trialIndex: 1, totalWallClockMs: 700, firstResponseMs: 440, guestDurationMs: 420 }),
      makeSyntheticTrial({ trialId: "g1", condition: "G_upstream_execute_plus_win32_mbt_nontrap", trialIndex: 1, totalWallClockMs: 790, firstResponseMs: 465, guestDurationMs: 410 }),
      makeSyntheticTrial({ trialId: "i1", condition: "I_upstream_execute_plus_win32_mbt_nontrap_opt", trialIndex: 1, totalWallClockMs: 740, firstResponseMs: 430, guestDurationMs: 405 }),
    ];
    const pairs = computePairedEffectDecomposition(pairTrials, undefined, 1);
    const gi = pairs.find(
      (p) =>
        p.fromCondition === "G_upstream_execute_plus_win32_mbt_nontrap" &&
        p.toCondition === "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    )!;
    assert.equal(gi.comparisonVerdict, "VALID");
    assert.equal(gi.effectKind, "startup_opt_vs_nontrap");
    assert.equal(gi.pairedWallClockMs.medianDelta, -50);
    assert.equal(gi.pairedFirstResponseMs.medianDelta, -35);

    const ai = pairs.find(
      (p) =>
        p.fromCondition === "A_upstream_execute_standard" &&
        p.toCondition === "I_upstream_execute_plus_win32_mbt_nontrap_opt",
    )!;
    assert.equal(ai.comparisonVerdict, "VALID");
    assert.equal(ai.effectKind, "nontrap_opt_vs_wine");
    assert.equal(ai.pairedWallClockMs.medianDelta, 40);

    // 5. reaggregateEvalReport preserves coldStartupBreakdownSummary
    const reaggBd = reaggregateEvalReport(
      {
        schemaVersion: 6,
        timestamp: "2026-12-26T02:00:00Z",
        trials: [
          makeSyntheticTrial({
            trialId: "i_bd_1",
            condition: "I_upstream_execute_plus_win32_mbt_nontrap_opt",
            trialIndex: 1,
            coldStartupBreakdown: mkBreakdown(105, 95, 125),
          }),
        ],
      },
      { minRequiredPairs: 1 },
    );
    assert.equal(reaggBd.coldStartupBreakdownSummary.length, 1);
    assert.equal(reaggBd.coldStartupBreakdownSummary[0]!.nodeClockMedians.devToolsReadyMs, 105);
    assert.equal(reaggBd.coldStartupBreakdownSummary[0]!.browserClockMedians.deliveryPrepMs, 125);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
