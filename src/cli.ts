import { existsSync, mkdirSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parsePe32Plus } from "./pe/parser.ts";
import { buildRuntimeInventory, sha256Bytes } from "./inventory/inventory.ts";
import { parseTraceJsonlWithMeta, runPeTrace, serializeTraceJsonl } from "./trace/tracer.ts";
import { generatePlanV1, serializeCanonicalJson } from "./plan/planner.ts";
import { packFromPlan } from "./pack/packer.ts";
import { verifyPackedDir } from "./verify/verifier.ts";
import { runDiagnosticSuite } from "./bench/bench.ts";
import type { DiagnosticMode } from "./bench/bench.ts";
import { runBrowserEvalSuite } from "./browser/chromium-runner.ts";
import { runGeomEvalSuite } from "./browser/geom-eval.ts";
import { runLifetimeEvalSuite } from "./browser/lifetime-eval.ts";
import { reaggregateEvalReport } from "./browser/eval-stats.ts";
import { loadAndValidateCapabilities, validateEnabledCapabilities } from "./win32/bridge.ts";
import type { Pe32PlusInfo } from "./pe/parser.ts";
import type { RuntimeInventory } from "./inventory/inventory.ts";
import type { CapabilityUsage, DeliveryPlanV1, PlanProfile } from "./plan/planner.ts";

function getFlag(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx >= 0 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function hasFlag(args: string[], flag: string): boolean {
  return args.includes(flag);
}

function writeOut(outPath: string | undefined, content: string): void {
  if (!outPath) {
    process.stdout.write(content);
    return;
  }
  mkdirSync(path.dirname(path.resolve(outPath)), { recursive: true });
  writeFileSync(outPath, content, "utf8");
}

export async function main(args: string[]): Promise<number> {
  const cmd = args[0];
  if (!cmd || cmd === "--help" || cmd === "-h") {
    console.log(
      [
        "winecute - Wine Runtime Specializer CLI",
        "",
        "Commands:",
        "  winecute inspect <pe.exe> --out <imports.json>",
        "  winecute inventory <runtimeDir> --out <inventory.json>",
        "  winecute trace <pe.exe> --runtime <runtimeDir> --out <trace.jsonl> [--args \"...\"] [--static-only] [--require-done-marker] [--timeout-ms <ms>] [--max-output-bytes <n>] [--wine-bin <bin>]",
        "  winecute plan --imports <imports.json> --inventory <inventory.json> --trace <trace.jsonl> --out <plan.json> [--profile online|offline] [--required-dynamic <dll1,dll2>]",
        "  winecute pack --plan <plan.json> --runtime <runtimeDir> --out <distDir>",
        "  winecute verify <distDir>",
        "  winecute bench --diagnostic <native-wine-reference|wasm-replay|delivery-simulation> --fixture <name> --pe <pe.exe> --out <diag.json>",
        "  winecute browser-eval --execute-out <dir> --pe <probe.exe> --helper-dll <probe_helper.dll> --dist-spec <distDir> --out <report.json> [--branch-b-dll <dll>] [--fault-pe <probe_fault.exe>] [--win32-wasm <wasm>] [--win32-capabilities <json>] [--trials-cold <n>] [--trials-warm <n>]",
        "  winecute geom-eval --execute-out <dir> --pe <geom.exe> --dist-spec <distDir> --win32-wasm <wasm> --win32-capabilities <json> --out <report.json> [--win32-build-record <json>] [--trials-cold <n>] [--trials-warm <n>]",
        "  winecute lifetime-eval --execute-out <dir> --pe <lifetime_probe.exe> --dist-spec <distDir> --win32-wasm <wasm> --win32-capabilities <json> --out <report.json> [--win32-build-record <json>] [--trials <n>] [--calls-per-phase <n>]",
        "  winecute reaggregate <report.json> [--out <reaggregated.json>] [--min-pairs <n>]",
      ].join("\n"),
    );
    return 0;
  }

  switch (cmd) {
    case "inspect": {
      const pePath = args[1];
      if (!pePath) throw new Error("Missing PE path: winecute inspect <pe.exe> --out <imports.json>");
      const bytes = new Uint8Array(readFileSync(pePath));
      const info = parsePe32Plus(bytes);
      const output = {
        schemaVersion: 1,
        peSha256: sha256Bytes(bytes),
        ...info,
      };
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(output));
      return 0;
    }

    case "inventory": {
      const runtimeDir = args[1];
      if (!runtimeDir) throw new Error("Missing runtime dir: winecute inventory <runtimeDir> --out <inventory.json>");
      const inv = buildRuntimeInventory(runtimeDir);
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(inv));
      return 0;
    }

    case "trace": {
      const pePath = args[1];
      const runtimeDir = getFlag(args, "--runtime") ?? ".";
      const outPath = getFlag(args, "--out");
      if (!pePath) throw new Error("Missing PE path: winecute trace <pe.exe> --runtime <runtimeDir> --out <trace.jsonl>");
      const peArgsRaw = getFlag(args, "--args");
      const peArgs = peArgsRaw ? peArgsRaw.split(/\s+/).filter(Boolean) : [];
      const staticOnly = hasFlag(args, "--static-only");
      const requireDoneMarker = hasFlag(args, "--require-done-marker");
      const timeoutMs = getFlag(args, "--timeout-ms") ? Number(getFlag(args, "--timeout-ms")) : undefined;
      const maxOutputBytes = getFlag(args, "--max-output-bytes")
        ? Number(getFlag(args, "--max-output-bytes"))
        : undefined;
      const wineBin = getFlag(args, "--wine-bin");

      const res = runPeTrace(pePath, runtimeDir, peArgs, {
        wineBin,
        staticOnly,
        timeoutMs,
        maxOutputBytes,
        requireDoneMarker,
      });

      if (!res.ok) {
        // Prevent reusing any stale previous success output on trace failure.
        if (outPath && existsSync(outPath)) {
          unlinkSync(outPath);
        }
        process.stderr.write(
          JSON.stringify({
            error: res.failureCode,
            message: res.failureMessage,
            exitCode: res.exitCode,
            signal: res.signal,
          }) + "\n",
        );
        return 1;
      }

      writeOut(outPath, serializeTraceJsonl(res.events, res.header));
      return 0;
    }

    case "plan": {
      const importsPath = getFlag(args, "--imports");
      const inventoryPath = getFlag(args, "--inventory");
      const tracePath = getFlag(args, "--trace");
      const profile = (getFlag(args, "--profile") ?? "online") as PlanProfile;
      const runtimeRevision = getFlag(args, "--runtime-revision") ?? "wine-system-unpinned";
      const excludeUnobservedOptional = hasFlag(args, "--exclude-unobserved-optional");
      const requiredDynamicRaw = getFlag(args, "--required-dynamic");
      const requiredDynamicDlls = requiredDynamicRaw
        ? requiredDynamicRaw.split(",").map((s) => s.trim()).filter(Boolean)
        : [];
      const win32CapabilitiesPath = getFlag(args, "--win32-capabilities");
      const win32WasmPath = getFlag(args, "--win32-wasm");
      const win32Commit = getFlag(args, "--win32-commit") ?? null;
      const enableCapRaw = getFlag(args, "--enable-capability");
      if (!importsPath || !inventoryPath || !tracePath) {
        throw new Error("Missing required flags: --imports, --inventory, --trace");
      }
      let capabilities: CapabilityUsage | undefined;
      if (win32CapabilitiesPath) {
        const contract = loadAndValidateCapabilities(win32CapabilitiesPath);
        const requested = enableCapRaw ? enableCapRaw.split(",").filter(Boolean) : [];
        const validated = validateEnabledCapabilities(contract, requested);
        const wasmSha256 = win32WasmPath ? sha256Bytes(new Uint8Array(readFileSync(win32WasmPath))) : null;
        capabilities = {
          contractVersion: contract.schemaVersion,
          win32MbtCommit: win32Commit,
          wasmSha256,
          enabledCapabilities: validated.map((c) => c.id),
        };
      }
      const importsDoc = JSON.parse(readFileSync(importsPath, "utf8")) as Pe32PlusInfo & { peSha256: string };
      const inventory = JSON.parse(readFileSync(inventoryPath, "utf8")) as RuntimeInventory;
      const parsedTrace = parseTraceJsonlWithMeta(readFileSync(tracePath, "utf8"));
      const traceMode = parsedTrace.header?.mode ?? "dynamic";
      const plan = generatePlanV1(importsDoc, inventory, parsedTrace.events, {
        profile,
        targetPeSha256: importsDoc.peSha256,
        runtimeRevision,
        excludeUnobservedOptional,
        capabilities,
        traceMode,
        requiredDynamicDlls,
      });
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(plan));
      return 0;
    }

    case "pack": {
      const planPath = getFlag(args, "--plan");
      const runtimeDir = getFlag(args, "--runtime");
      const outDir = getFlag(args, "--out");
      if (!planPath || !runtimeDir || !outDir) {
        throw new Error("Missing required flags: --plan, --runtime, --out");
      }
      const plan = JSON.parse(readFileSync(planPath, "utf8")) as DeliveryPlanV1;
      const res = packFromPlan(plan, runtimeDir, outDir);
      console.log(
        JSON.stringify({
          manifestSha256: res.manifestSha256,
          packedFileCount: res.packedFileCount,
          totalPackedBytes: res.totalPackedBytes,
        }),
      );
      return 0;
    }

    case "verify": {
      const distDir = args[1];
      if (!distDir) throw new Error("Missing dist dir: winecute verify <distDir>");
      const res = verifyPackedDir(distDir);
      console.log(JSON.stringify(res, null, 2));
      return res.ok ? 0 : 1;
    }

    case "bench": {
      const diagnosticMode = getFlag(args, "--diagnostic") as DiagnosticMode | undefined;
      if (
        diagnosticMode !== "native-wine-reference" &&
        diagnosticMode !== "wasm-replay" &&
        diagnosticMode !== "delivery-simulation"
      ) {
        process.stderr.write(
          "Error: `winecute bench` on host Wine only supports isolated diagnostics (--diagnostic native-wine-reference|wasm-replay|delivery-simulation). Integrated A/B/C/D evaluation requires real Chromium execution.\n",
        );
        return 1;
      }
      const fixtureName = getFlag(args, "--fixture") ?? "probe";
      const pePath = getFlag(args, "--pe") ?? path.join("fixtures", fixtureName, `${fixtureName}.exe`);
      const fullRuntimeDir = getFlag(args, "--runtime-full");
      const specializedDistDir = getFlag(args, "--runtime-spec");
      const trialsPerMode = Number(getFlag(args, "--trials") ?? "3");
      const win32WasmPath = getFlag(args, "--win32-wasm");
      const win32CapabilitiesPath = getFlag(args, "--win32-capabilities");
      const win32MbtCommit = getFlag(args, "--win32-commit");
      const report = await runDiagnosticSuite({
        diagnosticMode,
        fixtureName,
        pePath,
        fullRuntimeDir,
        specializedDistDir,
        trialsPerMode,
        win32WasmPath,
        win32CapabilitiesPath,
        win32MbtCommit,
      });
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(report));
      const anyFail = report.trials.some((t) => !t.diagnosticOk);
      return anyFail ? 1 : 0;
    }

    case "browser-eval": {
      const executeOutDir = getFlag(args, "--execute-out");
      const unmodifiedExecuteOutDir = getFlag(args, "--unmodified-execute-out");
      const probeExePath = getFlag(args, "--pe");
      const probeHelperDllPath = getFlag(args, "--helper-dll");
      const probeBranchBDllPath = getFlag(args, "--branch-b-dll");
      const faultProbeExePath = getFlag(args, "--fault-pe");
      const postCommitFaultProbeExePath = getFlag(args, "--postcommit-fault-pe");
      const specializedDistDir = getFlag(args, "--dist-spec");
      const planPath = getFlag(args, "--plan");
      const win32WasmPath = getFlag(args, "--win32-wasm");
      const win32CapabilitiesPath = getFlag(args, "--win32-capabilities");
      const win32BuildRecordPath = getFlag(args, "--win32-build-record");
      if (!executeOutDir || !probeExePath || !probeHelperDllPath || !specializedDistDir) {
        throw new Error(
          "Missing required flags: --execute-out, --pe, --helper-dll, --dist-spec",
        );
      }
      const trialsCold = getFlag(args, "--trials-cold") ? Number(getFlag(args, "--trials-cold")) : undefined;
      const trialsWarm = getFlag(args, "--trials-warm") ? Number(getFlag(args, "--trials-warm")) : undefined;
      const chromeBin = getFlag(args, "--chrome-bin");
      const wineBin = getFlag(args, "--wine-bin");
      const skipNegativeTests = hasFlag(args, "--skip-negative-tests");
      const runDiagnostics = hasFlag(args, "--run-diagnostics");
      const report = await runBrowserEvalSuite({
        executeOutDir,
        unmodifiedExecuteOutDir,
        probeExePath,
        probeHelperDllPath,
        probeBranchBDllPath,
        faultProbeExePath,
        postCommitFaultProbeExePath,
        specializedDistDir,
        planPath,
        win32WasmPath,
        win32CapabilitiesPath,
        win32BuildRecordPath,
        trialsCold,
        trialsWarm,
        chromeBin,
        wineBin,
        skipNegativeTests,
        runDiagnostics,
      });
      // Always persist report JSON before returning non-zero on failure
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(report));
      return report.allPassed ? 0 : 1;
    }

    case "geom-eval": {
      const executeOutDir = getFlag(args, "--execute-out");
      const geomExePath = getFlag(args, "--pe");
      const specializedDistDir = getFlag(args, "--dist-spec");
      const win32WasmPath = getFlag(args, "--win32-wasm");
      const win32CapabilitiesPath = getFlag(args, "--win32-capabilities");
      const win32BuildRecordPath = getFlag(args, "--win32-build-record");
      if (!executeOutDir || !geomExePath || !specializedDistDir || !win32WasmPath || !win32CapabilitiesPath) {
        throw new Error(
          "Missing required flags: --execute-out, --pe, --dist-spec, --win32-wasm, --win32-capabilities",
        );
      }
      const trialsCold = getFlag(args, "--trials-cold") ? Number(getFlag(args, "--trials-cold")) : undefined;
      const trialsWarm = getFlag(args, "--trials-warm") ? Number(getFlag(args, "--trials-warm")) : undefined;
      const chromeBin = getFlag(args, "--chrome-bin");
      const wineBin = getFlag(args, "--wine-bin");
      const report = await runGeomEvalSuite({
        executeOutDir,
        geomExePath,
        specializedDistDir,
        win32WasmPath,
        win32CapabilitiesPath,
        win32BuildRecordPath,
        trialsCold,
        trialsWarm,
        chromeBin,
        wineBin,
      });
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(report));
      return report.allPassed ? 0 : 1;
    }

    case "lifetime-eval": {
      const executeOutDir = getFlag(args, "--execute-out");
      const lifetimeExePath = getFlag(args, "--pe");
      const specializedDistDir = getFlag(args, "--dist-spec");
      const win32WasmPath = getFlag(args, "--win32-wasm");
      const win32CapabilitiesPath = getFlag(args, "--win32-capabilities");
      const win32BuildRecordPath = getFlag(args, "--win32-build-record");
      if (!executeOutDir || !lifetimeExePath || !specializedDistDir || !win32WasmPath || !win32CapabilitiesPath) {
        throw new Error(
          "Missing required flags: --execute-out, --pe, --dist-spec, --win32-wasm, --win32-capabilities",
        );
      }
      const trialsPerScenario = getFlag(args, "--trials") ? Number(getFlag(args, "--trials")) : undefined;
      const callsPerPhase = getFlag(args, "--calls-per-phase")
        ? Number(getFlag(args, "--calls-per-phase"))
        : undefined;
      const chromeBin = getFlag(args, "--chrome-bin");
      const wineBin = getFlag(args, "--wine-bin");
      const report = await runLifetimeEvalSuite({
        executeOutDir,
        lifetimeExePath,
        specializedDistDir,
        win32WasmPath,
        win32CapabilitiesPath,
        win32BuildRecordPath,
        trialsPerScenario,
        callsPerPhase,
        chromeBin,
        wineBin,
      });
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(report));
      return report.allPassed ? 0 : 1;
    }

    case "reaggregate": {
      const reportPath = args[1];
      if (!reportPath) {
        throw new Error("Missing report path: winecute reaggregate <report.json> [--out <out.json>] [--min-pairs <n>]");
      }
      const raw = JSON.parse(readFileSync(reportPath, "utf8")) as unknown;
      const minPairsRaw = getFlag(args, "--min-pairs");
      const minRequiredPairs = minPairsRaw ? Number(minPairsRaw) : undefined;
      const reagg = reaggregateEvalReport(raw, { minRequiredPairs });
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(reagg));
      return reagg.allTransferInvariantsOk ? 0 : 1;
    }

    default:
      throw new Error(`Unknown command: ${cmd}`);
  }
}
