import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { parsePe32Plus } from "./pe/parser.ts";
import { buildRuntimeInventory, sha256Bytes } from "./inventory/inventory.ts";
import { parseTraceJsonl, runPeTrace, serializeTraceJsonl } from "./trace/tracer.ts";
import { generatePlanV1, serializeCanonicalJson } from "./plan/planner.ts";
import { packFromPlan } from "./pack/packer.ts";
import { verifyPackedDir } from "./verify/verifier.ts";
import { runBenchSuite } from "./bench/bench.ts";
import type { BenchConditionId } from "./bench/bench.ts";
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
        "  winecute trace <pe.exe> --runtime <runtimeDir> --out <trace.jsonl>",
        "  winecute plan --imports <imports.json> --inventory <inventory.json> --trace <trace.jsonl> --out <plan.json> [--profile online|offline]",
        "  winecute pack --plan <plan.json> --runtime <runtimeDir> --out <distDir>",
        "  winecute verify <distDir>",
        "  winecute bench --fixture <name> --pe <pe.exe> --runtime-full <distFull> --runtime-spec <distSpec> --out <results.json>",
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
      if (!pePath) throw new Error("Missing PE path: winecute trace <pe.exe> --runtime <runtimeDir> --out <trace.jsonl>");
      const peArgsRaw = getFlag(args, "--args");
      const peArgs = peArgsRaw ? peArgsRaw.split(/\s+/).filter(Boolean) : [];
      const res = runPeTrace(pePath, runtimeDir, peArgs);
      writeOut(getFlag(args, "--out"), serializeTraceJsonl(res.events));
      return 0;
    }

    case "plan": {
      const importsPath = getFlag(args, "--imports");
      const inventoryPath = getFlag(args, "--inventory");
      const tracePath = getFlag(args, "--trace");
      const profile = (getFlag(args, "--profile") ?? "online") as PlanProfile;
      const runtimeRevision = getFlag(args, "--runtime-revision") ?? "wine-system-unpinned";
      const excludeUnobservedOptional = hasFlag(args, "--exclude-unobserved-optional");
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
      const traceEvents = parseTraceJsonl(readFileSync(tracePath, "utf8"));
      const plan = generatePlanV1(importsDoc, inventory, traceEvents, {
        profile,
        targetPeSha256: importsDoc.peSha256,
        runtimeRevision,
        excludeUnobservedOptional,
        capabilities,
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
      const fixtureName = getFlag(args, "--fixture") ?? "probe";
      const pePath = getFlag(args, "--pe") ?? path.join("fixtures", fixtureName, `${fixtureName}.exe`);
      const fullRuntimeDir = getFlag(args, "--runtime-full") ?? path.join("dist", `${fixtureName}-full`);
      const specializedDistDir = getFlag(args, "--runtime-spec") ?? path.join("dist", fixtureName);
      const trialsPerMode = Number(getFlag(args, "--trials") ?? "5");
      const conditionsRaw = getFlag(args, "--conditions");
      const conditions = (
        conditionsRaw ? conditionsRaw.split(",").filter(Boolean) : ["A", "B"]
      ) as BenchConditionId[];
      const win32WasmPath = getFlag(args, "--win32-wasm");
      const win32CapabilitiesPath = getFlag(args, "--win32-capabilities");
      const win32MbtCommit = getFlag(args, "--win32-commit");
      const report = await runBenchSuite({
        fixtureName,
        pePath,
        fullRuntimeDir,
        specializedDistDir,
        trialsPerMode,
        conditions,
        win32WasmPath,
        win32CapabilitiesPath,
        win32MbtCommit,
      });
      writeOut(getFlag(args, "--out"), serializeCanonicalJson(report));
      const anyFail = report.trials.some((t) => t.status === "FAIL");
      return anyFail ? 1 : 0;
    }

    default:
      throw new Error(`Unknown command: ${cmd}`);
  }
}
