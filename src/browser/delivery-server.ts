import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { sha256Bytes } from "../inventory/inventory.ts";
import { verifyPackedDir } from "../verify/verifier.ts";
import type { PackManifestV1 } from "../pack/packer.ts";
import {
  classifyTransferUrl,
  computeExclusiveTransferBreakdown,
  normalizeTransferPathname,
} from "./eval-stats.ts";
import type { TransferCategory } from "./eval-stats.ts";

export type DeliveryMode = "full" | "specialized";

export interface HttpTransferRecord {
  requestSeq: number;
  trialId: string;
  method: string;
  url: string;
  normalizedPath: string;
  transferCategory: TransferCategory;
  status: number;
  plannedBodyBytes: number;
  finishedBodyBytes: number;
  bytesSent: number;
  completed: boolean;
  aborted: boolean;
  sha256: string;
  sourceKind: string;
  contentType: string;
  policy: string;
  isVariableControlPayload: boolean;
  timestampMs: number;
  acceptedAtEpochMs: number;
  finishedAtEpochMs: number | null;
}

export interface ServerTransferSummary {
  trialId: string;
  requests: number;
  okCount: number;
  notFoundCount: number;
  abortedCount: number;
  inFlightCount: number;
  plannedBodyBytes: number;
  finishedBodyBytes: number;
  abortedBodyBytes: number;
  bytesSent: number;
  variableControlBytes: number;
  fixedAssetFinishedBytes: number;
  completedBodyBytes: number;
  controlCompletedBytes: number;
  asyncPulmuCompletedBytes: number;
  otherAssetsCompletedBytes: number;
  non200CompletedBytes: number;
  inFlightPlannedBytes: number;
  duplicateCompletedUrlCount: number;
  classificationInvariantOk: boolean;
  crossTrialBleedCount: number;
  filesServed: string[];
  filesNotFound: string[];
  filesAborted: string[];
  filesInFlight: string[];
  fallbackToFullCount: number;
  records: HttpTransferRecord[];
}

export interface AssetProvenanceRecord {
  url: string;
  sourceKind:
    | "execute_root_harness"
    | "guest_pe"
    | "guest_app_dll"
    | "winecute_pack_manifest"
    | "full_baseline"
    | "win32_mbt_wasm";
  sha256: string;
  bytes: number;
}

export class Win32PrelaunchVerifyError extends Error {
  readonly phase = "prelaunch_verify" as const;
  readonly errorCode: string;
  readonly targetUrl: string;
  readonly expectedSha256: string;
  readonly actualSha256: string;

  constructor(
    errorCode: string,
    targetUrl: string,
    expectedSha256: string,
    actualSha256: string,
    message: string,
  ) {
    super(message);
    this.name = "Win32PrelaunchVerifyError";
    this.errorCode = errorCode;
    this.targetUrl = targetUrl;
    this.expectedSha256 = expectedSha256;
    this.actualSha256 = actualSha256;
  }
}

export interface DeliveryServerOptions {
  mode: DeliveryMode;
  executeOutDir: string;
  probeExePath: string;
  probeHelperDllPath?: string;
  probeBranchBDllPath?: string;
  /**
   * Optional guest start marker prefix for chunk-safe firstResponseMs detection.
   * Defaults to "WINECUTE_PROBE_START".
   */
  startMarkerPrefix?: string;
  specializedDistDir?: string;
  cacheControl?: string;
  /**
   * Guest input parameters written to C:\winecute_input.txt inside the guest FS.
   */
  trialInput?: {
    trialId: string;
    seed: number;
    iterations: number;
    branch: "a" | "b";
  };
  /**
   * Negative-test fault injections:
   * - omitAssets: HTTP server returns 404 for these URLs/basenames (tests delivery failure).
   * - omitFromGuestFs: browser skips placing these DLLs into guest FS (tests guest LoadLibrary failure).
   * - corruptAsset: flips first byte on HTTP 200 response (tests SHA-256 verification).
   * - corruptManifest: serves invalid JSON on HTTP 200 for /manifest.v1.json.
   * - corruptWin32Capabilities: serves invalid contract JSON on HTTP 200 for /win32_capabilities.json.
   * - win32WasmBytesOverride: test-only replacement Wasm binary served ONLY during negative tests.
   */
  omitAssets?: string[];
  omitFromGuestFs?: string[];
  corruptAsset?: string;
  corruptManifest?: boolean;
  corruptWin32Capabilities?: boolean;
  skipStartupVerify?: boolean;
  /**
   * Optional win32.mbt Wasm artifact path, independent expected SHA-256 from build record,
   * contract path, and toggle (default OFF).
   * Test-only overrides must pass `testOnlyExpectedWin32WasmSha256` separately from production lock.
   */
  win32WasmPath?: string;
  expectedWin32WasmSha256?: string;
  win32WasmBytesOverride?: Buffer;
  testOnlyExpectedWin32WasmSha256?: string;
  win32CapabilitiesPath?: string;
  enableWin32MbtMulDiv?: boolean;
  /**
   * Experimental opt-in Wasm-to-Wasm direct call fast-path (default OFF).
   * Only active when both enableWin32MbtMulDiv and enableWin32MbtMulDivDirect are true.
   */
  enableWin32MbtMulDivDirect?: boolean;
  /**
   * Experimental opt-in non-trap (zero-INT3) dispatch fast-path (default OFF).
   * Only active when both enableWin32MbtMulDiv and enableWin32MbtMulDivNonTrap are true.
   */
  enableWin32MbtMulDivNonTrap?: boolean;
  /**
   * Test-only opt-in same-core kwemu_entry PC lifetime & live prologue invalidation test hook
   * (default OFF). Only active when enableWin32MbtMulDiv && enableWin32MbtMulDivNonTrap are true.
   */
  enableWin32MbtLifetimeTest?: boolean;
  /**
   * Experimental opt-in cold-startup pipeline optimization (default OFF).
   * Parallelizes /win32_capabilities.json + /win32_mbt.wasm fetches and overlaps
   * WebAssembly.compile(process.wasm) with DLL/Win32 asset fetches without relaxing
   * any SHA-256, capability, or ABI verification before guest launch.
   */
  enableStartupOpt?: boolean;
  /**
   * Test-only artificial response delay (ms) keyed by exact URL path (e.g. "/assets/kernelbase.dll").
   * Used only in automated unit tests for delayed-response, abort, and trial-boundary isolation.
   */
  testDelayMsByUrl?: Record<string, number>;
}

export interface RunningDeliveryServer {
  port: number;
  baseUrl: string;
  close: () => Promise<void>;
  setTrialInput: (input: { trialId: string; seed: number; iterations: number; branch: "a" | "b" }) => void;
  getTransferLog: (trialId?: string) => HttpTransferRecord[];
  resetTransferLog: () => void;
  getProvenance: () => AssetProvenanceRecord[];
  summarizeTransfer: (trialId?: string) => ServerTransferSummary;
}

const CORE_ROOT_SCRIPTS = new Set([
  "process-group.js",
  "network-host.js",
  "openal.js",
  "stream-stretch.js",
]);

function contentTypeFor(filePath: string): string {
  const lower = filePath.toLowerCase();
  if (lower.endsWith(".html")) return "text/html; charset=utf-8";
  if (lower.endsWith(".js") || lower.endsWith(".mjs")) return "text/javascript; charset=utf-8";
  if (lower.endsWith(".wasm")) return "application/wasm";
  if (lower.endsWith(".json")) return "application/json; charset=utf-8";
  if (lower.endsWith(".dll") || lower.endsWith(".drv") || lower.endsWith(".exe")) {
    return "application/octet-stream";
  }
  return "application/octet-stream";
}

function buildBrowserHtml(): string {
  return `<!doctype html>
<html>
<head>
  <meta charset="utf-8" />
  <title>winecute Chromium Execute Harness</title>
</head>
<body>
  <pre id="status">Running</pre>
  <script type="module">
    import { runProcessGroup } from "/process-group.js";

    const statusEl = document.getElementById("status");
    const navStart = performance.now();
    const decoder = new TextDecoder();
    const encoder = new TextEncoder();
    let stdout = "";
    let firstResponseMs = null;
    let firstResponseEpochMs = null;
    let deliveryPrepMs = null;
    let workerErrors = [];
    let win32MbtStats = null;
    const finiteOrNull = (v) => (typeof v === "number" && Number.isFinite(v) ? v : null);

    window.addEventListener("error", (ev) => {
      workerErrors.push("window.error:" + String(ev.message || ev.error || "unknown"));
    });
    window.addEventListener("unhandledrejection", (ev) => {
      workerErrors.push("unhandledrejection:" + String(ev.reason || "unknown"));
    });

    class HarnessFailure extends Error {
      constructor(phase, errorCode, targetUrl, httpStatus, message) {
        super(message);
        this.phase = phase;
        this.errorCode = errorCode;
        this.targetUrl = targetUrl;
        this.httpStatus = httpStatus;
      }
    }

    async function sha256Hex(arrayBuffer) {
      const digest = await crypto.subtle.digest("SHA-256", arrayBuffer);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }

    async function fetchStrict(url, phase, expectedSha256) {
      const res = await fetch(url);
      if (!res.ok) {
        throw new HarnessFailure(
          phase,
          "HTTP_" + res.status,
          url,
          res.status,
          "HTTP " + res.status + " fetching " + url,
        );
      }
      const buf = await res.arrayBuffer();
      if (expectedSha256) {
        const actual = await sha256Hex(buf);
        if (actual !== expectedSha256) {
          throw new HarnessFailure(
            "hash_verify",
            "HASH_MISMATCH",
            url,
            res.status,
            "SHA-256 mismatch for " + url + ": expected=" + expectedSha256 + " actual=" + actual,
          );
        }
      }
      return new Uint8Array(buf);
    }

    function validateWin32CapabilitiesContract(contract) {
      if (!contract || contract.schemaVersion !== 1 || !Array.isArray(contract.capabilities)) {
        throw new HarnessFailure(
          "win32_contract",
          "INVALID_WIN32_CAPABILITIES",
          "/win32_capabilities.json",
          200,
          "Invalid win32.mbt capabilities schema",
        );
      }
      if (!Array.isArray(contract.wasmArtifact?.importsRequired) || contract.wasmArtifact.importsRequired.length !== 0) {
        throw new HarnessFailure(
          "win32_contract",
          "NON_ZERO_WASM_IMPORTS_CONTRACT",
          "/win32_capabilities.json",
          200,
          "win32.mbt wasmArtifact.importsRequired must be empty",
        );
      }
      const mulDivCap = contract.capabilities.find((c) => c && c.id === "win32.kernel32.MulDiv.v1");
      if (
        !mulDivCap ||
        mulDivCap.stateDependency !== "pure" ||
        mulDivCap.optInRuntimeReplacement !== true ||
        mulDivCap.defaultEnabled !== false ||
        mulDivCap.wasmExport !== "win32_mul_div" ||
        mulDivCap.callingConvention !== "win64" ||
        mulDivCap.conditions?.machine !== "AMD64"
      ) {
        throw new HarnessFailure(
          "win32_contract",
          "MULDIV_CONTRACT_MISMATCH",
          "/win32_capabilities.json",
          200,
          "win32.kernel32.MulDiv.v1 contract validation failed",
        );
      }
    }

    async function run() {
      const configStart = performance.now();
      const cfgRes = await fetch("/run-config.json");
      if (!cfgRes.ok) {
        throw new HarnessFailure("config_fetch", "HTTP_" + cfgRes.status, "/run-config.json", cfgRes.status, "Config fetch failed");
      }
      const cfg = await cfgRes.json();
      const configFetchMs = performance.now() - configStart;
      const enableStartupOpt = Boolean(cfg.enableStartupOpt);
      const omitFs = new Set((cfg.omitFromGuestFs || []).map((s) => s.toLowerCase()));
      const trialId = cfg.trialInput?.trialId || "default";
      const startPrefix = (typeof cfg.startMarkerPrefix === "string" && cfg.startMarkerPrefix.length > 0)
        ? cfg.startMarkerPrefix
        : "WINECUTE_PROBE_START";
      const escapedPrefix = startPrefix.replace(/[.*+?^$()|[\\]\\\\]/g, "\\\\$&");
      const startMarkerRegex = new RegExp(escapedPrefix + " TRIAL_ID=" + trialId.replace(/[.*+?^$()|[\\]\\\\]/g, "\\\\$&") + "\\\\b");

      const expectedHashes = new Map();
      let eagerDlls = [];
      let manifestFetchAndParseMs = 0;

      if (cfg.mode === "specialized") {
        const manifestStart = performance.now();
        const manifestRes = await fetch("/manifest.v1.json");
        if (!manifestRes.ok) {
          throw new HarnessFailure(
            "manifest_fetch",
            "HTTP_" + manifestRes.status,
            "/manifest.v1.json",
            manifestRes.status,
            "Manifest fetch failed",
          );
        }
        const manifestText = await manifestRes.text();
        let manifest;
        try {
          manifest = JSON.parse(manifestText);
        } catch (err) {
          throw new HarnessFailure(
            "manifest_parse",
            "INVALID_MANIFEST_JSON",
            "/manifest.v1.json",
            manifestRes.status,
            "Manifest JSON parse error: " + String(err),
          );
        }
        if (!manifest || manifest.schemaVersion !== 1 || !Array.isArray(manifest.files)) {
          throw new HarnessFailure(
            "manifest_parse",
            "INVALID_MANIFEST_SCHEMA",
            "/manifest.v1.json",
            manifestRes.status,
            "Manifest schema invalid",
          );
        }
        for (const f of manifest.files) {
          if (typeof f.relativePath !== "string" || typeof f.sha256 !== "string") {
            throw new HarnessFailure(
              "manifest_parse",
              "INVALID_MANIFEST_ENTRY",
              "/manifest.v1.json",
              manifestRes.status,
              "Manifest entry invalid",
            );
          }
          expectedHashes.set(f.relativePath, f.sha256);
          const lower = f.relativePath.toLowerCase();
          if (f.loadPhase === "eager" && (lower.endsWith(".dll") || lower.endsWith(".drv"))) {
            eagerDlls.push(f.relativePath);
          }
        }
        manifestFetchAndParseMs = performance.now() - manifestStart;
      } else {
        // Exact upstream disjukr/execute lib/browser/amd64-libraries.js eager preload list
        // (compiled into server-worker.js at build time, not served as a standalone file).
        eagerDlls = [
          "kernelbase.dll", "user32.dll", "gdi32.dll", "dwmapi.dll", "shell32.dll", "dcomp.dll",
          "comctl32.dll", "comdlg32.dll", "propsys.dll", "combase.dll", "ole32.dll", "dxgi.dll",
          "d3d9.dll", "rpcrt4.dll", "shlwapi.dll", "ucrtbase.dll", "crypt32.dll", "cryptsp.dll", "oleaut32.dll",
          "uiautomationcore.dll", "sechost.dll", "shcore.dll", "version.dll", "urlmon.dll", "iertutil.dll", "bcrypt.dll",
          "gdiplus.dll", "winspool.drv", "uxtheme.dll", "elscore.dll", "dwrite.dll", "bcp47langs.dll",
          "powrprof.dll", "wintypes.dll", "imm32.dll", "cfgmgr32.dll", "userenv.dll", "profapi.dll", "winmm.dll", "msctf.dll",
        ];
      }

      const verifyHashes = Boolean(cfg.verifyHashes);
      const processWasmSha = verifyHashes ? expectedHashes.get("process.wasm") : undefined;
      const assetsBarrierStart = performance.now();
      let processWasmFetchVerifyMs = null;
      let processWasmCompileMs = null;
      let win32CapFetchAndValidateMs = null;
      let win32WasmFetchVerifyCompileMs = null;

      const processWasmTask = (async () => {
        const pFetchStart = performance.now();
        const bytes = await fetchStrict("/assets/process.wasm", "asset_fetch", processWasmSha);
        processWasmFetchVerifyMs = performance.now() - pFetchStart;
        if (!enableStartupOpt) {
          return { bytes, module: null };
        }
        // Candidate startupOpt overlaps WebAssembly.compile(process.wasm) with DLL/Win32 fetches
        // only AFTER process.wasm SHA-256 verification has succeeded.
        const pCompStart = performance.now();
        let mod;
        try {
          mod = await WebAssembly.compile(bytes);
        } catch (err) {
          throw new HarnessFailure("wasm_compile", "WASM_COMPILE_ERROR", "/assets/process.wasm", 200, String(err));
        }
        processWasmCompileMs = performance.now() - pCompStart;
        return { bytes, module: mod };
      })();

      const fetchPromises = [
        processWasmTask,
        fetchStrict("/probe.exe", "asset_fetch", cfg.probeExeSha256),
        !cfg.hasHelperDll || omitFs.has("probe_helper.dll")
          ? Promise.resolve(null)
          : fetchStrict("/probe_helper.dll", "asset_fetch", cfg.probeHelperSha256),
        cfg.hasBranchBDll && !omitFs.has("probe_branch_b.dll")
          ? fetchStrict("/probe_branch_b.dll", "asset_fetch", cfg.probeBranchBSha256)
          : Promise.resolve(null),
      ];

      const dllPromises = eagerDlls.map(async (relPath) => {
        const sha = verifyHashes ? expectedHashes.get(relPath) : undefined;
        const bytes = await fetchStrict("/assets/" + relPath, "asset_fetch", sha);
        const baseName = relPath.split("/").pop();
        return [baseName, bytes];
      });

      const win32Promise = cfg.enableWin32MbtMulDiv
        ? (async () => {
            const fetchAndValidateCap = async () => {
              const capStart = performance.now();
              const capBytes = await fetchStrict("/win32_capabilities.json", "win32_contract", undefined);
              let contract;
              try {
                contract = JSON.parse(decoder.decode(capBytes));
              } catch (err) {
                throw new HarnessFailure(
                  "win32_contract",
                  "INVALID_WIN32_CAPABILITIES_JSON",
                  "/win32_capabilities.json",
                  200,
                  "Failed to parse /win32_capabilities.json: " + String(err),
                );
              }
              validateWin32CapabilitiesContract(contract);
              win32CapFetchAndValidateMs = performance.now() - capStart;
              return contract;
            };

            const fetchVerifyCompileWasm = async () => {
              const wasmStart = performance.now();
              const wasmBytes = await fetchStrict("/win32_mbt.wasm", "asset_fetch", cfg.win32WasmSha256);
              let mod;
              try {
                mod = await WebAssembly.compile(wasmBytes);
              } catch (err) {
                throw new HarnessFailure("wasm_compile", "WIN32_WASM_COMPILE_ERROR", "/win32_mbt.wasm", 200, String(err));
              }
              if (WebAssembly.Module.imports(mod).length !== 0) {
                throw new HarnessFailure(
                  "win32_contract",
                  "NON_ZERO_WASM_IMPORTS",
                  "/win32_mbt.wasm",
                  200,
                  "win32_mbt.wasm requires non-zero imports",
                );
              }
              const hasExport = WebAssembly.Module.exports(mod).some(
                (e) => e.name === "win32_mul_div" && e.kind === "function",
              );
              if (!hasExport) {
                throw new HarnessFailure(
                  "win32_contract",
                  "MISSING_WIN32_MULDIV_EXPORT",
                  "/win32_mbt.wasm",
                  200,
                  "win32_mbt.wasm missing win32_mul_div function export",
                );
              }
              win32WasmFetchVerifyCompileMs = performance.now() - wasmStart;
              return mod;
            };

            if (enableStartupOpt) {
              // Parallelize independent capability contract + Wasm fetch/verify/compile;
              // both MUST succeed before runProcessGroup launches.
              const [, mod] = await Promise.all([fetchAndValidateCap(), fetchVerifyCompileWasm()]);
              return mod;
            }
            await fetchAndValidateCap();
            return await fetchVerifyCompileWasm();
          })()
        : Promise.resolve(null);

      const [coreAssets, dllEntries, win32MbtModule] = await Promise.all([
        Promise.all(fetchPromises),
        Promise.all(dllPromises),
        win32Promise,
      ]);
      const assetsFetchAndVerifyMs = performance.now() - assetsBarrierStart;
      const [processWasmResult, probeBytes, helperBytes, branchBBytes] = coreAssets;

      let coreModule = processWasmResult.module;
      if (!coreModule) {
        const pCompStart = performance.now();
        try {
          coreModule = await WebAssembly.compile(processWasmResult.bytes);
        } catch (err) {
          throw new HarnessFailure("wasm_compile", "WASM_COMPILE_ERROR", "/assets/process.wasm", 200, String(err));
        }
        processWasmCompileMs = performance.now() - pCompStart;
      }

      const files = Object.create(null);
      files["C:\\\\probe.exe"] = probeBytes;
      if (helperBytes) {
        files["C:\\\\probe_helper.dll"] = helperBytes;
      }
      if (branchBBytes) {
        files["C:\\\\probe_branch_b.dll"] = branchBBytes;
      }
      if (cfg.trialInput) {
        const inputText =
          cfg.trialInput.trialId + " " +
          String(cfg.trialInput.seed) + " " +
          String(cfg.trialInput.iterations) + " " +
          cfg.trialInput.branch + "\\n";
        files["C:\\\\winecute_input.txt"] = encoder.encode(inputText);
      }
      for (const [name, bytes] of dllEntries) {
        files[name] = bytes;
      }

      const runOptions = {
        baseURL: new URL("/assets/", document.baseURI),
        onWin32MbtStats: (stats) => {
          if (!stats || typeof stats !== "object") return;
          win32MbtStats = {
            coreInstanceId: typeof stats.coreInstanceId === "string" ? stats.coreInstanceId : null,
            dispatchMode: typeof stats.dispatchMode === "string" ? stats.dispatchMode : null,
            observerArmed: typeof stats.observerArmed === "boolean" ? stats.observerArmed : null,
            targetInt3Observed: finiteOrNull(stats.targetInt3Observed),
            unrelatedInt3Observed: finiteOrNull(stats.unrelatedInt3Observed),
            kwemuEntryFallbacks: finiteOrNull(stats.kwemuEntryFallbacks),
            prologueMismatches: finiteOrNull(stats.prologueMismatches),
            bindingGeneration: finiteOrNull(stats.bindingGeneration),
            bindingOwnerId: finiteOrNull(stats.bindingOwnerId),
            mappingVersion: finiteOrNull(stats.mappingVersion),
            bindingMappingVersion: finiteOrNull(stats.bindingMappingVersion),
            registeredPcHex: typeof stats.registeredPcHex === "string" ? stats.registeredPcHex : null,
            unmapInvalidations: finiteOrNull(stats.unmapInvalidations),
            rejectedInvalidBinds: finiteOrNull(stats.rejectedInvalidBinds),
            lastClearReason: typeof stats.lastClearReason === "string" ? stats.lastClearReason : null,
            postTeardownRegisteredPcHex:
              typeof stats.postTeardownRegisteredPcHex === "string" ? stats.postTeardownRegisteredPcHex : null,
            postTeardownClearReason:
              typeof stats.postTeardownClearReason === "string" ? stats.postTeardownClearReason : null,
            lifetimeEvents: Array.isArray(stats.lifetimeEvents) ? stats.lifetimeEvents : [],
            fixtureMulDivCalls: finiteOrNull(stats.fixtureMulDivCalls),
            internalMulDivCalls: finiteOrNull(stats.internalMulDivCalls),
            attempted: finiteOrNull(stats.attempted),
            handled: finiteOrNull(stats.handled),
            committed: finiteOrNull(stats.committed),
            failed: finiteOrNull(stats.failed),
            delegated: finiteOrNull(stats.delegated),
            int3Traps: finiteOrNull(stats.int3Traps),
            nonTrapCalls: finiteOrNull(stats.nonTrapCalls),
            nonTrapMode: typeof stats.nonTrapMode === "boolean" ? stats.nonTrapMode : null,
            entryByteBefore: finiteOrNull(stats.entryByteBefore),
            entryByteAfterBind: finiteOrNull(stats.entryByteAfterBind),
            entryByteAfterRun: finiteOrNull(stats.entryByteAfterRun),
            entryPrologueBeforeHex:
              typeof stats.entryPrologueBeforeHex === "string" ? stats.entryPrologueBeforeHex : null,
            entryPrologueAfterBindHex:
              typeof stats.entryPrologueAfterBindHex === "string" ? stats.entryPrologueAfterBindHex : null,
            entryPrologueAfterRunHex:
              typeof stats.entryPrologueAfterRunHex === "string" ? stats.entryPrologueAfterRunHex : null,
            staleBindingDetected:
              typeof stats.staleBindingDetected === "boolean" ? stats.staleBindingDetected : null,
            hookBound: typeof stats.hookBound === "boolean" ? stats.hookBound : null,
          };
        },
      };
      if (cfg.enableWin32MbtMulDiv && win32MbtModule) {
        runOptions.win32MbtMulDiv = true;
        runOptions.win32MbtMulDivDirect = Boolean(cfg.enableWin32MbtMulDivDirect);
        runOptions.win32MbtMulDivNonTrap = Boolean(cfg.enableWin32MbtMulDivNonTrap);
        runOptions.win32MbtLifetimeTest = Boolean(cfg.enableWin32MbtLifetimeTest);
        runOptions.win32MbtModule = win32MbtModule;
      }

      const guestStart = performance.now();
      deliveryPrepMs = guestStart - navStart;

      const exitCode = await runProcessGroup(
        coreModule,
        files,
        "C:\\\\probe.exe",
        (chunk) => {
          const text = typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
          stdout += text;
          // Chunk-safe detection of guest start marker with matching trialId
          if (firstResponseMs === null && startMarkerRegex.test(stdout)) {
            firstResponseMs = performance.now() - navStart;
            firstResponseEpochMs = Date.now();
          }
        },
        runOptions,
      );
      const guestEnd = performance.now();
      const guestExitEpochMs = Date.now();

      let failure = null;
      if (exitCode !== 0) {
        let errorCode = "GUEST_NON_ZERO_EXIT_" + exitCode;
        if (stdout.includes("ERROR: failed to load probe_branch_b.dll")) {
          errorCode = "GUEST_LOADLIBRARY_FAILED";
        } else if (stdout.includes("ERROR: failed to load probe_helper.dll")) {
          errorCode = "GUEST_LOADLIBRARY_FAILED";
        }
        failure = {
          phase: "guest_exec",
          errorCode,
          targetUrl: null,
          httpStatus: null,
          message: "Guest exited with code " + exitCode,
        };
      }

      const result = {
        ok: exitCode === 0 && workerErrors.length === 0,
        exitCode,
        failure,
        workerErrors,
        stdout,
        deliveryPrepMs,
        firstResponseMs,
        firstResponseEpochMs,
        guestDurationMs: guestEnd - guestStart,
        guestExitEpochMs,
        totalPageMs: guestEnd - navStart,
        browserBreakdown: {
          clockDomain: "browser_main_performance_now",
          configFetchMs,
          manifestFetchAndParseMs,
          assetsFetchAndVerifyMs,
          processWasmFetchVerifyMs,
          processWasmCompileMs,
          win32CapFetchAndValidateMs,
          win32WasmFetchVerifyCompileMs,
          deliveryPrepMs,
          firstResponseMs,
          startupToFirstResponseMs:
            deliveryPrepMs !== null && firstResponseMs !== null ? firstResponseMs - deliveryPrepMs : null,
          guestDurationMs: guestEnd - guestStart,
          totalPageMs: guestEnd - navStart,
          overlaps: {
            win32ParallelWithAssets: Boolean(cfg.enableWin32MbtMulDiv),
            win32CapAndWasmParallel: Boolean(enableStartupOpt && cfg.enableWin32MbtMulDiv),
            processWasmCompileOverlappedWithAssets: enableStartupOpt,
          },
        },
        eagerDllCount: eagerDlls.length,
        eagerDlls,
        muldivWasmCalls: win32MbtStats ? win32MbtStats.fixtureMulDivCalls : null,
        fixtureMulDivCalls: win32MbtStats ? win32MbtStats.fixtureMulDivCalls : null,
        internalMulDivCalls: win32MbtStats ? win32MbtStats.internalMulDivCalls : null,
        win32MbtStats,
        hookBound: win32MbtStats ? win32MbtStats.hookBound : null,
      };
      window.__WINECUTE_RESULT__ = result;
      statusEl.textContent = JSON.stringify({
        ok: result.ok,
        exitCode,
        firstResponseMs,
        fixtureMulDivCalls: win32MbtStats ? win32MbtStats.fixtureMulDivCalls : null,
        internalMulDivCalls: win32MbtStats ? win32MbtStats.internalMulDivCalls : null,
        hookBound: win32MbtStats ? win32MbtStats.hookBound : null,
      });
    }

    run().catch((err) => {
      const now = performance.now();
      const failure =
        err && typeof err === "object" && "phase" in err
          ? {
              phase: err.phase,
              errorCode: err.errorCode,
              targetUrl: err.targetUrl ?? null,
              httpStatus: err.httpStatus ?? null,
              message: String(err.message || err),
            }
          : {
              phase: "guest_exec",
              errorCode: "UNCAUGHT_HARNESS_ERROR",
              targetUrl: null,
              httpStatus: null,
              message: String(err && err.stack ? err.stack : err),
            };
      const result = {
        ok: false,
        exitCode: -1,
        failure,
        workerErrors,
        stdout,
        deliveryPrepMs,
        firstResponseMs,
        firstResponseEpochMs,
        guestDurationMs: null,
        guestExitEpochMs: Date.now(),
        totalPageMs: now - navStart,
        eagerDllCount: 0,
        eagerDlls: [],
        muldivWasmCalls: win32MbtStats ? win32MbtStats.fixtureMulDivCalls : null,
        fixtureMulDivCalls: win32MbtStats ? win32MbtStats.fixtureMulDivCalls : null,
        internalMulDivCalls: win32MbtStats ? win32MbtStats.internalMulDivCalls : null,
        win32MbtStats,
        hookBound: win32MbtStats ? win32MbtStats.hookBound : null,
      };
      window.__WINECUTE_RESULT__ = result;
      statusEl.textContent = JSON.stringify({ ok: false, failure });
    });
  </script>
</body>
</html>
`;
}

export async function startDeliveryServer(
  options: DeliveryServerOptions,
): Promise<RunningDeliveryServer> {
  const executeOutAbs = path.resolve(options.executeOutDir);
  const assetsRootAbs = path.join(executeOutAbs, "assets");
  const probeExeBytes = readFileSync(path.resolve(options.probeExePath));
  const probeHelperBytes = options.probeHelperDllPath
    ? readFileSync(path.resolve(options.probeHelperDllPath))
    : null;
  const probeBranchBBytes = options.probeBranchBDllPath
    ? readFileSync(path.resolve(options.probeBranchBDllPath))
    : null;
  const win32WasmBytes = options.win32WasmBytesOverride
    ? options.win32WasmBytesOverride
    : options.win32WasmPath
      ? readFileSync(path.resolve(options.win32WasmPath))
      : null;
  const win32CapabilitiesRaw = options.win32CapabilitiesPath
    ? readFileSync(path.resolve(options.win32CapabilitiesPath), "utf8")
    : null;

  const probeExeSha256 = sha256Bytes(probeExeBytes);
  const probeHelperSha256 = probeHelperBytes ? sha256Bytes(probeHelperBytes) : undefined;
  const probeBranchBSha256 = probeBranchBBytes ? sha256Bytes(probeBranchBBytes) : undefined;
  const actualWin32WasmSha256 = win32WasmBytes ? sha256Bytes(win32WasmBytes) : undefined;

  // Independent pre-launch Wasm SHA-256 verification against build record (rejects same-ABI disk swap)
  let win32WasmSha256: string | undefined = actualWin32WasmSha256;
  if (options.enableWin32MbtMulDiv && win32WasmBytes && actualWin32WasmSha256) {
    if (options.win32WasmBytesOverride) {
      if (
        options.testOnlyExpectedWin32WasmSha256 &&
        actualWin32WasmSha256 !== options.testOnlyExpectedWin32WasmSha256
      ) {
        throw new Win32PrelaunchVerifyError(
          "TEST_WASM_SHA_MISMATCH",
          "/win32_mbt.wasm",
          options.testOnlyExpectedWin32WasmSha256,
          actualWin32WasmSha256,
          `Test-only Wasm SHA-256 mismatch: expected=${options.testOnlyExpectedWin32WasmSha256} actual=${actualWin32WasmSha256}`,
        );
      }
      win32WasmSha256 = options.testOnlyExpectedWin32WasmSha256 ?? actualWin32WasmSha256;
    } else if (options.expectedWin32WasmSha256) {
      if (actualWin32WasmSha256 !== options.expectedWin32WasmSha256) {
        throw new Win32PrelaunchVerifyError(
          "WIN32_WASM_BUILD_RECORD_MISMATCH",
          "/win32_mbt.wasm",
          options.expectedWin32WasmSha256,
          actualWin32WasmSha256,
          `Pre-launch Wasm build-record mismatch: expected=${options.expectedWin32WasmSha256} actual=${actualWin32WasmSha256}`,
        );
      }
      win32WasmSha256 = options.expectedWin32WasmSha256;
    }
  }

  let currentTrialInput = options.trialInput ?? {
    trialId: "default",
    seed: 42,
    iterations: 100000,
    branch: "a" as const,
  };

  const omitSet = new Set((options.omitAssets ?? []).map((s) => s.toLowerCase()));
  const corruptLower = options.corruptAsset?.toLowerCase() ?? null;
  const cacheControl = options.cacheControl ?? "no-store";

  let manifestRaw = "";
  let allowedSpecializedAssets: Map<string, string> | null = null;
  const provenance: AssetProvenanceRecord[] = [
    { url: "/probe.exe", sourceKind: "guest_pe", sha256: probeExeSha256, bytes: probeExeBytes.byteLength },
  ];
  if (probeHelperBytes && probeHelperSha256) {
    provenance.push({
      url: "/probe_helper.dll",
      sourceKind: "guest_app_dll",
      sha256: probeHelperSha256,
      bytes: probeHelperBytes.byteLength,
    });
  }
  if (probeBranchBBytes && probeBranchBSha256) {
    provenance.push({
      url: "/probe_branch_b.dll",
      sourceKind: "guest_app_dll",
      sha256: probeBranchBSha256,
      bytes: probeBranchBBytes.byteLength,
    });
  }
  if (win32WasmBytes && win32WasmSha256) {
    provenance.push({
      url: "/win32_mbt.wasm",
      sourceKind: "win32_mbt_wasm",
      sha256: win32WasmSha256,
      bytes: win32WasmBytes.byteLength,
    });
  }

  for (const scriptName of CORE_ROOT_SCRIPTS) {
    const p = path.resolve(executeOutAbs, scriptName);
    if (existsSync(p)) {
      const b = readFileSync(p);
      provenance.push({
        url: `/${scriptName}`,
        sourceKind: "execute_root_harness",
        sha256: sha256Bytes(b),
        bytes: b.byteLength,
      });
    }
  }

  if (options.mode === "specialized") {
    if (!options.specializedDistDir) {
      throw new Error("specializedDistDir is required when mode === 'specialized'");
    }
    const distAbs = path.resolve(options.specializedDistDir);
    if (!options.skipStartupVerify) {
      const v = verifyPackedDir(distAbs);
      if (!v.ok) {
        throw new Error(
          `Refusing to serve invalid specialized dist (${distAbs}): ${v.errors.map((e) => `${e.code}:${e.message}`).join("; ")}`,
        );
      }
    }
    const manifestPath = path.join(distAbs, "manifest.v1.json");
    manifestRaw = readFileSync(manifestPath, "utf8");
    const manifest = JSON.parse(manifestRaw) as PackManifestV1;
    allowedSpecializedAssets = new Map();
    for (const f of manifest.files) {
      const fullPath = path.resolve(distAbs, "files", f.relativePath);
      allowedSpecializedAssets.set(f.relativePath.toLowerCase(), fullPath);
      provenance.push({
        url: `/assets/${f.relativePath}`,
        sourceKind: "winecute_pack_manifest",
        sha256: f.sha256,
        bytes: f.size,
      });
    }
  }

  const browserHtml = Buffer.from(buildBrowserHtml(), "utf8");
  const allTransferLog: HttpTransferRecord[] = [];
  let activeTrialLog: HttpTransferRecord[] = [];
  let activeTrialId = currentTrialInput.trialId;
  let requestSeq = 0;
  const startTime = Date.now();
  const delayMap = options.testDelayMsByUrl ?? {};

  const sourceKindForPolicy = (policy: string): string => {
    if (policy === "specialized-manifest") return "winecute_pack_manifest";
    if (policy === "full-baseline") return "full_baseline";
    if (policy === "win32-mbt-wasm") return "win32_mbt_wasm";
    if (policy === "guest-pe") return "guest_pe";
    if (policy === "guest-dll") return "guest_app_dll";
    if (policy === "execute-root-script" || policy === "harness") return "execute_root_harness";
    return policy;
  };

  const sendResponse = (
    req: IncomingMessage,
    res: ServerResponse,
    status: number,
    contentType: string,
    body: Buffer,
    policy: string,
    extraHeaders?: Record<string, string>,
    pinnedTrialId?: string,
  ): void => {
    const urlPath = req.url ?? "/";
    const normalizedPath = normalizeTransferPathname(urlPath);
    const transferCategory = classifyTransferUrl(urlPath);
    const trialId = pinnedTrialId ?? currentTrialInput.trialId;
    const acceptedAtEpochMs = Date.now();
    const rec: HttpTransferRecord = {
      requestSeq: ++requestSeq,
      trialId,
      method: req.method ?? "GET",
      url: urlPath,
      normalizedPath,
      transferCategory,
      status,
      plannedBodyBytes: body.byteLength,
      finishedBodyBytes: 0,
      bytesSent: 0,
      completed: false,
      aborted: false,
      sha256: sha256Bytes(body),
      sourceKind: sourceKindForPolicy(policy),
      contentType,
      policy,
      isVariableControlPayload: transferCategory === "control",
      timestampMs: acceptedAtEpochMs - startTime,
      acceptedAtEpochMs,
      finishedAtEpochMs: null,
    };
    allTransferLog.push(rec);
    if (trialId === activeTrialId) {
      activeTrialLog.push(rec);
    }

    res.once("finish", () => {
      rec.completed = true;
      rec.finishedBodyBytes = body.byteLength;
      rec.bytesSent = body.byteLength;
      rec.finishedAtEpochMs = Date.now();
    });
    res.once("close", () => {
      if (!res.writableFinished) {
        rec.aborted = true;
        rec.finishedAtEpochMs = Date.now();
      }
    });

    const writeNow = (): void => {
      if (res.destroyed || req.destroyed) {
        rec.aborted = true;
        rec.finishedAtEpochMs = Date.now();
        return;
      }
      res.writeHead(status, {
        "Content-Type": contentType,
        "Content-Length": String(body.byteLength),
        "Cross-Origin-Opener-Policy": "same-origin",
        "Cross-Origin-Embedder-Policy": "require-corp",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cache-Control": status === 200 ? cacheControl : "no-store",
        "X-Winecute-Policy": policy,
        "X-Winecute-Trial-Id": trialId,
        ...extraHeaders,
      });
      res.end(body);
    };

    const delayMs = delayMap[urlPath] ?? 0;
    if (delayMs > 0) {
      const timer = setTimeout(writeNow, delayMs);
      res.once("close", () => clearTimeout(timer));
    } else {
      writeNow();
    }
  };

  const maybeCorrupt = (name: string, buf: Buffer): Buffer => {
    if (
      corruptLower &&
      (name.toLowerCase() === corruptLower || name.toLowerCase().endsWith("/" + corruptLower))
    ) {
      const copy = Buffer.from(buf);
      if (copy.byteLength > 0) {
        copy[0] = (copy[0]! ^ 0xff) & 0xff;
      }
      return copy;
    }
    return buf;
  };

  const server: Server = createServer((req, res) => {
    // Pin trialId at request acceptance so resets or late arrivals never bleed across trials
    const acceptedTrialId = currentTrialInput.trialId;
    const respond = (
      status: number,
      contentType: string,
      body: Buffer,
      policy: string,
      extraHeaders?: Record<string, string>,
    ): void => sendResponse(req, res, status, contentType, body, policy, extraHeaders, acceptedTrialId);

    const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = decodeURIComponent(parsedUrl.pathname);

    if (pathname === "/" || pathname === "/index.html") {
      respond(200, "text/html; charset=utf-8", browserHtml, "harness");
      return;
    }

    if (pathname === "/run-config.json") {
      const payload = Buffer.from(
        JSON.stringify({
          mode: options.mode,
          verifyHashes: options.mode === "specialized",
          trialInput: currentTrialInput,
          startMarkerPrefix: options.startMarkerPrefix ?? "WINECUTE_PROBE_START",
          omitFromGuestFs: options.omitFromGuestFs ?? [],
          probeExeSha256,
          hasHelperDll: Boolean(probeHelperBytes),
          probeHelperSha256,
          hasBranchBDll: Boolean(probeBranchBBytes),
          probeBranchBSha256,
          enableWin32MbtMulDiv: Boolean(options.enableWin32MbtMulDiv),
          enableWin32MbtMulDivDirect: Boolean(
            options.enableWin32MbtMulDiv && options.enableWin32MbtMulDivDirect,
          ),
          enableWin32MbtMulDivNonTrap: Boolean(
            options.enableWin32MbtMulDiv && options.enableWin32MbtMulDivNonTrap,
          ),
          enableWin32MbtLifetimeTest: Boolean(
            options.enableWin32MbtMulDiv &&
              options.enableWin32MbtMulDivNonTrap &&
              options.enableWin32MbtLifetimeTest,
          ),
          enableStartupOpt: Boolean(options.enableStartupOpt),
          win32WasmSha256,
        }),
        "utf8",
      );
      respond(200, "application/json; charset=utf-8", payload, "config", {
        "Cache-Control": "no-store",
      });
      return;
    }

    if (pathname === "/manifest.v1.json") {
      if (options.mode !== "specialized") {
        respond(
          404,
          "text/plain; charset=utf-8",
          Buffer.from("Not in specialized mode"),
          "not-applicable",
        );
        return;
      }
      const body = options.corruptManifest
        ? Buffer.from("{CORRUPT_MANIFEST_JSON", "utf8")
        : Buffer.from(manifestRaw, "utf8");
      respond(200, "application/json; charset=utf-8", body, "manifest");
      return;
    }

    if (pathname === "/win32_capabilities.json") {
      if (!win32CapabilitiesRaw || omitSet.has("win32_capabilities.json")) {
        respond(
          404,
          "text/plain; charset=utf-8",
          Buffer.from("win32_capabilities.json unavailable"),
          "excluded-404",
        );
        return;
      }
      const body = options.corruptWin32Capabilities
        ? Buffer.from(JSON.stringify({ schemaVersion: 1, capabilities: [] }), "utf8")
        : Buffer.from(win32CapabilitiesRaw, "utf8");
      respond(200, "application/json; charset=utf-8", body, "win32-capabilities");
      return;
    }

    if (pathname === "/probe.exe") {
      if (omitSet.has("probe.exe")) {
        respond(404, "text/plain; charset=utf-8", Buffer.from("Omitted probe.exe"), "omitted-404");
        return;
      }
      respond(200, "application/octet-stream", maybeCorrupt("probe.exe", probeExeBytes), "guest-pe");
      return;
    }

    if (pathname === "/probe_helper.dll") {
      if (!probeHelperBytes || omitSet.has("probe_helper.dll")) {
        respond(
          404,
          "text/plain; charset=utf-8",
          Buffer.from("Omitted probe_helper.dll"),
          "omitted-404",
        );
        return;
      }
      respond(
        200,
        "application/octet-stream",
        maybeCorrupt("probe_helper.dll", probeHelperBytes),
        "guest-dll",
      );
      return;
    }

    if (pathname === "/probe_branch_b.dll") {
      if (!probeBranchBBytes || omitSet.has("probe_branch_b.dll")) {
        respond(
          404,
          "text/plain; charset=utf-8",
          Buffer.from("Omitted probe_branch_b.dll"),
          "omitted-404",
        );
        return;
      }
      respond(
        200,
        "application/octet-stream",
        maybeCorrupt("probe_branch_b.dll", probeBranchBBytes),
        "guest-dll",
      );
      return;
    }

    if (pathname === "/win32_mbt.wasm") {
      if (!win32WasmBytes || omitSet.has("win32_mbt.wasm")) {
        respond(
          404,
          "text/plain; charset=utf-8",
          Buffer.from("win32_mbt.wasm unavailable"),
          "excluded-404",
        );
        return;
      }
      respond(
        200,
        "application/wasm",
        maybeCorrupt("win32_mbt.wasm", win32WasmBytes),
        "win32-mbt-wasm",
      );
      return;
    }

    // Core browser runner scripts in executeOutDir root (process-group.js, etc.)
    const rootName = pathname.startsWith("/") ? pathname.slice(1) : pathname;
    if (CORE_ROOT_SCRIPTS.has(rootName)) {
      const fullPath = path.resolve(executeOutAbs, rootName);
      if (fullPath.startsWith(executeOutAbs + path.sep) && existsSync(fullPath)) {
        const body = readFileSync(fullPath);
        respond(200, contentTypeFor(rootName), body, "execute-root-script");
        return;
      }
    }

    // Runtime assets under /assets/*
    if (pathname.startsWith("/assets/")) {
      const relAsset = pathname.slice("/assets/".length);
      if (relAsset.includes("..") || relAsset.includes("\\") || relAsset.length === 0) {
        respond(400, "text/plain; charset=utf-8", Buffer.from("Invalid asset path"), "invalid-path");
        return;
      }
      const lowerRel = relAsset.toLowerCase();
      const baseName = lowerRel.split("/").pop() ?? lowerRel;
      if (omitSet.has(lowerRel) || omitSet.has(baseName)) {
        respond(404, "text/plain; charset=utf-8", Buffer.from(`Omitted: ${relAsset}`), "omitted-404");
        return;
      }

      if (options.mode === "specialized") {
        // STRICT: NEVER fall back to executeOutDir! Serve ONLY from packed manifest files.
        const packedPath = allowedSpecializedAssets?.get(lowerRel);
        if (!packedPath || !existsSync(packedPath)) {
          respond(
            404,
            "text/plain; charset=utf-8",
            Buffer.from(`Excluded by winecute manifest: ${relAsset}`),
            "excluded-404",
          );
          return;
        }
        const rawBody = readFileSync(packedPath);
        const body = maybeCorrupt(relAsset, rawBody);
        respond(200, contentTypeFor(relAsset), body, "specialized-manifest", {
          "X-Winecute-Sha256": sha256Bytes(rawBody),
        });
        return;
      }

      // Condition A/C (upstream Execute full baseline assets)
      const fullPath = path.resolve(assetsRootAbs, relAsset);
      if (!fullPath.startsWith(assetsRootAbs + path.sep) || !existsSync(fullPath)) {
        respond(404, "text/plain; charset=utf-8", Buffer.from(`Not found: ${relAsset}`), "not-found-404");
        return;
      }
      const body = maybeCorrupt(relAsset, readFileSync(fullPath));
      respond(200, contentTypeFor(relAsset), body, "full-baseline");
      return;
    }

    respond(404, "text/plain; charset=utf-8", Buffer.from("Not found"), "not-found-404");
  });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const addr = server.address();
  if (!addr || typeof addr === "string") {
    throw new Error("Failed to bind HTTP delivery server port");
  }

  return {
    port: addr.port,
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
    setTrialInput: (input) => {
      currentTrialInput = input;
      activeTrialId = input.trialId;
      activeTrialLog = allTransferLog.filter((r) => r.trialId === activeTrialId);
    },
    getTransferLog: (trialId) => {
      if (trialId !== undefined) {
        return allTransferLog.filter((r) => r.trialId === trialId).map((r) => ({ ...r }));
      }
      return activeTrialLog.map((r) => ({ ...r }));
    },
    resetTransferLog: () => {
      activeTrialLog = [];
    },
    getProvenance: () => [...provenance],
    summarizeTransfer: (trialId) => {
      const targetTrialId = trialId ?? activeTrialId;
      const scoped = trialId !== undefined
        ? allTransferLog.filter((r) => r.trialId === targetTrialId)
        : activeTrialLog;
      let okCount = 0;
      let notFoundCount = 0;
      let abortedCount = 0;
      let inFlightCount = 0;
      let plannedBodyBytes = 0;
      let finishedBodyBytes = 0;
      let abortedBodyBytes = 0;
      let variableControlBytes = 0;
      let crossTrialBleedCount = 0;
      const filesServed: string[] = [];
      const filesNotFound: string[] = [];
      const filesAborted: string[] = [];
      const filesInFlight: string[] = [];
      for (const r of scoped) {
        if (r.trialId !== targetTrialId) {
          crossTrialBleedCount++;
        }
        if (r.status === 200) {
          okCount++;
          plannedBodyBytes += r.plannedBodyBytes;
          if (r.completed) {
            finishedBodyBytes += r.finishedBodyBytes;
            if (r.isVariableControlPayload) {
              variableControlBytes += r.finishedBodyBytes;
            }
          } else if (r.aborted) {
            abortedCount++;
            abortedBodyBytes += r.plannedBodyBytes;
            filesAborted.push(r.url);
          } else {
            inFlightCount++;
            filesInFlight.push(r.url);
          }
          filesServed.push(r.url);
        } else if (r.status === 404) {
          notFoundCount++;
          filesNotFound.push(r.url);
        }
      }
      const exclusive = computeExclusiveTransferBreakdown(scoped);
      return {
        trialId: targetTrialId,
        requests: scoped.length,
        okCount,
        notFoundCount,
        abortedCount,
        inFlightCount,
        plannedBodyBytes,
        finishedBodyBytes,
        abortedBodyBytes,
        bytesSent: finishedBodyBytes,
        variableControlBytes,
        fixedAssetFinishedBytes: finishedBodyBytes - variableControlBytes,
        completedBodyBytes: exclusive.completedBodyBytes,
        controlCompletedBytes: exclusive.controlCompletedBytes,
        asyncPulmuCompletedBytes: exclusive.asyncPulmuCompletedBytes,
        otherAssetsCompletedBytes: exclusive.otherAssetsCompletedBytes,
        non200CompletedBytes: exclusive.non200CompletedBytes,
        inFlightPlannedBytes: exclusive.inFlightPlannedBytes,
        duplicateCompletedUrlCount: exclusive.duplicateCompletedUrlCount,
        classificationInvariantOk: exclusive.classificationInvariantOk,
        crossTrialBleedCount,
        filesServed,
        filesNotFound,
        filesAborted,
        filesInFlight,
        fallbackToFullCount: 0,
        records: scoped.map((r) => ({ ...r })),
      };
    },
  };
}
