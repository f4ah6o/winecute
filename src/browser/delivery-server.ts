import { createServer } from "node:http";
import type { IncomingMessage, Server, ServerResponse } from "node:http";
import { existsSync, readFileSync } from "node:fs";
import path from "node:path";
import { sha256Bytes } from "../inventory/inventory.ts";
import { verifyPackedDir } from "../verify/verifier.ts";
import type { PackManifestV1 } from "../pack/packer.ts";

export type DeliveryMode = "full" | "specialized";

export interface HttpTransferRecord {
  method: string;
  url: string;
  status: number;
  bytesSent: number;
  contentType: string;
  policy: string;
  timestampMs: number;
}

export interface DeliveryServerOptions {
  mode: DeliveryMode;
  executeOutDir: string;
  probeExePath: string;
  probeHelperDllPath: string;
  specializedDistDir?: string;
  cacheControl?: string;
  /**
   * Optional negative-test fault injections.
   */
  omitAssets?: string[];
  corruptAsset?: string;
  corruptManifest?: boolean;
  skipStartupVerify?: boolean;
  /**
   * Optional win32.mbt Wasm artifact path and toggle (default OFF).
   */
  win32WasmPath?: string;
  enableWin32MbtMulDiv?: boolean;
  win32MbtMulDivFaultDelta?: number;
}

export interface RunningDeliveryServer {
  port: number;
  baseUrl: string;
  close: () => Promise<void>;
  getTransferLog: () => HttpTransferRecord[];
  resetTransferLog: () => void;
  summarizeTransfer: () => {
    requests: number;
    okCount: number;
    notFoundCount: number;
    bytesSent: number;
    filesServed: string[];
    filesNotFound: string[];
  };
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
    let stdout = "";
    let firstResponseMs = null;

    async function sha256Hex(arrayBuffer) {
      const digest = await crypto.subtle.digest("SHA-256", arrayBuffer);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, "0"))
        .join("");
    }

    async function fetchStrict(url, expectedSha256) {
      const res = await fetch(url);
      if (!res.ok) {
        throw new Error("HTTP_" + res.status + ":" + url);
      }
      const buf = await res.arrayBuffer();
      if (expectedSha256) {
        const actual = await sha256Hex(buf);
        if (actual !== expectedSha256) {
          throw new Error("HASH_MISMATCH:" + url + ":expected=" + expectedSha256 + ":actual=" + actual);
        }
      }
      return new Uint8Array(buf);
    }

    async function run() {
      const cfgRes = await fetch("/run-config.json");
      if (!cfgRes.ok) throw new Error("HTTP_" + cfgRes.status + ":/run-config.json");
      const cfg = await cfgRes.json();

      const expectedHashes = new Map();
      let eagerDlls = [];

      if (cfg.mode === "specialized") {
        const manifestRes = await fetch("/manifest.v1.json");
        if (!manifestRes.ok) throw new Error("HTTP_" + manifestRes.status + ":/manifest.v1.json");
        const manifestText = await manifestRes.text();
        let manifest;
        try {
          manifest = JSON.parse(manifestText);
        } catch (err) {
          throw new Error("INVALID_MANIFEST_JSON:" + String(err));
        }
        if (!manifest || manifest.schemaVersion !== 1 || !Array.isArray(manifest.files)) {
          throw new Error("INVALID_MANIFEST_SCHEMA");
        }
        for (const f of manifest.files) {
          if (typeof f.relativePath !== "string" || typeof f.sha256 !== "string") {
            throw new Error("INVALID_MANIFEST_ENTRY");
          }
          expectedHashes.set(f.relativePath, f.sha256);
          const lower = f.relativePath.toLowerCase();
          if (
            f.loadPhase === "eager" &&
            (lower.endsWith(".dll") || lower.endsWith(".drv"))
          ) {
            eagerDlls.push(f.relativePath);
          }
        }
      } else {
        const mod = await import("/assets/amd64-libraries.js");
        eagerDlls = Array.isArray(mod.amd64Libraries) ? [...mod.amd64Libraries] : [];
      }

      const verifyHashes = Boolean(cfg.verifyHashes);
      const processWasmSha = verifyHashes ? expectedHashes.get("process.wasm") : undefined;

      const [processWasmBytes, probeBytes, helperBytes, ...dllEntries] = await Promise.all([
        fetchStrict("/assets/process.wasm", processWasmSha),
        fetchStrict("/probe.exe"),
        fetchStrict("/probe_helper.dll"),
        ...eagerDlls.map(async (relPath) => {
          const sha = verifyHashes ? expectedHashes.get(relPath) : undefined;
          const bytes = await fetchStrict("/assets/" + relPath, sha);
          const baseName = relPath.split("/").pop();
          return [baseName, bytes];
        }),
      ]);

      const coreModule = await WebAssembly.compile(processWasmBytes);
      const files = new Map();
      files.set("C:\\\\probe.exe", probeBytes);
      files.set("C:\\\\probe_helper.dll", helperBytes);
      for (const [name, bytes] of dllEntries) {
        files.set(name, bytes);
      }

      const runOptions = {
        baseURL: new URL("/assets/", document.baseURI),
      };
      if (cfg.enableWin32MbtMulDiv) {
        runOptions.win32MbtMulDiv = true;
        runOptions.win32MbtWasmUrl = new URL("/win32_mbt.wasm", document.baseURI).href;
        if (typeof cfg.win32MbtMulDivFaultDelta === "number" && cfg.win32MbtMulDivFaultDelta !== 0) {
          runOptions.win32MbtMulDivFaultDelta = cfg.win32MbtMulDivFaultDelta;
        }
      }

      const guestStart = performance.now();
      const exitCode = await runProcessGroup(
        coreModule,
        files,
        "C:\\\\probe.exe",
        (chunk) => {
          const text = typeof chunk === "string" ? chunk : decoder.decode(chunk, { stream: true });
          if (text.length > 0 && firstResponseMs === null) {
            firstResponseMs = performance.now() - navStart;
          }
          stdout += text;
        },
        runOptions,
      );
      const guestEnd = performance.now();

      const result = {
        ok: true,
        exitCode,
        stdout,
        firstResponseMs,
        guestDurationMs: guestEnd - guestStart,
        totalPageMs: guestEnd - navStart,
        eagerDllCount: eagerDlls.length,
        eagerDlls,
        muldivWasmCalls:
          typeof globalThis.__WINECUTE_MULDIV_WASM_CALLS__ === "number"
            ? globalThis.__WINECUTE_MULDIV_WASM_CALLS__
            : 0,
      };
      window.__WINECUTE_RESULT__ = result;
      statusEl.textContent = JSON.stringify({ ok: true, exitCode, firstResponseMs });
    }

    run().catch((err) => {
      const now = performance.now();
      const result = {
        ok: false,
        exitCode: -1,
        error: String(err && err.stack ? err.stack : err),
        stdout,
        firstResponseMs,
        guestDurationMs: null,
        totalPageMs: now - navStart,
        eagerDllCount: 0,
        eagerDlls: [],
        muldivWasmCalls: 0,
      };
      window.__WINECUTE_RESULT__ = result;
      statusEl.textContent = JSON.stringify({ ok: false, error: result.error });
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
  const probeHelperBytes = readFileSync(path.resolve(options.probeHelperDllPath));
  const win32WasmBytes = options.win32WasmPath
    ? readFileSync(path.resolve(options.win32WasmPath))
    : null;

  const omitSet = new Set((options.omitAssets ?? []).map((s) => s.toLowerCase()));
  const corruptLower = options.corruptAsset?.toLowerCase() ?? null;
  const cacheControl = options.cacheControl ?? "no-store";

  let manifestRaw = "";
  let allowedSpecializedAssets: Map<string, string> | null = null;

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
    }
  }

  const browserHtml = Buffer.from(buildBrowserHtml(), "utf8");
  const transferLog: HttpTransferRecord[] = [];
  const startTime = Date.now();

  const sendResponse = (
    req: IncomingMessage,
    res: ServerResponse,
    status: number,
    contentType: string,
    body: Buffer,
    policy: string,
    extraHeaders?: Record<string, string>,
  ): void => {
    const urlPath = req.url ?? "/";
    res.writeHead(status, {
      "Content-Type": contentType,
      "Content-Length": String(body.byteLength),
      "Cross-Origin-Opener-Policy": "same-origin",
      "Cross-Origin-Embedder-Policy": "require-corp",
      "Cross-Origin-Resource-Policy": "same-origin",
      "Cache-Control": status === 200 ? cacheControl : "no-store",
      "X-Winecute-Policy": policy,
      ...extraHeaders,
    });
    res.end(body);
    transferLog.push({
      method: req.method ?? "GET",
      url: urlPath,
      status,
      bytesSent: body.byteLength,
      contentType,
      policy,
      timestampMs: Date.now() - startTime,
    });
  };

  const maybeCorrupt = (name: string, buf: Buffer): Buffer => {
    if (corruptLower && (name.toLowerCase() === corruptLower || name.toLowerCase().endsWith("/" + corruptLower))) {
      const copy = Buffer.from(buf);
      if (copy.byteLength > 0) {
        copy[0] = (copy[0]! ^ 0xff) & 0xff;
      }
      return copy;
    }
    return buf;
  };

  const server: Server = createServer((req, res) => {
    const parsedUrl = new URL(req.url ?? "/", "http://127.0.0.1");
    const pathname = decodeURIComponent(parsedUrl.pathname);

    if (pathname === "/" || pathname === "/index.html") {
      sendResponse(req, res, 200, "text/html; charset=utf-8", browserHtml, "harness");
      return;
    }

    if (pathname === "/run-config.json") {
      const payload = Buffer.from(
        JSON.stringify({
          mode: options.mode,
          verifyHashes: options.mode === "specialized",
          enableWin32MbtMulDiv: Boolean(options.enableWin32MbtMulDiv),
          win32MbtMulDivFaultDelta: options.win32MbtMulDivFaultDelta ?? 0,
        }),
        "utf8",
      );
      sendResponse(req, res, 200, "application/json; charset=utf-8", payload, "config");
      return;
    }

    if (pathname === "/manifest.v1.json") {
      if (options.mode !== "specialized") {
        sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from("Not in specialized mode"), "not-applicable");
        return;
      }
      const body = options.corruptManifest
        ? Buffer.from("{CORRUPT_MANIFEST_JSON", "utf8")
        : Buffer.from(manifestRaw, "utf8");
      sendResponse(req, res, 200, "application/json; charset=utf-8", body, "manifest");
      return;
    }

    if (pathname === "/probe.exe") {
      if (omitSet.has("probe.exe")) {
        sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from("Omitted probe.exe"), "omitted-404");
        return;
      }
      sendResponse(req, res, 200, "application/octet-stream", maybeCorrupt("probe.exe", probeExeBytes), "guest-pe");
      return;
    }

    if (pathname === "/probe_helper.dll") {
      if (omitSet.has("probe_helper.dll")) {
        sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from("Omitted probe_helper.dll"), "omitted-404");
        return;
      }
      sendResponse(
        req,
        res,
        200,
        "application/octet-stream",
        maybeCorrupt("probe_helper.dll", probeHelperBytes),
        "guest-dll",
      );
      return;
    }

    if (pathname === "/win32_mbt.wasm") {
      if (!win32WasmBytes || omitSet.has("win32_mbt.wasm")) {
        sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from("win32_mbt.wasm unavailable"), "excluded-404");
        return;
      }
      sendResponse(
        req,
        res,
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
        sendResponse(req, res, 200, contentTypeFor(rootName), body, "execute-root-script");
        return;
      }
    }

    // Runtime assets under /assets/*
    if (pathname.startsWith("/assets/")) {
      const relAsset = pathname.slice("/assets/".length);
      if (relAsset.includes("..") || relAsset.includes("\\") || relAsset.length === 0) {
        sendResponse(req, res, 400, "text/plain; charset=utf-8", Buffer.from("Invalid asset path"), "invalid-path");
        return;
      }
      const lowerRel = relAsset.toLowerCase();
      const baseName = lowerRel.split("/").pop() ?? lowerRel;
      if (omitSet.has(lowerRel) || omitSet.has(baseName)) {
        sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from(`Omitted: ${relAsset}`), "omitted-404");
        return;
      }

      if (options.mode === "specialized") {
        // STRICT: NEVER fall back to executeOutDir! Serve ONLY from packed manifest files.
        const packedPath = allowedSpecializedAssets?.get(lowerRel);
        if (!packedPath || !existsSync(packedPath)) {
          sendResponse(
            req,
            res,
            404,
            "text/plain; charset=utf-8",
            Buffer.from(`Excluded by winecute manifest: ${relAsset}`),
            "excluded-404",
          );
          return;
        }
        const rawBody = readFileSync(packedPath);
        const body = maybeCorrupt(relAsset, rawBody);
        sendResponse(req, res, 200, contentTypeFor(relAsset), body, "specialized-manifest", {
          "X-Winecute-Sha256": sha256Bytes(rawBody),
        });
        return;
      }

      // Condition A (full unmodified Execute assets)
      const fullPath = path.resolve(assetsRootAbs, relAsset);
      if (!fullPath.startsWith(assetsRootAbs + path.sep) || !existsSync(fullPath)) {
        sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from(`Not found: ${relAsset}`), "not-found-404");
        return;
      }
      const body = maybeCorrupt(relAsset, readFileSync(fullPath));
      sendResponse(req, res, 200, contentTypeFor(relAsset), body, "full-baseline");
      return;
    }

    sendResponse(req, res, 404, "text/plain; charset=utf-8", Buffer.from("Not found"), "not-found-404");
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
    getTransferLog: () => [...transferLog],
    resetTransferLog: () => {
      transferLog.length = 0;
    },
    summarizeTransfer: () => {
      let okCount = 0;
      let notFoundCount = 0;
      let bytesSent = 0;
      const filesServed: string[] = [];
      const filesNotFound: string[] = [];
      for (const r of transferLog) {
        if (r.status === 200) {
          okCount++;
          bytesSent += r.bytesSent;
          filesServed.push(r.url);
        } else if (r.status === 404) {
          notFoundCount++;
          filesNotFound.push(r.url);
        }
      }
      return {
        requests: transferLog.length,
        okCount,
        notFoundCount,
        bytesSent,
        filesServed,
        filesNotFound,
      };
    },
  };
}
