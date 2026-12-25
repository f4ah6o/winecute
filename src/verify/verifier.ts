import { existsSync, lstatSync, readFileSync } from "node:fs";
import path from "node:path";
import { sha256Bytes, validateSafeRelativePath } from "../inventory/inventory.ts";
import type { PackManifestV1 } from "../pack/packer.ts";

export interface VerificationError {
  relativePath: string;
  code: "MISSING" | "HASH_MISMATCH" | "SIZE_MISMATCH" | "UNSAFE_PATH" | "SYMLINK";
  message: string;
}

export interface VerificationResult {
  ok: boolean;
  manifestSha256: string;
  checkedFiles: number;
  totalBytes: number;
  errors: VerificationError[];
}

export function verifyPackedDir(distDir: string): VerificationResult {
  const rootAbs = path.resolve(distDir);
  const manifestPath = path.join(rootAbs, "manifest.v1.json");
  const raw = readFileSync(manifestPath, "utf8");
  const manifest = JSON.parse(raw) as PackManifestV1;
  const manifestSha256 = sha256Bytes(Buffer.from(raw, "utf8"));
  const errors: VerificationError[] = [];
  const filesRoot = path.resolve(rootAbs, "files");

  let totalBytes = 0;
  for (const f of manifest.files) {
    let safeRel: string;
    try {
      safeRel = validateSafeRelativePath(f.relativePath);
    } catch (err) {
      errors.push({
        relativePath: f.relativePath,
        code: "UNSAFE_PATH",
        message: err instanceof Error ? err.message : String(err),
      });
      continue;
    }

    const fullPath = path.resolve(filesRoot, safeRel);
    if (!fullPath.startsWith(filesRoot + path.sep)) {
      errors.push({
        relativePath: safeRel,
        code: "UNSAFE_PATH",
        message: "Resolved path escaped files root",
      });
      continue;
    }
    if (!existsSync(fullPath)) {
      errors.push({ relativePath: safeRel, code: "MISSING", message: "Packed file missing" });
      continue;
    }
    const st = lstatSync(fullPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      errors.push({ relativePath: safeRel, code: "SYMLINK", message: "Non-regular file in pack" });
      continue;
    }
    const bytes = readFileSync(fullPath);
    if (bytes.byteLength !== f.size) {
      errors.push({
        relativePath: safeRel,
        code: "SIZE_MISMATCH",
        message: `Expected ${f.size} bytes, got ${bytes.byteLength}`,
      });
      continue;
    }
    const actualSha = sha256Bytes(bytes);
    if (actualSha !== f.sha256) {
      errors.push({
        relativePath: safeRel,
        code: "HASH_MISMATCH",
        message: `Expected SHA-256 ${f.sha256}, got ${actualSha}`,
      });
      continue;
    }
    totalBytes += bytes.byteLength;
  }

  return {
    ok: errors.length === 0,
    manifestSha256,
    checkedFiles: manifest.files.length,
    totalBytes,
    errors,
  };
}

export interface FetchLogEntry {
  relativePath: string;
  phase: "eager" | "deferred" | "fallback_full";
  bytes: number;
  ok: boolean;
  errorCode: string | null;
}

export interface FetchAdapterStats {
  initialTransferBytes: number;
  totalTransferBytes: number;
  fallbackToFullCount: number;
  specializationSucceeded: boolean;
  requests: FetchLogEntry[];
}

/**
 * Runtime file-delivery adapter recording every actual fetch, enforcing SHA-256
 * integrity, and explicitly counting any fallback to a full runtime origin so
 * fallback runs are never counted as specialization successes.
 */
export class SpecializedDeliveryAdapter {
  private readonly distFilesRoot: string;
  private readonly fallbackRuntimeRoot: string | null;
  private readonly manifestByPath: Map<string, PackManifestV1["files"][number]>;
  private readonly cache = new Map<string, Uint8Array>();
  private readonly requests: FetchLogEntry[] = [];
  private initialTransferBytes = 0;
  private totalTransferBytes = 0;
  private fallbackToFullCount = 0;

  constructor(distDir: string, fallbackRuntimeDir: string | null = null) {
    const rootAbs = path.resolve(distDir);
    const manifest = JSON.parse(readFileSync(path.join(rootAbs, "manifest.v1.json"), "utf8")) as PackManifestV1;
    this.distFilesRoot = path.resolve(rootAbs, "files");
    if (fallbackRuntimeDir) {
      const fbAbs = path.resolve(fallbackRuntimeDir);
      // Support both unpacked runtime roots and packed dist directories (`manifest.v1.json` + `files/`)
      const packedFilesRoot = path.resolve(fbAbs, "files");
      this.fallbackRuntimeRoot =
        existsSync(path.join(fbAbs, "manifest.v1.json")) && existsSync(packedFilesRoot)
          ? packedFilesRoot
          : fbAbs;
    } else {
      this.fallbackRuntimeRoot = null;
    }
    this.manifestByPath = new Map(manifest.files.map((f) => [f.relativePath, f]));
  }

  prefetchEager(): void {
    for (const f of this.manifestByPath.values()) {
      if (f.loadPhase === "eager") {
        const bytes = this.fetchFile(f.relativePath, true);
        this.initialTransferBytes += bytes.byteLength;
      }
    }
  }

  /**
   * Simulates unspecialized upstream delivery where every file in the full
   * runtime bundle is transferred upfront before execution begins.
   */
  prefetchAll(): void {
    for (const f of this.manifestByPath.values()) {
      const bytes = this.fetchFile(f.relativePath, true);
      this.initialTransferBytes += bytes.byteLength;
    }
  }

  fetchFile(relativePath: string, isInitial = false): Uint8Array {
    const safeRel = validateSafeRelativePath(relativePath);
    const cached = this.cache.get(safeRel);
    if (cached) {
      return cached;
    }

    const entry = this.manifestByPath.get(safeRel);
    if (entry) {
      const fullPath = path.resolve(this.distFilesRoot, safeRel);
      if (existsSync(fullPath)) {
        const bytes = new Uint8Array(readFileSync(fullPath));
        const sha = sha256Bytes(bytes);
        if (sha === entry.sha256 && bytes.byteLength === entry.size) {
          this.cache.set(safeRel, bytes);
          this.totalTransferBytes += bytes.byteLength;
          this.requests.push({
            relativePath: safeRel,
            phase: isInitial ? "eager" : entry.loadPhase,
            bytes: bytes.byteLength,
            ok: true,
            errorCode: null,
          });
          return bytes;
        }
        this.requests.push({
          relativePath: safeRel,
          phase: entry.loadPhase,
          bytes: 0,
          ok: false,
          errorCode: "INTEGRITY_TAMPERED",
        });
        if (!this.fallbackRuntimeRoot) {
          throw new Error(`[INTEGRITY_TAMPERED] Hash mismatch for ${safeRel} and no recovery origin configured`);
        }
      }
    }

    if (this.fallbackRuntimeRoot) {
      const fallbackPath = path.resolve(this.fallbackRuntimeRoot, safeRel);
      if (fallbackPath.startsWith(this.fallbackRuntimeRoot + path.sep) && existsSync(fallbackPath)) {
        const bytes = new Uint8Array(readFileSync(fallbackPath));
        this.cache.set(safeRel, bytes);
        this.fallbackToFullCount++;
        this.totalTransferBytes += bytes.byteLength;
        this.requests.push({
          relativePath: safeRel,
          phase: "fallback_full",
          bytes: bytes.byteLength,
          ok: true,
          errorCode: "RECOVERED_FROM_FULL_RUNTIME",
        });
        return bytes;
      }
    }

    this.requests.push({
      relativePath: safeRel,
      phase: "deferred",
      bytes: 0,
      ok: false,
      errorCode: "MISSING_FILE",
    });
    throw new Error(`[MISSING_FILE] Required runtime file not available: ${safeRel}`);
  }

  getStats(): FetchAdapterStats {
    return {
      initialTransferBytes: this.initialTransferBytes,
      totalTransferBytes: this.totalTransferBytes,
      fallbackToFullCount: this.fallbackToFullCount,
      specializationSucceeded: this.fallbackToFullCount === 0,
      requests: [...this.requests],
    };
  }
}
