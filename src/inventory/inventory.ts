import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";

export type AssetCategory =
  | "wasm"
  | "dll"
  | "font"
  | "registry"
  | "archive"
  | "boot_essential"
  | "data";

export interface InventoryEntry {
  relativePath: string;
  size: number;
  sha256: string;
  category: AssetCategory;
  individuallyStrippable: boolean;
}

export interface RuntimeInventory {
  schemaVersion: 1;
  runtimeRootHash: string;
  fileCount: number;
  totalBytes: number;
  files: InventoryEntry[];
}

export class InventorySecurityError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(`[${code}] ${message}`);
    this.name = "InventorySecurityError";
    this.code = code;
  }
}

export function validateSafeRelativePath(relPath: string): string {
  if (relPath.length === 0) {
    throw new InventorySecurityError("EMPTY_PATH", "Relative path must not be empty");
  }
  if (relPath.includes("\0")) {
    throw new InventorySecurityError("NUL_BYTE", `Path contains NUL byte: ${relPath}`);
  }
  if (relPath.startsWith("/") || relPath.startsWith("\\") || /^[a-zA-Z]:/.test(relPath)) {
    throw new InventorySecurityError("ABSOLUTE_PATH", `Absolute path rejected: ${relPath}`);
  }
  const posix = relPath.replace(/\\/g, "/");
  const segments = posix.split("/");
  for (const seg of segments) {
    if (seg === "" || seg === "." || seg === "..") {
      throw new InventorySecurityError("PATH_TRAVERSAL", `Unsafe path segment in ${relPath}`);
    }
  }
  return posix;
}

export function classifyRuntimeAsset(relPath: string): {
  category: AssetCategory;
  individuallyStrippable: boolean;
} {
  const lower = relPath.toLowerCase();
  const base = lower.split("/").pop() ?? lower;

  if (lower.endsWith(".wasm") || lower.endsWith(".js") || lower.endsWith(".mjs")) {
    return {
      category: lower.endsWith(".wasm") ? "wasm" : "boot_essential",
      individuallyStrippable: false,
    };
  }
  if (
    lower.endsWith(".tar") ||
    lower.endsWith(".tar.gz") ||
    lower.endsWith(".tgz") ||
    lower.endsWith(".zip") ||
    lower.endsWith(".img") ||
    lower.endsWith(".erofs")
  ) {
    // Never assume DLLs packed inside a single archive can be stripped individually
    return { category: "archive", individuallyStrippable: false };
  }
  if (lower.endsWith(".reg") || base === "system.reg" || base === "user.reg" || base === "userdef.reg") {
    return { category: "registry", individuallyStrippable: false };
  }
  if (lower.endsWith(".ttf") || lower.endsWith(".otf") || lower.endsWith(".ttc") || lower.endsWith(".fon")) {
    return { category: "font", individuallyStrippable: true };
  }
  if (
    base === "ntdll.dll" ||
    base === "kernel32.dll" ||
    base === "kernelbase.dll" ||
    base === "wineboot.exe" ||
    base === "wineserver" ||
    lower.endsWith(".nls") ||
    (base.startsWith("pulmu-") && lower.endsWith(".bin"))
  ) {
    return { category: "boot_essential", individuallyStrippable: false };
  }
  if (lower.endsWith(".dll") || lower.endsWith(".drv") || lower.endsWith(".so") || lower.endsWith(".exe")) {
    return { category: "dll", individuallyStrippable: true };
  }
  return { category: "data", individuallyStrippable: true };
}

export function sha256Bytes(data: Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function buildRuntimeInventory(runtimeDir: string): RuntimeInventory {
  const rootAbs = path.resolve(runtimeDir);
  const files: InventoryEntry[] = [];
  const caseSeen = new Map<string, string>();

  const walk = (absDir: string, relPrefix: string): void => {
    const entries = readdirSync(absDir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const name of entries) {
      const absPath = path.join(absDir, name);
      const st = lstatSync(absPath);
      if (st.isSymbolicLink()) {
        throw new InventorySecurityError(
          "SYMLINK_REJECTED",
          `Symlink rejected in runtime inventory: ${relPrefix ? `${relPrefix}/${name}` : name}`,
        );
      }
      const rel = relPrefix ? `${relPrefix}/${name}` : name;
      const safeRel = validateSafeRelativePath(rel);
      const foldKey = safeRel.normalize("NFC").toLowerCase();
      const existing = caseSeen.get(foldKey);
      if (existing && existing !== safeRel) {
        throw new InventorySecurityError(
          "CASE_COLLISION",
          `Case collision detected: "${existing}" vs "${safeRel}"`,
        );
      }
      caseSeen.set(foldKey, safeRel);

      if (st.isDirectory()) {
        walk(absPath, safeRel);
      } else if (st.isFile()) {
        const buf = readFileSync(absPath);
        const { category, individuallyStrippable } = classifyRuntimeAsset(safeRel);
        files.push({
          relativePath: safeRel,
          size: buf.byteLength,
          sha256: sha256Bytes(buf),
          category,
          individuallyStrippable,
        });
      } else {
        throw new InventorySecurityError("SPECIAL_FILE_REJECTED", `Special file rejected: ${safeRel}`);
      }
    }
  };

  walk(rootAbs, "");
  files.sort((a, b) => (a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0));

  const rootHasher = createHash("sha256");
  let totalBytes = 0;
  for (const f of files) {
    totalBytes += f.size;
    rootHasher.update(`${f.relativePath}\0${f.size}\0${f.sha256}\n`);
  }

  return {
    schemaVersion: 1,
    runtimeRootHash: rootHasher.digest("hex"),
    fileCount: files.length,
    totalBytes,
    files,
  };
}
