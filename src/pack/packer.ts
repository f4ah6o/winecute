import { copyFileSync, lstatSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import {
  InventorySecurityError,
  sha256Bytes,
  validateSafeRelativePath,
} from "../inventory/inventory.ts";
import { hashCanonicalJson, serializeCanonicalJson } from "../plan/planner.ts";
import type { DeliveryPlanV1, LoadPhase } from "../plan/planner.ts";

export interface PackManifestFile {
  relativePath: string;
  size: number;
  sha256: string;
  loadPhase: Exclude<LoadPhase, "excluded">;
  reason: string;
}

export interface PackManifestV1 {
  schemaVersion: 1;
  planSha256: string;
  targetPeSha256: string;
  inventorySha256: string;
  profile: DeliveryPlanV1["profile"];
  runtimeRevision: string;
  capabilities: DeliveryPlanV1["capabilities"];
  files: PackManifestFile[];
  totalPackedBytes: number;
  eagerBytes: number;
  deferredBytes: number;
}

export interface PackResult {
  manifest: PackManifestV1;
  manifestSha256: string;
  packedFileCount: number;
  totalPackedBytes: number;
}

export function packFromPlan(
  plan: DeliveryPlanV1,
  runtimeDir: string,
  outDir: string,
): PackResult {
  const srcRoot = path.resolve(runtimeDir);
  const dstRoot = path.resolve(outDir);
  mkdirSync(dstRoot, { recursive: true });

  const caseSeen = new Map<string, string>();
  const manifestFiles: PackManifestFile[] = [];
  let totalPackedBytes = 0;
  let eagerBytes = 0;
  let deferredBytes = 0;

  for (const item of plan.files) {
    if (item.loadPhase === "excluded") continue;

    const safeRel = validateSafeRelativePath(item.relativePath);
    const foldKey = safeRel.normalize("NFC").toLowerCase();
    const prev = caseSeen.get(foldKey);
    if (prev && prev !== safeRel) {
      throw new InventorySecurityError("CASE_COLLISION", `Pack case collision: "${prev}" vs "${safeRel}"`);
    }
    caseSeen.set(foldKey, safeRel);

    const srcPath = path.resolve(srcRoot, safeRel);
    if (!srcPath.startsWith(srcRoot + path.sep)) {
      throw new InventorySecurityError("PATH_TRAVERSAL", `Source path escaped runtime root: ${safeRel}`);
    }
    const st = lstatSync(srcPath);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new InventorySecurityError("SYMLINK_REJECTED", `Non-regular file rejected during pack: ${safeRel}`);
    }

    const bytes = readFileSync(srcPath);
    const actualSha = sha256Bytes(bytes);
    if (actualSha !== item.sha256 || bytes.byteLength !== item.size) {
      throw new InventorySecurityError(
        "SOURCE_MODIFIED",
        `Runtime file changed since inventory: ${safeRel} (expected ${item.sha256}, got ${actualSha})`,
      );
    }

    const dstPath = path.resolve(dstRoot, "files", safeRel);
    if (!dstPath.startsWith(path.resolve(dstRoot, "files") + path.sep)) {
      throw new InventorySecurityError("PATH_TRAVERSAL", `Destination path escaped output root: ${safeRel}`);
    }
    mkdirSync(path.dirname(dstPath), { recursive: true });
    copyFileSync(srcPath, dstPath);

    manifestFiles.push({
      relativePath: safeRel,
      size: item.size,
      sha256: item.sha256,
      loadPhase: item.loadPhase,
      reason: item.reason,
    });
    totalPackedBytes += item.size;
    if (item.loadPhase === "eager") {
      eagerBytes += item.size;
    } else {
      deferredBytes += item.size;
    }
  }

  manifestFiles.sort((a, b) => (a.relativePath < b.relativePath ? -1 : a.relativePath > b.relativePath ? 1 : 0));

  const manifest: PackManifestV1 = {
    schemaVersion: 1,
    planSha256: hashCanonicalJson(plan),
    targetPeSha256: plan.targetPeSha256,
    inventorySha256: plan.inventorySha256,
    profile: plan.profile,
    runtimeRevision: plan.runtimeRevision,
    capabilities: plan.capabilities,
    files: manifestFiles,
    totalPackedBytes,
    eagerBytes,
    deferredBytes,
  };

  const manifestJson = serializeCanonicalJson(manifest);
  writeFileSync(path.join(dstRoot, "manifest.v1.json"), manifestJson, "utf8");
  const manifestSha256 = sha256Bytes(Buffer.from(manifestJson, "utf8"));

  return {
    manifest,
    manifestSha256,
    packedFileCount: manifestFiles.length,
    totalPackedBytes,
  };
}
