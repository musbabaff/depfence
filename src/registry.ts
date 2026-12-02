import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, normalize } from "node:path";
import { gunzipSync } from "node:zlib";
import { analyzePackageDir } from "./analyzer.js";
import type { PackageReport } from "./types.js";

/**
 * Pure zero-dependency POSIX ustar tar extractor for npm registry .tgz tarballs.
 */
export function extractTarBuffer(tarBuf: Buffer, destDir: string): void {
  let offset = 0;
  while (offset + 512 <= tarBuf.length) {
    const header = tarBuf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) break;

    const rawName = header.subarray(0, 100).toString("utf8").replace(/\0.*$/, "");
    const prefix = header.subarray(345, 500).toString("utf8").replace(/\0.*$/, "");
    const fullName = prefix ? `${prefix}/${rawName}` : rawName;
    const sizeOctal = header.subarray(124, 136).toString("utf8").replace(/\0.*$/, "").trim();
    const size = sizeOctal ? parseInt(sizeOctal, 8) : 0;
    const typeFlag = header[156];

    offset += 512;
    const content = tarBuf.subarray(offset, offset + size);
    const blocks = Math.ceil(size / 512);
    offset += blocks * 512;

    if (!fullName || (typeFlag !== 0 && typeFlag !== 48)) {
      continue;
    }

    // Strip leading "package/" directory common to npm tarballs and guard against zip-slip
    const stripped = fullName.replace(/^package\//, "");
    const safeRel = normalize(stripped).replace(/^(\.\.[/\\])+/, "");
    const outPath = join(destDir, safeRel);
    if (!outPath.startsWith(destDir)) continue;

    mkdirSync(dirname(outPath), { recursive: true });
    writeFileSync(outPath, content);
  }
}

export async function analyzeNpmVersion(
  packageName: string,
  version: string,
  registryUrl = "https://registry.npmjs.org",
): Promise<PackageReport> {
  const encodedName = packageName.startsWith("@")
    ? `@${encodeURIComponent(packageName.slice(1))}`
    : encodeURIComponent(packageName);
  const metaRes = await fetch(`${registryUrl.replace(/\/$/, "")}/${encodedName}/${encodeURIComponent(version)}`);
  if (!metaRes.ok) {
    throw new Error(`Failed to fetch npm metadata for ${packageName}@${version} (HTTP ${metaRes.status})`);
  }
  const meta = (await metaRes.json()) as { dist?: { tarball?: string } };
  const tarballUrl = meta.dist?.tarball;
  if (!tarballUrl) {
    throw new Error(`No tarball URL found for ${packageName}@${version}`);
  }

  const tgzRes = await fetch(tarballUrl);
  if (!tgzRes.ok) {
    throw new Error(`Failed to download tarball for ${packageName}@${version} (HTTP ${tgzRes.status})`);
  }
  const tgzBuf = Buffer.from(await tgzRes.arrayBuffer());
  const tarBuf = gunzipSync(tgzBuf);

  const tempDir = mkdtempSync(join(tmpdir(), "depfence-npm-"));
  try {
    extractTarBuffer(tarBuf, tempDir);
    return analyzePackageDir(tempDir);
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
}
