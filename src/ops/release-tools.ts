import { createHash } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const BUNDLE_DIR_MARKER_NAME = "ucgf-windows-offline";

function isSameOrInside(parent: string, child: string): boolean {
  const rel = path.relative(path.resolve(parent), path.resolve(child));
  return (
    rel === "" ||
    (rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel))
  );
}

function isUcgfBundleDir(dir: string): boolean {
  const manifestPath = path.join(dir, "manifest.json");
  if (!fs.existsSync(manifestPath)) return false;
  let manifest: unknown;
  try {
    manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
  } catch {
    return false;
  }
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) return false;
  const parsed = manifest as { name?: unknown; sha256?: unknown; total_files?: unknown };
  if (parsed.name !== BUNDLE_DIR_MARKER_NAME) return false;
  if (!parsed.sha256 || typeof parsed.sha256 !== "object" || Array.isArray(parsed.sha256)) {
    return false;
  }
  const checksums = parsed.sha256 as Record<string, unknown>;
  const entries = Object.entries(checksums);
  if (entries.length === 0 || parsed.total_files !== entries.length) return false;

  const expectedFiles = new Set<string>();
  for (const [rel, hash] of entries) {
    if (typeof rel !== "string" || typeof hash !== "string" || !/^[0-9a-f]{64}$/i.test(hash)) {
      return false;
    }
    if (
      rel.startsWith("/") ||
      rel.includes("\\") ||
      rel.split("/").some((segment) => segment === "" || segment === "." || segment === "..")
    ) {
      return false;
    }
    expectedFiles.add(rel);
    const abs = path.join(dir, ...rel.split("/"));
    try {
      if (!fs.statSync(abs).isFile()) return false;
      const actual = createHash("sha256").update(fs.readFileSync(abs)).digest("hex");
      if (actual !== hash.toLowerCase()) return false;
    } catch {
      return false;
    }
  }

  // Every file present must be covered by manifest checksums (no spoofed extras).
  const walk = (current: string, relBase: string): boolean => {
    for (const entry of fs.readdirSync(current, { withFileTypes: true })) {
      const rel = relBase ? `${relBase}/${entry.name}` : entry.name;
      const abs = path.join(current, entry.name);
      if (entry.isDirectory()) {
        if (!walk(abs, rel)) return false;
      } else if (entry.isFile()) {
        if (rel !== "manifest.json" && !expectedFiles.has(rel)) return false;
      } else {
        return false;
      }
    }
    return true;
  };
  try {
    return walk(dir, "");
  } catch {
    return false;
  }
}

/**
 * issue #8: `ucgf bundle <dir>` recursively deletes `<dir>` before writing.
 * Refuse anything that could wipe user data: the workspace root or any
 * ancestor of it, the home directory or an ancestor, a filesystem root, or a
 * non-empty directory that is not a previous UCGF bundle.
 */
export function assertSafeBundleTarget(workspaceRoot: string, bundleDirInput: string): string {
  const bundleDir = path.resolve(bundleDirInput);
  const ws = path.resolve(workspaceRoot);
  const home = path.resolve(os.homedir());
  if (isSameOrInside(bundleDir, ws)) {
    throw new Error(
      `Refusing bundle output ${bundleDir}: it is the workspace root or one of its ancestors`,
    );
  }
  if (isSameOrInside(bundleDir, home)) {
    throw new Error(
      `Refusing bundle output ${bundleDir}: it is the home directory or one of its ancestors`,
    );
  }
  if (path.dirname(bundleDir) === bundleDir) {
    throw new Error(`Refusing bundle output ${bundleDir}: filesystem root`);
  }
  // issue #8: copying workspace dist/node_modules into a target nested inside
  // those trees makes copyDirFiltered recurse into its own output forever.
  if (
    isSameOrInside(path.join(ws, "dist"), bundleDir) ||
    isSameOrInside(path.join(ws, "node_modules"), bundleDir)
  ) {
    throw new Error(
      `Refusing bundle output ${bundleDir}: target is inside workspace dist/ or node_modules/`,
    );
  }
  if (fs.existsSync(bundleDir)) {
    if (!fs.statSync(bundleDir).isDirectory()) {
      throw new Error(`Refusing bundle output ${bundleDir}: path exists and is not a directory`);
    }
    if (fs.readdirSync(bundleDir).length > 0 && !isUcgfBundleDir(bundleDir)) {
      throw new Error(
        `Refusing bundle output ${bundleDir}: non-empty directory is not a previous UCGF bundle (missing manifest.json name=${BUNDLE_DIR_MARKER_NAME})`,
      );
    }
  }
  return bundleDir;
}

export interface SbomComponent {
  type: "library";
  name: string;
  version: string;
  purl: string;
  license: string;
  dev: boolean;
  integrity?: string;
}

export interface LicenseAuditReport {
  generated_at: string;
  root_package: string;
  root_version: string;
  total_packages: number;
  runtime_packages: number;
  dev_packages: number;
  by_license: Record<string, number>;
  flagged_copyleft: string[];
  unknown_licenses: string[];
  components: SbomComponent[];
}

const COPYLEFT_RE = /(GPL|AGPL|LGPL|SSPL|CPAL|EPL|MPL)/i;

interface LockPackage {
  version?: string;
  license?: string;
  dev?: boolean;
  integrity?: string;
}

function readLockLicense(workspaceRoot: string, relKey: string, fallback?: string): string {
  if (fallback && fallback.trim()) return fallback.trim();
  const pkgPath = path.join(workspaceRoot, relKey, "package.json");
  if (!fs.existsSync(pkgPath)) return "UNKNOWN";
  try {
    const parsed = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
      license?: string | { type?: string };
    };
    if (typeof parsed.license === "string" && parsed.license.trim()) return parsed.license.trim();
    if (parsed.license && typeof parsed.license === "object" && parsed.license.type) {
      return parsed.license.type.trim();
    }
  } catch {
    return "UNKNOWN";
  }
  return "UNKNOWN";
}

export function generateSbomAndLicenseAudit(
  workspaceRoot: string,
  outDirInput?: string,
): {
  sbom_path: string;
  audit_path: string;
  report: LicenseAuditReport;
} {
  const pkgPath = path.join(workspaceRoot, "package.json");
  const lockPath = path.join(workspaceRoot, "package-lock.json");
  if (!fs.existsSync(pkgPath) || !fs.existsSync(lockPath)) {
    throw new Error("package.json and package-lock.json are required to generate SBOM");
  }

  const rootPkg = JSON.parse(fs.readFileSync(pkgPath, "utf8")) as {
    name?: string;
    version?: string;
  };
  const lock = JSON.parse(fs.readFileSync(lockPath, "utf8")) as {
    packages?: Record<string, LockPackage>;
  };

  const components: SbomComponent[] = [];
  const byLicense: Record<string, number> = {};
  const flaggedCopyleft: string[] = [];
  const unknownLicenses: string[] = [];

  for (const [key, meta] of Object.entries(lock.packages ?? {})) {
    if (!key || !key.startsWith("node_modules/")) continue;
    const name = key.slice("node_modules/".length);
    const version = meta.version ?? "0.0.0";
    const license = readLockLicense(workspaceRoot, key, meta.license);
    const dev = Boolean(meta.dev);
    const purl = `pkg:npm/${name.startsWith("@") ? name.replace("@", "%40") : name}@${version}`;

    components.push({
      type: "library",
      name,
      version,
      purl,
      license,
      dev,
      ...(meta.integrity ? { integrity: meta.integrity } : {}),
    });

    byLicense[license] = (byLicense[license] ?? 0) + 1;
    if (COPYLEFT_RE.test(license)) flaggedCopyleft.push(`${name}@${version} (${license})`);
    if (license === "UNKNOWN") unknownLicenses.push(`${name}@${version}`);
  }

  components.sort((a, b) => a.name.localeCompare(b.name));

  const generatedAt = new Date().toISOString();
  const rootName = rootPkg.name ?? "ucgf";
  const rootVersion = rootPkg.version ?? "1.0.0";

  const cycloneDx = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: generatedAt,
      component: {
        type: "application",
        name: rootName,
        version: rootVersion,
      },
    },
    components: components.map((c) => ({
      type: c.type,
      name: c.name,
      version: c.version,
      purl: c.purl,
      licenses: c.license !== "UNKNOWN" ? [{ license: { id: c.license } }] : [],
      scope: c.dev ? "optional" : "required",
    })),
  };

  const report: LicenseAuditReport = {
    generated_at: generatedAt,
    root_package: rootName,
    root_version: rootVersion,
    total_packages: components.length,
    runtime_packages: components.filter((c) => !c.dev).length,
    dev_packages: components.filter((c) => c.dev).length,
    by_license: byLicense,
    flagged_copyleft: flaggedCopyleft,
    unknown_licenses: unknownLicenses,
    components,
  };

  const outDir = path.resolve(outDirInput ?? path.join(workspaceRoot, ".ucgf", "release"));
  fs.mkdirSync(outDir, { recursive: true });
  const sbomPath = path.join(outDir, "sbom.cdx.json");
  const auditPath = path.join(outDir, "license-audit.json");
  fs.writeFileSync(sbomPath, JSON.stringify(cycloneDx, null, 2) + "\n", "utf8");
  fs.writeFileSync(auditPath, JSON.stringify(report, null, 2) + "\n", "utf8");

  return {
    sbom_path: path.relative(workspaceRoot, sbomPath).replace(/\\/g, "/"),
    audit_path: path.relative(workspaceRoot, auditPath).replace(/\\/g, "/"),
    report,
  };
}

function sha256File(filePath: string): string {
  return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function copyDirFiltered(src: string, dest: string, skip?: Set<string>): number {
  if (!fs.existsSync(src)) return 0;
  fs.mkdirSync(dest, { recursive: true });
  let count = 0;
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (skip?.has(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      count += copyDirFiltered(s, d, skip);
    } else if (entry.isFile()) {
      fs.copyFileSync(s, d);
      count += 1;
    }
  }
  return count;
}

export function buildWindowsOfflineBundle(
  workspaceRoot: string,
  outDirInput?: string,
): {
  bundle_dir: string;
  manifest_path: string;
  launcher_path: string;
  file_count: number;
} {
  const bundleDir = assertSafeBundleTarget(
    workspaceRoot,
    outDirInput ?? path.join(workspaceRoot, ".ucgf", "release", "ucgf-windows-offline"),
  );
  if (fs.existsSync(bundleDir)) {
    fs.rmSync(bundleDir, { recursive: true, force: true });
  }
  fs.mkdirSync(bundleDir, { recursive: true });

  const { sbom_path, audit_path } = generateSbomAndLicenseAudit(workspaceRoot, bundleDir);

  let fileCount = 0;
  for (const single of ["package.json", "package-lock.json", "README.md"]) {
    const src = path.join(workspaceRoot, single);
    if (fs.existsSync(src)) {
      fs.copyFileSync(src, path.join(bundleDir, single));
      fileCount += 1;
    }
  }

  fileCount += copyDirFiltered(path.join(workspaceRoot, "dist"), path.join(bundleDir, "dist"));
  fileCount += copyDirFiltered(
    path.join(workspaceRoot, "node_modules"),
    path.join(bundleDir, "node_modules"),
    new Set([".cache"]),
  );

  // Offline Windows installer & launcher script
  const installPs1 = `# UCGF v1 Offline Windows Installer & Launcher
param(
  [string]$TargetWorkspace = (Get-Location).Path
)
$ErrorActionPreference = "Stop"
$BundleRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$NodeVersion = node -v
$Major = [int]($NodeVersion.TrimStart('v').Split('.')[0])
if ($Major -lt 24) {
  throw "UCGF requires Node.js >= 24.0.0 (found $NodeVersion)"
}
$env:UCGF_WORKSPACE = $TargetWorkspace
$ManifestPath = Join-Path $BundleRoot "manifest.json"
if (-not (Test-Path $ManifestPath)) {
  throw "Missing bundle manifest.json"
}
$Manifest = Get-Content $ManifestPath -Raw | ConvertFrom-Json
foreach ($Prop in $Manifest.sha256.PSObject.Properties) {
  $Rel = $Prop.Name
  $Expected = $Prop.Value.ToLower()
  $Full = Join-Path $BundleRoot ($Rel -replace "/", "\\")
  if (-not (Test-Path $Full)) {
    throw "Bundle integrity check failed: missing file $Rel"
  }
  $Actual = (Get-FileHash -Path $Full -Algorithm SHA256).Hash.ToLower()
  if ($Actual -ne $Expected) {
    throw "Bundle integrity check failed: SHA-256 mismatch for $Rel"
  }
}
Write-Host "[ucgf-install] Verified SHA-256 integrity of $($Manifest.total_files) bundle files."
node "$BundleRoot\\dist\\cli\\index.js" init
node "$BundleRoot\\dist\\cli\\index.js" sync
node "$BundleRoot\\dist\\cli\\index.js" compile-rules
node "$BundleRoot\\dist\\cli\\index.js" connect --host all
node "$BundleRoot\\dist\\cli\\index.js" install-hooks --host all
node "$BundleRoot\\dist\\cli\\index.js" doctor
`;
  const launcherPath = path.join(bundleDir, "install-ucgf.ps1");
  fs.writeFileSync(launcherPath, installPs1, "utf8");
  fileCount += 1;

  // Build SHA-256 manifest covering EVERY file inside the bundle directory
  const checksums: Record<string, string> = {};
  const walkBundle = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const abs = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        walkBundle(abs);
      } else if (entry.isFile() && abs !== path.join(bundleDir, "manifest.json")) {
        const rel = path.relative(bundleDir, abs).replace(/\\/g, "/");
        checksums[rel] = sha256File(abs);
      }
    }
  };
  walkBundle(bundleDir);

  const manifest = {
    name: BUNDLE_DIR_MARKER_NAME,
    version: "1.0.0",
    created_at: new Date().toISOString(),
    node_required: ">=24.0.0",
    offline_only: true,
    sbom_file: path.basename(sbom_path),
    license_audit_file: path.basename(audit_path),
    total_files: Object.keys(checksums).length,
    checksum_coverage: "all_files",
    sha256: checksums,
  };
  const manifestPath = path.join(bundleDir, "manifest.json");
  fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n", "utf8");

  return {
    bundle_dir: path.relative(workspaceRoot, bundleDir).replace(/\\/g, "/"),
    manifest_path: path.relative(workspaceRoot, manifestPath).replace(/\\/g, "/"),
    launcher_path: path.relative(workspaceRoot, launcherPath).replace(/\\/g, "/"),
    file_count: fileCount,
  };
}
