import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";
import type { Capability, CapabilityEvidence, PackageReport, RiskLevel } from "./types.js";

const CODE_EXTENSIONS = new Set([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"]);
const NATIVE_EXTENSIONS = new Set([".node", ".wasm", ".so", ".dll", ".dylib"]);
const LIFECYCLE_SCRIPT_KEYS = [
  "preinstall",
  "install",
  "postinstall",
  "prepare",
  "preuninstall",
  "postuninstall",
] as const;

const CAPABILITY_WEIGHTS: Record<Capability, number> = {
  "lifecycle-script": 35,
  "child-process": 25,
  "dynamic-code": 25,
  obfuscation: 30,
  network: 18,
  "filesystem-write": 14,
  "native-addon": 20,
  "env-access": 10,
  "filesystem-read": 5,
};

interface PatternRule {
  readonly capability: Capability;
  readonly indicator: string;
  readonly regex: RegExp;
}

const CODE_RULES: readonly PatternRule[] = [
  {
    capability: "child-process",
    indicator: "child_process import/require",
    regex: /['"`](?:node:)?child_process['"`]/,
  },
  {
    capability: "child-process",
    indicator: "process execution call",
    regex: /\b(?:execSync|spawnSync|execFileSync|execFile|spawn)\s*\(/,
  },
  {
    capability: "network",
    indicator: "network module import",
    regex: /['"`](?:node:)?(?:https?|net|tls|dgram|dns|undici|axios|got|node-fetch|ws)['"`]/,
  },
  {
    capability: "network",
    indicator: "fetch / WebSocket call",
    regex: /\b(?:fetch|XMLHttpRequest|WebSocket)\s*\(/,
  },
  {
    capability: "filesystem-write",
    indicator: "filesystem write/delete API",
    regex: /\b(?:writeFileSync|writeFile|appendFileSync|appendFile|rmSync|rm|unlinkSync|unlink|chmodSync|chmod|createWriteStream)\s*\(/,
  },
  {
    capability: "filesystem-read",
    indicator: "filesystem read API",
    regex: /\b(?:readFileSync|readFile|readdirSync|readdir|createReadStream)\s*\(/,
  },
  {
    capability: "env-access",
    indicator: "process.env access",
    regex: /\bprocess\.env\b/,
  },
  {
    capability: "dynamic-code",
    indicator: "eval / Function / vm execution",
    regex: /\b(?:eval\s*\(|new\s+Function\s*\(|vm\.runIn(?:NewContext|ThisContext|Context)\s*\(|['"`](?:node:)?vm['"`])/,
  },
  {
    capability: "obfuscation",
    indicator: "hex-escaped payload burst",
    regex: /(?:\\x[0-9a-fA-F]{2}){12,}/,
  },
];

function shannonEntropy(str: string): number {
  const counts = new Map<string, number>();
  for (const ch of str) {
    counts.set(ch, (counts.get(ch) ?? 0) + 1);
  }
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / str.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function stripLineComments(line: string): string {
  let inSingle = false;
  let inDouble = false;
  let inBacktick = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i]!;
    const prev = line[i - 1];
    if (ch === "'" && !inDouble && !inBacktick && prev !== "\\") inSingle = !inSingle;
    else if (ch === '"' && !inSingle && !inBacktick && prev !== "\\") inDouble = !inDouble;
    else if (ch === "`" && !inSingle && !inDouble && prev !== "\\") inBacktick = !inBacktick;
    else if (!inSingle && !inDouble && !inBacktick && ch === "/" && line[i + 1] === "/") {
      return line.slice(0, i);
    }
  }
  return line;
}

function scoreToRiskLevel(score: number): RiskLevel {
  if (score === 0) return "none";
  if (score < 20) return "low";
  if (score < 45) return "medium";
  if (score < 70) return "high";
  return "critical";
}

function walkFiles(dir: string, out: string[]): void {
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === "node_modules" || entry.name === ".git" || entry.name === "dist-test") {
      continue;
    }
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      walkFiles(full, out);
    } else if (entry.isFile()) {
      out.push(full);
    }
  }
}

export function analyzePackageDir(
  rootDir: string,
  options: { maxFileBytes?: number } = {},
): PackageReport {
  const maxFileBytes = options.maxFileBytes ?? 512 * 1024;
  const pkgJsonPath = join(rootDir, "package.json");
  let name = rootDir;
  let version = "0.0.0";
  const lifecycleScripts: Record<string, string> = {};
  const evidence: CapabilityEvidence[] = [];
  const capabilities = new Set<Capability>();

  if (existsSync(pkgJsonPath)) {
    const pkg = JSON.parse(readFileSync(pkgJsonPath, "utf8")) as {
      name?: string;
      version?: string;
      scripts?: Record<string, string>;
      gypfile?: boolean;
    };
    if (pkg.name) name = pkg.name;
    if (pkg.version) version = pkg.version;
    for (const key of LIFECYCLE_SCRIPT_KEYS) {
      const cmd = pkg.scripts?.[key];
      if (cmd) {
        lifecycleScripts[key] = cmd;
        capabilities.add("lifecycle-script");
        evidence.push({
          capability: "lifecycle-script",
          file: "package.json",
          line: 1,
          indicator: `scripts.${key}`,
          snippet: cmd.slice(0, 120),
        });
      }
    }
    if (pkg.gypfile) {
      capabilities.add("native-addon");
      evidence.push({
        capability: "native-addon",
        file: "package.json",
        line: 1,
        indicator: "gypfile: true",
        snippet: '"gypfile": true',
      });
    }
  }

  const allFiles: string[] = [];
  walkFiles(rootDir, allFiles);
  let filesScanned = 0;

  for (const fullPath of allFiles) {
    const relPath = relative(rootDir, fullPath).replace(/\\/g, "/");
    const ext = extname(fullPath).toLowerCase();

    if (NATIVE_EXTENSIONS.has(ext) || relPath.endsWith("binding.gyp")) {
      capabilities.add("native-addon");
      evidence.push({
        capability: "native-addon",
        file: relPath,
        line: 1,
        indicator: `native binary/build (${ext || "binding.gyp"})`,
        snippet: relPath,
      });
      continue;
    }

    if (!CODE_EXTENSIONS.has(ext)) continue;
    const st = statSync(fullPath);
    if (st.size > maxFileBytes) continue;
    filesScanned += 1;

    const content = readFileSync(fullPath, "utf8");
    const lines = content.split(/\r?\n/);
    let inBlockComment = false;
    const seenInFile = new Set<string>();

    for (let idx = 0; idx < lines.length; idx += 1) {
      let line = lines[idx]!;
      if (inBlockComment) {
        const endIdx = line.indexOf("*/");
        if (endIdx === -1) continue;
        line = line.slice(endIdx + 2);
        inBlockComment = false;
      }
      const startBlock = line.indexOf("/*");
      if (startBlock !== -1) {
        const endBlock = line.indexOf("*/", startBlock + 2);
        if (endBlock === -1) {
          line = line.slice(0, startBlock);
          inBlockComment = true;
        } else {
          line = line.slice(0, startBlock) + line.slice(endBlock + 2);
        }
      }

      const code = stripLineComments(line).trim();
      if (!code) continue;

      for (const rule of CODE_RULES) {
        if (rule.regex.test(code)) {
          const dedupeKey = `${rule.capability}:${rule.indicator}`;
          capabilities.add(rule.capability);
          if (!seenInFile.has(dedupeKey)) {
            seenInFile.add(dedupeKey);
            evidence.push({
              capability: rule.capability,
              file: relPath,
              line: idx + 1,
              indicator: rule.indicator,
              snippet: code.slice(0, 140),
            });
          }
        }
      }

      // Check high-entropy base64 + dynamic execution combo
      if (
        /Buffer\.from\s*\(\s*['"`][A-Za-z0-9+/=]{60,}['"`]\s*,\s*['"`]base64['"`]\s*\)/.test(code) &&
        /\b(?:eval|Function|exec|spawn)\b/.test(content)
      ) {
        capabilities.add("obfuscation");
        const key = "obfuscation:base64-exec";
        if (!seenInFile.has(key)) {
          seenInFile.add(key);
          evidence.push({
            capability: "obfuscation",
            file: relPath,
            line: idx + 1,
            indicator: "base64 payload combined with dynamic/process execution",
            snippet: code.slice(0, 140),
          });
        }
      }

      // High-entropy string literal detection (>180 chars with entropy > 5.4)
      const longStr = /['"`]([A-Za-z0-9+/=_-]{180,})['"`]/.exec(code);
      if (longStr?.[1] && shannonEntropy(longStr[1]) > 5.4) {
        const key = "obfuscation:high-entropy";
        capabilities.add("obfuscation");
        if (!seenInFile.has(key)) {
          seenInFile.add(key);
          evidence.push({
            capability: "obfuscation",
            file: relPath,
            line: idx + 1,
            indicator: `high-entropy blob (${longStr[1].length} chars)`,
            snippet: `${longStr[1].slice(0, 60)}...`,
          });
        }
      }
    }
  }

  // Compound risk score: sum unique capability weights + combo amplifiers
  let riskScore = 0;
  for (const cap of capabilities) {
    riskScore += CAPABILITY_WEIGHTS[cap];
  }
  if (capabilities.has("lifecycle-script") && (capabilities.has("network") || capabilities.has("child-process"))) {
    riskScore += 20;
  }
  if (capabilities.has("env-access") && capabilities.has("network")) {
    riskScore += 15;
  }
  riskScore = Math.min(100, riskScore);

  const sortedCapabilities = Array.from(capabilities).sort();

  return {
    name,
    version,
    rootDir,
    filesScanned,
    capabilities: sortedCapabilities,
    lifecycleScripts,
    evidence,
    riskScore,
    riskLevel: scoreToRiskLevel(riskScore),
  };
}

export function auditNodeModules(projectDir: string): PackageReport[] {
  const nmDir = join(projectDir, "node_modules");
  if (!existsSync(nmDir)) return [];
  const reports: PackageReport[] = [];

  for (const entry of readdirSync(nmDir, { withFileTypes: true })) {
    if (entry.name.startsWith(".")) continue;
    const full = join(nmDir, entry.name);
    if (entry.name.startsWith("@") && entry.isDirectory()) {
      for (const scoped of readdirSync(full, { withFileTypes: true })) {
        const scopedDir = join(full, scoped.name);
        if (existsSync(join(scopedDir, "package.json"))) {
          reports.push(analyzePackageDir(scopedDir));
        }
      }
    } else if (existsSync(join(full, "package.json"))) {
      reports.push(analyzePackageDir(full));
    }
  }

  return reports.sort((a, b) => b.riskScore - a.riskScore || a.name.localeCompare(b.name));
}
