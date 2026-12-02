#!/usr/bin/env node
import { writeFileSync } from "node:fs";
import { analyzePackageDir, auditNodeModules } from "./analyzer.js";
import {
  diffPackageReports,
  formatDiffMarkdown,
  formatReportsSarif,
  meetsFailThreshold,
} from "./diff.js";
import { analyzeNpmVersion } from "./registry.js";
import type { RiskLevel } from "./types.js";

const VERSION = "0.1.0";

function printHelp(): void {
  console.log(`depfence v${VERSION} — Zero-dependency supply-chain capability diff & package permission auditor

Usage:
  depfence inspect <dir> [options]                       Audit a single package directory
  depfence audit [projectDir] [options]                  Audit all packages installed in node_modules
  depfence diff <oldDir> <newDir> [options]              Diff capabilities between two local package directories
  depfence diff-npm <pkg> <fromVer> <toVer> [options]    Fetch & diff two versions directly from npm registry

Options:
  --fail-on <low|medium|high|critical>   Exit 1 if risk level meets/exceeds threshold (or on escalation in diff)
  --format <text|json|markdown|sarif>    Output format (default: text)
  --output <file>                        Write output to a file instead of stdout
  --registry <url>                       Custom npm registry URL (default: https://registry.npmjs.org)
  -h, --help                             Show help
  -v, --version                          Show version
`);
}

function parseArgs(argv: string[]): { positionals: string[]; flags: Record<string, string | boolean> } {
  const positionals: string[] = [];
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === "-h" || arg === "--help") flags.help = true;
    else if (arg === "-v" || arg === "--version") flags.version = true;
    else if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq !== -1) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (next !== undefined && !next.startsWith("-")) {
          flags[key] = next;
          i += 1;
        } else {
          flags[key] = true;
        }
      }
    } else {
      positionals.push(arg);
    }
  }
  return { positionals, flags };
}

function strFlag(flags: Record<string, string | boolean>, key: string): string | undefined {
  const val = flags[key];
  return typeof val === "string" ? val : undefined;
}

function emit(content: string, outputFile?: string): void {
  if (outputFile) {
    writeFileSync(outputFile, content, "utf8");
  } else {
    process.stdout.write(content.endsWith("\n") ? content : `${content}\n`);
  }
}

async function main(): Promise<void> {
  const { positionals, flags } = parseArgs(process.argv.slice(2));
  if (flags.version) {
    console.log(VERSION);
    return;
  }
  if (flags.help || positionals.length === 0) {
    printHelp();
    return;
  }

  const command = positionals[0]!;
  const format = strFlag(flags, "format") ?? (flags.json === true ? "json" : "text");
  const outputFile = strFlag(flags, "output");
  const failOn = strFlag(flags, "fail-on") as RiskLevel | undefined;

  if (command === "inspect") {
    const dir = positionals[1] ?? ".";
    const report = analyzePackageDir(dir);
    if (format === "json") {
      emit(JSON.stringify(report, null, 2), outputFile);
    } else if (format === "sarif") {
      emit(JSON.stringify(formatReportsSarif([report]), null, 2), outputFile);
    } else {
      const lines = [
        `${report.name}@${report.version} | risk=${report.riskLevel.toUpperCase()} (${report.riskScore}/100) | files=${report.filesScanned}`,
        `  Capabilities: ${report.capabilities.length ? report.capabilities.join(", ") : "none"}`,
        ...report.evidence.slice(0, 25).map(
          (e) => `  - [${e.capability}] ${e.file}:${e.line} (${e.indicator})`,
        ),
      ];
      emit(lines.join("\n"), outputFile);
    }
    if (failOn && meetsFailThreshold(report.riskLevel, failOn)) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === "audit") {
    const dir = positionals[1] ?? ".";
    const reports = auditNodeModules(dir);
    if (format === "json") {
      emit(JSON.stringify(reports, null, 2), outputFile);
    } else if (format === "sarif") {
      emit(JSON.stringify(formatReportsSarif(reports), null, 2), outputFile);
    } else {
      const lines = [
        `depfence audit: scanned ${reports.length} package(s) in ${dir}`,
        ...reports
          .filter((r) => r.riskScore > 0)
          .slice(0, 40)
          .map(
            (r) =>
              `  ${r.riskLevel.toUpperCase().padEnd(8)} (${String(r.riskScore).padStart(3)}) ${`${r.name}@${r.version}`.padEnd(36)} [${r.capabilities.join(", ")}]`,
          ),
      ];
      emit(lines.join("\n"), outputFile);
    }
    if (failOn && reports.some((r) => meetsFailThreshold(r.riskLevel, failOn))) {
      process.exitCode = 1;
    }
    return;
  }

  if (command === "diff" || command === "diff-npm") {
    let before;
    let after;
    if (command === "diff") {
      const dirA = positionals[1];
      const dirB = positionals[2];
      if (!dirA || !dirB) {
        console.error("Usage: depfence diff <oldDir> <newDir> [--format markdown|json]");
        process.exitCode = 1;
        return;
      }
      before = analyzePackageDir(dirA);
      after = analyzePackageDir(dirB);
    } else {
      const pkg = positionals[1];
      const fromVer = positionals[2];
      const toVer = positionals[3];
      if (!pkg || !fromVer || !toVer) {
        console.error("Usage: depfence diff-npm <pkg> <fromVer> <toVer> [--format markdown|json]");
        process.exitCode = 1;
        return;
      }
      const registry = strFlag(flags, "registry");
      [before, after] = await Promise.all([
        analyzeNpmVersion(pkg, fromVer, registry),
        analyzeNpmVersion(pkg, toVer, registry),
      ]);
    }

    const diff = diffPackageReports(before, after);
    if (format === "json") {
      emit(JSON.stringify(diff, null, 2), outputFile);
    } else if (format === "markdown") {
      emit(formatDiffMarkdown(diff), outputFile);
    } else {
      const lines = [
        `${diff.packageName}: ${diff.fromVersion} -> ${diff.toVersion} | risk ${diff.riskBefore} -> ${diff.riskAfter} (${diff.riskDelta >= 0 ? "+" : ""}${diff.riskDelta}) | ${diff.escalated ? "ESCALATED" : "OK"}`,
        `  Added capabilities  : ${diff.addedCapabilities.length ? diff.addedCapabilities.join(", ") : "none"}`,
        `  Removed capabilities: ${diff.removedCapabilities.length ? diff.removedCapabilities.join(", ") : "none"}`,
        ...diff.addedEvidence.slice(0, 20).map(
          (e) => `  + [${e.capability}] ${e.file}:${e.line} (${e.indicator})`,
        ),
      ];
      emit(lines.join("\n"), outputFile);
    }
    if (diff.escalated && (failOn !== undefined || flags["fail-on-escalation"] === true)) {
      process.exitCode = 1;
    }
    return;
  }

  console.error(`Unknown command: ${command}`);
  printHelp();
  process.exitCode = 1;
}

main().catch((err) => {
  console.error(err instanceof Error ? err.message : String(err));
  process.exitCode = 1;
});
