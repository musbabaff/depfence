import type { Capability, CapabilityDiff, PackageReport, RiskLevel } from "./types.js";

const HIGH_RISK_CAPABILITIES = new Set<Capability>([
  "lifecycle-script",
  "child-process",
  "dynamic-code",
  "network",
  "native-addon",
  "obfuscation",
]);

export function diffPackageReports(before: PackageReport, after: PackageReport): CapabilityDiff {
  const beforeCaps = new Set(before.capabilities);
  const afterCaps = new Set(after.capabilities);

  const addedCapabilities = after.capabilities.filter((c) => !beforeCaps.has(c));
  const removedCapabilities = before.capabilities.filter((c) => !afterCaps.has(c));

  const addedScripts: Record<string, string> = {};
  const changedScripts: Record<string, { before: string; after: string }> = {};
  const removedScripts: Record<string, string> = {};

  const scriptKeys = new Set([
    ...Object.keys(before.lifecycleScripts),
    ...Object.keys(after.lifecycleScripts),
  ]);
  for (const key of scriptKeys) {
    const b = before.lifecycleScripts[key];
    const a = after.lifecycleScripts[key];
    if (b === undefined && a !== undefined) addedScripts[key] = a;
    else if (b !== undefined && a === undefined) removedScripts[key] = b;
    else if (b !== undefined && a !== undefined && b !== a) changedScripts[key] = { before: b, after: a };
  }

  const addedCapSet = new Set(addedCapabilities);
  const addedEvidence = after.evidence.filter((e) => addedCapSet.has(e.capability));
  const riskDelta = after.riskScore - before.riskScore;
  const escalated =
    addedCapabilities.some((c) => HIGH_RISK_CAPABILITIES.has(c)) ||
    Object.keys(addedScripts).length > 0 ||
    Object.keys(changedScripts).length > 0 ||
    riskDelta >= 15;

  return {
    packageName: after.name,
    fromVersion: before.version,
    toVersion: after.version,
    addedCapabilities,
    removedCapabilities,
    addedScripts,
    changedScripts,
    removedScripts,
    addedEvidence,
    riskBefore: before.riskScore,
    riskAfter: after.riskScore,
    riskDelta,
    escalated,
  };
}

export function formatDiffMarkdown(diff: CapabilityDiff): string {
  const status = diff.escalated ? "ESCALATED RISK" : "No privilege escalation detected";
  const lines: string[] = [
    `### depfence Capability Diff: \`${diff.packageName}\` (\`${diff.fromVersion}\` -> \`${diff.toVersion}\`)`,
    "",
    `- **Status:** ${status}`,
    `- **Risk Score:** ${diff.riskBefore} -> **${diff.riskAfter}** (${diff.riskDelta >= 0 ? "+" : ""}${diff.riskDelta})`,
    `- **Added Capabilities:** ${diff.addedCapabilities.length ? diff.addedCapabilities.map((c) => `\`${c}\``).join(", ") : "None"}`,
    `- **Removed Capabilities:** ${diff.removedCapabilities.length ? diff.removedCapabilities.map((c) => `\`${c}\``).join(", ") : "None"}`,
  ];

  if (Object.keys(diff.addedScripts).length > 0 || Object.keys(diff.changedScripts).length > 0) {
    lines.push("", "#### Lifecycle Script Changes");
    for (const [k, v] of Object.entries(diff.addedScripts)) {
      lines.push(`- **Added** \`scripts.${k}\`: \`${v}\``);
    }
    for (const [k, v] of Object.entries(diff.changedScripts)) {
      lines.push(`- **Changed** \`scripts.${k}\`: \`${v.before}\` -> \`${v.after}\``);
    }
  }

  if (diff.addedEvidence.length > 0) {
    lines.push("", "#### Newly Introduced Evidence", "", "| Capability | File | Indicator |", "| :--- | :--- | :--- |");
    for (const ev of diff.addedEvidence.slice(0, 20)) {
      lines.push(`| \`${ev.capability}\` | \`${ev.file}:${ev.line}\` | ${ev.indicator} |`);
    }
  }
  return `${lines.join("\n")}\n`;
}

export function formatReportsSarif(reports: readonly PackageReport[]): Record<string, unknown> {
  const results = [];
  for (const report of reports) {
    for (const ev of report.evidence) {
      results.push({
        ruleId: `depfence/${ev.capability}`,
        level:
          ev.capability === "lifecycle-script" ||
          ev.capability === "obfuscation" ||
          ev.capability === "child-process"
            ? "error"
            : "warning",
        message: {
          text: `${report.name}@${report.version} uses ${ev.capability} (${ev.indicator})`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: { uri: `${report.name}/${ev.file}` },
              region: { startLine: ev.line },
            },
          },
        ],
      });
    }
  }
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "depfence",
            version: "0.1.0",
            informationUri: "https://github.com/musbabaff/depfence",
          },
        },
        results,
      },
    ],
  };
}

const RISK_ORDER: Record<RiskLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export function meetsFailThreshold(level: RiskLevel, threshold: RiskLevel): boolean {
  return RISK_ORDER[level] >= RISK_ORDER[threshold];
}
