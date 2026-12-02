export type Capability =
  | "lifecycle-script"
  | "child-process"
  | "network"
  | "filesystem-write"
  | "filesystem-read"
  | "env-access"
  | "dynamic-code"
  | "native-addon"
  | "obfuscation";

export type RiskLevel = "none" | "low" | "medium" | "high" | "critical";

export interface CapabilityEvidence {
  readonly capability: Capability;
  readonly file: string;
  readonly line: number;
  readonly indicator: string;
  readonly snippet: string;
}

export interface PackageReport {
  readonly name: string;
  readonly version: string;
  readonly rootDir: string;
  readonly filesScanned: number;
  readonly capabilities: Capability[];
  readonly lifecycleScripts: Record<string, string>;
  readonly evidence: CapabilityEvidence[];
  readonly riskScore: number;
  readonly riskLevel: RiskLevel;
}

export interface CapabilityDiff {
  readonly packageName: string;
  readonly fromVersion: string;
  readonly toVersion: string;
  readonly addedCapabilities: Capability[];
  readonly removedCapabilities: Capability[];
  readonly addedScripts: Record<string, string>;
  readonly changedScripts: Record<string, { before: string; after: string }>;
  readonly removedScripts: Record<string, string>;
  readonly addedEvidence: CapabilityEvidence[];
  readonly riskBefore: number;
  readonly riskAfter: number;
  readonly riskDelta: number;
  readonly escalated: boolean;
}
