export type Severity = "critical" | "high" | "medium" | "low";
export type StageStatus = "complete" | "running" | "pending" | "partial";
export type FeedbackAction =
  | "accepted"
  | "rejected"
  | "suppressed"
  | "snoozed";

export interface ScanStage {
  number: number;
  name: string;
  shortName: string;
  contract: string;
  status: StageStatus;
  durationMs: number | null;
  detail: string;
}

export interface Finding {
  id: string;
  title: string;
  severity: Severity;
  score: number;
  confidence: "high" | "medium" | "low";
  reachable: boolean;
  source?: "sast" | "sca" | "dast";
  package: string;
  installedVersion: string;
  fixedVersion: string | null;
  file: string;
  line: number;
  cwe: string;
  ruleId: string;
  evidence: string;
  description: string;
  reachabilityPath: string[];
  purl?: string | null;
  references?: string[];
  factors: {
    cvss: number;
    reachability: number;
    exposure: number;
    environment: number;
    ruleWeight: number;
  };
  remediation: {
    available: boolean;
    validated: boolean;
    summary: string;
    diff: string;
    patchId?: string | null;
    validationStatus: "passed" | "review" | "failed" | "skipped";
  };
  action?: FeedbackAction;
}

export interface PatchBundle {
  id: string;
  findingId: string;
  title: string;
  body: string;
  commitMessage: string;
  patch: string;
  files: string[];
  checklist: string[];
  validation: {
    status: "passed" | "review" | "failed" | "skipped";
    command?: string | null;
    durationMs?: number | null;
    output: string;
  };
}

export interface Scan {
  id: string;
  repository: string;
  branch: string;
  commit: string;
  createdAt: string;
  completedAt: string;
  status: "complete" | "running" | "failed";
  verdict: "pass" | "warn" | "fail";
  failOn: Severity;
  score: number;
  profile: {
    languages: Record<string, number>;
    frameworks: string[];
    packageManagers: string[];
    buildSystems: string[];
    rootMarkers: string[];
    fileCount: number;
    loc: number;
    dependencyCount: number;
    importCount: number;
    fingerprint: string;
  };
  rulePack: string;
  warnings: string[];
  summary: {
    critical: number;
    high: number;
    medium: number;
    low: number;
    reachable: number;
    fixReady: number;
  };
  stages: ScanStage[];
  findings: Finding[];
  patches: PatchBundle[];
  dast?: DastReport | null;
}

export type SandboxEngine = "docker" | "firecracker";

export type DastLifecycleStatus =
  | "done"
  | "active"
  | "skipped"
  | "failed"
  | "pending";

export interface DastLifecycleStep {
  key: string;
  label: string;
  status: DastLifecycleStatus;
  detail: string;
}

export interface DastReport {
  engine: SandboxEngine;
  enabled: boolean;
  scannerRan: boolean;
  targetHealthy: boolean;
  durationMs: number;
  lifecycle: DastLifecycleStep[];
  logs: string[];
  attacksRun: string[];
  findingCount: number;
}

export interface RulePackInfo {
  version: string;
  rules: number;
  tunedSignals: number;
  lastUpdated: string;
  weights: Record<string, number>;
}
