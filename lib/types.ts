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
  };
  remediation: {
    available: boolean;
    validated: boolean;
    summary: string;
    diff: string;
  };
  action?: FeedbackAction;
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
}

