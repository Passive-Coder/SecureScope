"use client";

import { FormEvent, useEffect, useMemo, useState } from "react";
import {
  createScan,
  getLatestScan,
  getRulePack,
  listScans,
  reportUrl,
  runLearning,
  sarifUrl,
  sendFeedback,
} from "@/lib/api";
import type {
  DastReport,
  FeedbackAction,
  Finding,
  PatchBundle,
  RulePackInfo,
  SandboxEngine,
  Scan,
  ScanStage,
  Severity,
} from "@/lib/types";

interface ScanFormInput {
  repository: string;
  branch: string;
  failOn: Severity;
  offline: boolean;
  validatePatches: boolean;
  sandbox: boolean;
  sandboxEngine: SandboxEngine;
  attackInjection: boolean;
  attacks: string[];
  rulesYaml: string | null;
  configYaml: string | null;
}

const ATTACK_CATALOG: { id: string; label: string }[] = [
  { id: "sql_injection", label: "SQL injection" },
  { id: "command_injection", label: "Command injection" },
  { id: "path_traversal", label: "Path traversal" },
  { id: "reflected_xss", label: "Reflected XSS" },
  { id: "ssrf", label: "SSRF" },
  { id: "auth_bypass", label: "Auth bypass" },
  { id: "security_headers", label: "Security headers" },
  { id: "sensitive_data", label: "Sensitive data" },
  { id: "payment_idempotency", label: "Payment idempotency" },
  { id: "dos_flood", label: "DoS flood" },
];
import {
  AlertIcon,
  BranchIcon,
  CheckIcon,
  ChevronIcon,
  CloseIcon,
  FlowIcon,
  PlayIcon,
  ReportIcon,
  ScopeIcon,
  SearchIcon,
  TuneIcon,
} from "@/components/icons";
import {
  ArrowRightIcon,
  BugIcon,
  ExportIcon,
  InfoIcon,
  LogoMark,
  LoopIcon,
  MergeTimeIcon,
  SwitchVertIcon,
  TargetIcon,
} from "@/components/landing-icons";

const stageColors = [
  "#9da083",
  "#f2dda3",
  "#ffc963",
  "#d8aa8e",
  "#cf8c5e",
  "#9f826f",
  "#7d8265",
];

const severityOrder: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const feedbackLabels: Record<FeedbackAction, string> = {
  accepted: "Accepted",
  rejected: "Rejected",
  suppressed: "Suppressed",
  snoozed: "Snoozed",
};

const scanStagePreview: ScanStage[] = [
  {
    number: 1,
    name: "Repository Ingestion & Project Profiling",
    shortName: "Ingestion",
    contract: "ProjectProfile",
    status: "running",
    durationMs: null,
    detail: "Opening the repository and collecting supported source files.",
  },
  {
    number: 2,
    name: "Multi-Vector Extraction",
    shortName: "Extraction",
    contract: "ExtractedGraph",
    status: "pending",
    durationMs: null,
    detail: "Parsing manifests, imports, configs, and source evidence.",
  },
  {
    number: 3,
    name: "Analysis Engine",
    shortName: "Analysis",
    contract: "Finding[]",
    status: "pending",
    durationMs: null,
    detail: "Running dependency, secret, config, and code-risk rules.",
  },
  {
    number: 4,
    name: "Risk Correlation & Prioritization",
    shortName: "Correlation",
    contract: "RankedFinding[]",
    status: "pending",
    durationMs: null,
    detail: "Ranking findings with reachability and confidence signals.",
  },
  {
    number: 5,
    name: "Remediation Guidance",
    shortName: "Remediation",
    contract: "PatchHint[]",
    status: "pending",
    durationMs: null,
    detail: "Generating concrete fix guidance without modifying the target repo.",
  },
  {
    number: 6,
    name: "Reporting & Output Layer",
    shortName: "Reporting",
    contract: "JSON API",
    status: "pending",
    durationMs: null,
    detail: "Packaging file, line, rule, and evidence details for the dashboard.",
  },
  {
    number: 7,
    name: "CI/CD & Continuous Feedback",
    shortName: "CI + Feedback",
    contract: "Verdict",
    status: "pending",
    durationMs: null,
    detail: "Evaluating the merge verdict against the selected severity gate.",
  },
];

const emptyScan: Scan = {
  id: "scan_empty",
  repository: "Connect a repository",
  branch: "-",
  commit: "-",
  createdAt: "1970-01-01T00:00:00.000Z",
  completedAt: "1970-01-01T00:00:00.000Z",
  status: "complete",
  verdict: "pass",
  failOn: "high",
  score: 100,
  profile: {
    languages: {},
    frameworks: [],
    packageManagers: [],
    buildSystems: [],
    rootMarkers: [],
    fileCount: 0,
    loc: 0,
    dependencyCount: 0,
    importCount: 0,
    fingerprint: "-",
  },
  rulePack: "not loaded",
  warnings: [],
  summary: {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    reachable: 0,
    fixReady: 0,
  },
  stages: scanStagePreview.map((stage) => ({
    ...stage,
    status: "pending" as const,
  })),
  findings: [],
  patches: [],
};

function formatDuration(ms: number | null) {
  if (ms === null) return "Waiting";
  return ms > 1000 ? `${(ms / 1000).toFixed(1)}s` : `${ms}ms`;
}

function relativeTime(value: string) {
  const seconds = Math.max(
    0,
    Math.floor((Date.now() - new Date(value).getTime()) / 1000),
  );
  if (seconds < 60) return "just now";
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  return `${hours}h ago`;
}

function SeverityBadge({ severity }: { severity: Severity }) {
  return <span className={`severity severity-${severity}`}>{severity}</span>;
}



function StagePipeline({
  scan,
  activeStage,
  onSelect,
}: {
  scan: Scan;
  activeStage: number;
  onSelect: (stage: number) => void;
}) {
  const [showLog, setShowLog] = useState(false);
  const currentStage = scan.stages[activeStage - 1] ?? scan.stages[0];

  return (
    <section className="pipeline-section">
      <div className="section-heading">
        <div>
          <span className="eyebrow">Agent workflow</span>
          <h2>How SecureScope reviews every repository</h2>
        </div>
        <button
          className="text-button"
          type="button"
          onClick={() => setShowLog((value) => !value)}
          aria-expanded={showLog}
        >
          {showLog ? "Hide run log" : "View run log"} <ChevronIcon />
        </button>
      </div>
      <div className="pipeline">
        {scan.stages.map((stage, index) => (
          <button
            type="button"
            key={stage.number}
            className={`stage ${activeStage === stage.number ? "active" : ""}`}
            onClick={() => onSelect(stage.number)}
            style={{ "--stage-color": stageColors[index] } as React.CSSProperties}
          >
            <span className="stage-number">
              {String(stage.number).padStart(2, "0")}
            </span>
            <span className="stage-copy">
              <strong>{stage.shortName}</strong>
              <small>{stage.contract}</small>
            </span>
            <span className={`stage-state stage-state-${stage.status}`}>
              {stage.status === "complete" ? <CheckIcon /> : null}
            </span>
          </button>
        ))}
      </div>
      <div className="stage-detail">
        <span
          className="stage-detail-index"
          style={{ background: stageColors[activeStage - 1] }}
        >
          {String(activeStage).padStart(2, "0")}
        </span>
        <div>
          <strong>{currentStage.name}</strong>
          <p>{currentStage.detail}</p>
        </div>
        <span>{formatDuration(currentStage.durationMs)}</span>
      </div>
      {showLog && (
        <ol className="run-log">
          {scan.stages.map((stage) => (
            <li key={stage.number}>
              <span>{String(stage.number).padStart(2, "0")}</span>
              <strong>{stage.shortName}</strong>
              <p>{stage.detail}</p>
              <code>{formatDuration(stage.durationMs)}</code>
            </li>
          ))}
        </ol>
      )}
    </section>
  );
}

function ProjectProfileView({ scan }: { scan: Scan }) {
  const groups = [
    ["Languages", Object.keys(scan.profile.languages)],
    ["Frameworks", scan.profile.frameworks],
    ["Package managers", scan.profile.packageManagers],
    ["Build systems", scan.profile.buildSystems],
    ["Root markers", scan.profile.rootMarkers],
  ] as const;

  return (
    <section className="profile-workspace">
      <div className="profile-stats">
        <div>
          <span>Files inventoried</span>
          <strong>{scan.profile.fileCount}</strong>
        </div>
        <div>
          <span>Nonblank LOC</span>
          <strong>{scan.profile.loc.toLocaleString()}</strong>
        </div>
        <div>
          <span>Dependencies</span>
          <strong>{scan.profile.dependencyCount}</strong>
        </div>
        <div>
          <span>Imports</span>
          <strong>{scan.profile.importCount}</strong>
        </div>
      </div>
      <div className="profile-groups">
        {groups.map(([label, values]) => (
          <div key={label}>
            <span>{label}</span>
            <p>{values.length ? values.join(" · ") : "None detected"}</p>
          </div>
        ))}
      </div>
      <div className="fingerprint">
        <span>Deterministic project fingerprint</span>
        <code>{scan.profile.fingerprint}</code>
      </div>
    </section>
  );
}

function ReportsWorkspace({
  scan,
  history,
}: {
  scan: Scan;
  history: Scan[];
}) {
  const hasScan = scan.id !== emptyScan.id;

  function downloadPatch(patch: PatchBundle) {
    const blob = new Blob([patch.patch], { type: "text/x-diff" });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = `${patch.id}.patch`;
    anchor.click();
    URL.revokeObjectURL(url);
  }

  return (
    <section className="reports-workspace">
      <div className="report-actions">
        {(["sarif", "json", "csv"] as const).map((format) =>
          hasScan ? (
            <a
              key={format}
              href={reportUrl(scan.id, format)}
              target="_blank"
              rel="noreferrer"
            >
              <ReportIcon />
              <span>
                <strong>{format.toUpperCase()}</strong>
                Export evidence for humans and CI
              </span>
            </a>
          ) : (
            <button key={format} type="button" disabled>
              <ReportIcon />
              <span>
                <strong>{format.toUpperCase()}</strong>
                Run a scan before exporting
              </span>
            </button>
          ),
        )}
      </div>
      <div className="workspace-grid">
        <div className="patch-list">
          <div className="workspace-title">
            <span className="eyebrow">Patch bundles</span>
            <h2>Generated fixes stay reviewable.</h2>
          </div>
          {scan.patches.length === 0 ? (
            <p className="workspace-empty">No deterministic patches were generated.</p>
          ) : (
            scan.patches.map((patch) => (
              <article key={patch.id}>
                <div>
                  <strong>{patch.title}</strong>
                  <code>{patch.files.join(", ")}</code>
                </div>
                <span className={`validation validation-${patch.validation.status}`}>
                  {patch.validation.status}
                </span>
                <button type="button" onClick={() => downloadPatch(patch)}>
                  Download
                </button>
              </article>
            ))
          )}
        </div>
        <div className="history-list">
          <div className="workspace-title">
            <span className="eyebrow">Run history</span>
            <h2>Recent repository reviews</h2>
          </div>
          {history.length === 0 ? (
            <p className="workspace-empty">No scan history yet.</p>
          ) : (
            history.slice(0, 8).map((item) => (
              <article key={item.id}>
                <div>
                  <strong>{item.repository}</strong>
                  <code>
                    {item.branch} · {item.commit}
                  </code>
                </div>
                <span>{item.score}/100</span>
                <b className={`history-verdict history-${item.verdict}`}>
                  {item.verdict}
                </b>
              </article>
            ))
          )}
        </div>
      </div>
    </section>
  );
}

function RulePackWorkspace({
  info,
  onLearn,
  learning,
  message,
}: {
  info: RulePackInfo | null;
  onLearn: () => void;
  learning: boolean;
  message: string;
}) {
  const weights = Object.entries(info?.weights ?? {}).sort((a, b) =>
    a[0].localeCompare(b[0]),
  );
  return (
    <section className="rulepack-workspace">
      <div className="rulepack-summary">
        <div>
          <span>Active version</span>
          <strong>{info?.version ?? "Unavailable"}</strong>
        </div>
        <div>
          <span>Rules loaded</span>
          <strong>{info?.rules ?? 0}</strong>
        </div>
        <div>
          <span>Feedback signals</span>
          <strong>{info?.tunedSignals ?? 0}</strong>
        </div>
        <button
          className="primary-button"
          type="button"
          onClick={onLearn}
          disabled={learning}
        >
          {learning ? "Aggregating..." : "Run learning cycle"}
        </button>
      </div>
      {message && <p className="learning-note">{message}</p>}
      <div className="weight-table">
        <div className="workspace-title">
          <span className="eyebrow">Learned weights</span>
          <h2>Reviews adapt to your team.</h2>
        </div>
        {weights.length === 0 ? (
          <p className="workspace-empty">
            No learned weights yet. Accept, reject, suppress, or snooze findings,
            then run the learning cycle.
          </p>
        ) : (
          weights.map(([rule, weight]) => (
            <div key={rule}>
              <code>{rule}</code>
              <span>{weight.toFixed(2)}x</span>
            </div>
          ))
        )}
      </div>
    </section>
  );
}

function FindingsTable({
  findings,
  selectedId,
  onSelect,
}: {
  findings: Finding[];
  selectedId: string;
  onSelect: (finding: Finding) => void;
}) {
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "all">("all");

  const visible = useMemo(
    () =>
      findings
        .filter(
          (finding) =>
            severity === "all" || finding.severity === severity,
        )
        .filter((finding) =>
          `${finding.title} ${finding.file} ${finding.package}`
            .toLowerCase()
            .includes(query.toLowerCase()),
        )
        .sort(
          (a, b) =>
            severityOrder[a.severity] - severityOrder[b.severity] ||
            b.score - a.score,
        ),
    [findings, query, severity],
  );

  return (
    <section className="findings-section">
      <div className="section-heading findings-heading">
        <div>
          <span className="eyebrow">Review queue</span>
          <h2>Fix reachable risks first.</h2>
        </div>
        <div className="table-tools">
          <label className="search-field">
            <SearchIcon />
            <input
              value={query}
              onChange={(event) => setQuery(event.target.value)}
              placeholder="Search findings"
              aria-label="Search findings"
            />
          </label>
          <select
            value={severity}
            onChange={(event) =>
              setSeverity(event.target.value as Severity | "all")
            }
            aria-label="Filter by severity"
          >
            <option value="all">All severity</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
        </div>
      </div>
      <div className="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Finding</th>
              <th>Severity</th>
              <th>Context score</th>
              <th>Reachability</th>
              <th>Location</th>
              <th>Fix</th>
            </tr>
          </thead>
          <tbody>
            {visible.length === 0 && (
              <tr className="empty-row">
                <td colSpan={6}>
                  No findings match this scan and filter set.
                </td>
              </tr>
            )}
            {visible.map((finding) => (
              <tr
                key={finding.id}
                className={selectedId === finding.id ? "selected" : ""}
                onClick={() => onSelect(finding)}
              >
                <td>
                  <button type="button" onClick={() => onSelect(finding)}>
                    <strong>{finding.title}</strong>
                    <span>
                      {finding.source && (
                        <span className={`source-badge source-${finding.source}`}>
                          {finding.source}
                        </span>
                      )}
                      {finding.id} · {finding.package}{" "}
                      {finding.installedVersion}
                      {finding.action ? ` · ${feedbackLabels[finding.action]}` : ""}
                    </span>
                  </button>
                </td>
                <td>
                  <SeverityBadge severity={finding.severity} />
                </td>
                <td>
                  <span className="score">{finding.score.toFixed(1)}</span>
                </td>
                <td>
                  <span
                    className={`reachability ${finding.reachable ? "reachable" : ""}`}
                  >
                    <i />
                    {finding.reachable ? "Reachable" : "Not reached"}
                  </span>
                </td>
                <td>
                  <code>
                    {finding.file}:{finding.line}
                  </code>
                </td>
                <td>
                  <span
                    className={`fix-state ${finding.remediation.validated ? "validated" : ""}`}
                  >
                    {finding.remediation.validated
                      ? "Validated"
                      : finding.remediation.available
                        ? "Review"
                        : "None"}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}

function FindingInspector({
  finding,
  onClose,
  onAction,
  feedbackPending,
  feedbackMessage,
}: {
  finding: Finding;
  onClose: () => void;
  onAction: (action: FeedbackAction) => void;
  feedbackPending: boolean;
  feedbackMessage: string;
}) {
  const [tab, setTab] = useState<"context" | "patch">("context");
  return (
    <aside className="inspector">
      <header>
        <div>
          <span>{finding.id}</span>
          <SeverityBadge severity={finding.severity} />
          {finding.action && (
            <b className="decision-chip">{feedbackLabels[finding.action]}</b>
          )}
        </div>
        <button type="button" onClick={onClose} aria-label="Close inspector">
          <CloseIcon />
        </button>
      </header>
      <div className="inspector-scroll">
        <h2>{finding.title}</h2>
        <p className="inspector-description">{finding.description}</p>
        <div className="inspector-score">
          <span>{finding.score.toFixed(1)}</span>
          <div>
            <strong>Contextual risk</strong>
            <small>
              {finding.confidence} confidence ·{" "}
              {finding.reachable ? "reachable" : "not reached"}
            </small>
          </div>
        </div>
        <div className="factor-grid">
          {Object.entries(finding.factors).map(([label, value]) => (
            <div key={label}>
              <span>{label}</span>
              <strong>{value.toFixed(value < 2 ? 2 : 1)}</strong>
            </div>
          ))}
        </div>
        <div className="inspector-tabs">
          <button
            type="button"
            className={tab === "context" ? "active" : ""}
            onClick={() => setTab("context")}
          >
            Evidence & path
          </button>
          <button
            type="button"
            className={tab === "patch" ? "active" : ""}
            onClick={() => setTab("patch")}
          >
            Remediation
          </button>
        </div>
        {tab === "context" ? (
          <div className="inspector-panel">
            <span className="panel-label">Evidence</span>
            <pre>{finding.evidence}</pre>
            <span className="panel-label">Reachability path</span>
            <ol className="path-list">
              {finding.reachabilityPath.map((step, index) => (
                <li key={step}>
                  <span>{index + 1}</span>
                  <code>{step}</code>
                </li>
              ))}
            </ol>
            <dl>
              <div>
                <dt>Location</dt>
                <dd>
                  {finding.file}:{finding.line}
                </dd>
              </div>
              <div>
                <dt>Rule</dt>
                <dd>{finding.ruleId}</dd>
              </div>
              <div>
                <dt>Weakness</dt>
                <dd>{finding.cwe}</dd>
              </div>
              {finding.purl && (
                <div>
                  <dt>Package</dt>
                  <dd>{finding.purl}</dd>
                </div>
              )}
              {finding.source && (
                <div>
                  <dt>Analysis Source</dt>
                  <dd>
                    <span className={`source-badge source-${finding.source}`}>
                      {finding.source}
                    </span>
                  </dd>
                </div>
              )}
            </dl>
            {finding.references && finding.references.length > 0 && (
              <>
                <span className="panel-label">Advisories</span>
                <ul className="reference-list">
                  {finding.references.map((reference) => (
                    <li key={reference}>
                      <a href={reference} target="_blank" rel="noreferrer">
                        {reference}
                      </a>
                    </li>
                  ))}
                </ul>
              </>
            )}
          </div>
        ) : (
          <div className="inspector-panel">
            <span className="panel-label">Recommended change</span>
            <p>{finding.remediation.summary}</p>
            <pre className="diff">{finding.remediation.diff}</pre>
            <div
              className={`sandbox-state ${finding.remediation.validated ? "passed" : ""}`}
            >
              <CheckIcon />
              <div>
                <strong>
                  {finding.remediation.validated
                    ? "Patch validation passed"
                    : finding.remediation.patchId
                      ? "Patch generated for review"
                      : "Manual remediation required"}
                </strong>
                <span>
                  {finding.remediation.validated
                    ? "The configured repository check passed in an isolated copy."
                    : finding.remediation.patchId
                      ? "Run patch validation before opening an automated pull request."
                      : "This finding cannot be changed safely without developer context."}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>
      <footer>
        {feedbackMessage && (
          <p className="feedback-status">{feedbackMessage}</p>
        )}
        <button
          className={`secondary-button ${finding.action === "rejected" ? "is-active" : ""}`}
          type="button"
          disabled={feedbackPending}
          onClick={() => onAction("rejected")}
        >
          Reject
        </button>
        <button
          className={`secondary-button ${finding.action === "snoozed" ? "is-active" : ""}`}
          type="button"
          disabled={feedbackPending}
          onClick={() => onAction("snoozed")}
        >
          Snooze
        </button>
        <button
          className={`secondary-button ${finding.action === "suppressed" ? "is-active" : ""}`}
          type="button"
          disabled={feedbackPending}
          onClick={() => onAction("suppressed")}
        >
          Suppress
        </button>
        <button
          className={`primary-button ${finding.action === "accepted" ? "is-active" : ""}`}
          type="button"
          disabled={feedbackPending}
          onClick={() => onAction("accepted")}
        >
          Accept fix
        </button>
      </footer>
    </aside>
  );
}

const LIFECYCLE_ICON: Record<string, string> = {
  done: "✓",
  active: "●",
  failed: "✕",
  skipped: "–",
  pending: "○",
};

function SandboxLiveView({ dast }: { dast: DastReport | null }) {
  // Replay the captured boot + attack log line-by-line so a completed scan
  // still feels like a live terminal feed.
  const [revealed, setRevealed] = useState(0);
  const [live, setLive] = useState(true);
  const logs = dast?.logs ?? [];

  useEffect(() => {
    setRevealed(0);
    setLive(true);
  }, [dast]);

  useEffect(() => {
    if (!live || revealed >= logs.length) return;
    const timer = window.setTimeout(
      () => setRevealed((n) => Math.min(n + 1, logs.length)),
      260,
    );
    return () => window.clearTimeout(timer);
  }, [live, revealed, logs.length]);

  if (!dast || !dast.enabled) {
    return (
      <div className="sandbox-empty">
        <div className="sandbox-empty-orb">
          <ScopeIcon />
        </div>
        <strong>No sandbox run for this scan</strong>
        <p>
          Start a new scan with <em>Dynamic sandbox (DAST)</em> enabled to boot
          the target in a Firecracker microVM (or hardened Docker container) and
          watch the attack harness run against it in real time.
        </p>
      </div>
    );
  }

  const visibleLogs = live ? logs.slice(0, revealed) : logs;
  const isFirecracker = dast.engine === "firecracker";

  return (
    <div className="sandbox-view">
      <div className="sandbox-summary">
        <div className={`sandbox-engine-card ${isFirecracker ? "fire" : "docker"}`}>
          <span className="sandbox-engine-emoji">{isFirecracker ? "🔥" : "🐳"}</span>
          <div>
            <span className="sandbox-engine-name">
              {isFirecracker ? "Firecracker microVM" : "Docker sandbox"}
            </span>
            <span className="sandbox-engine-sub">
              {isFirecracker
                ? "Hardware-isolated guest, no egress"
                : "Hardened container, isolated network"}
            </span>
          </div>
        </div>
        <div className="sandbox-stat">
          <span className="sandbox-stat-label">Guest health</span>
          <span className={`sandbox-badge ${dast.targetHealthy ? "ok" : "warn"}`}>
            {dast.targetHealthy ? "Responsive" : "Unhealthy / skipped"}
          </span>
        </div>
        <div className="sandbox-stat">
          <span className="sandbox-stat-label">Harness</span>
          <span className={`sandbox-badge ${dast.scannerRan ? "ok" : "warn"}`}>
            {dast.scannerRan ? "Ran" : "Did not run"}
          </span>
        </div>
        <div className="sandbox-stat">
          <span className="sandbox-stat-label">Confirmed vulns</span>
          <span className="sandbox-count">{dast.findingCount}</span>
        </div>
        <div className="sandbox-stat">
          <span className="sandbox-stat-label">Duration</span>
          <span className="sandbox-count">{formatDuration(dast.durationMs)}</span>
        </div>
      </div>

      <div className="sandbox-grid">
        <div className="sandbox-lifecycle">
          <header>
            <span className="eyebrow">microVM lifecycle</span>
          </header>
          <ol>
            {dast.lifecycle.length === 0 && (
              <li className="lifecycle-step pending">
                <span className="lifecycle-dot">○</span>
                <span className="lifecycle-label">No lifecycle recorded</span>
              </li>
            )}
            {dast.lifecycle.map((step) => (
              <li key={step.key} className={`lifecycle-step ${step.status}`}>
                <span className="lifecycle-dot">
                  {LIFECYCLE_ICON[step.status] ?? "○"}
                </span>
                <span className="lifecycle-body">
                  <span className="lifecycle-label">{step.label}</span>
                  {step.detail && (
                    <span className="lifecycle-detail">{step.detail}</span>
                  )}
                </span>
              </li>
            ))}
          </ol>
          {dast.attacksRun.length > 0 && (
            <div className="sandbox-attacks">
              <span className="eyebrow">Attack vectors exercised</span>
              <div className="attack-grid readonly">
                {dast.attacksRun.map((atk) => (
                  <span key={atk} className="attack-chip on">
                    {ATTACK_CATALOG.find((a) => a.id === atk)?.label ?? atk}
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="sandbox-terminal">
          <div className="terminal-bar">
            <span className="terminal-dot red" />
            <span className="terminal-dot amber" />
            <span className="terminal-dot green" />
            <span className="terminal-title">
              {isFirecracker ? "firecracker://guest" : "docker://sandbox"} — boot + attack log
            </span>
            <button
              type="button"
              className="terminal-replay"
              onClick={() => {
                setRevealed(0);
                setLive(true);
              }}
            >
              ⟳ Replay
            </button>
          </div>
          <pre className="terminal-body">
            {visibleLogs.length === 0 ? (
              <span className="terminal-line muted">
                No log output was captured for this run.
              </span>
            ) : (
              visibleLogs.map((line, i) => (
                <span className="terminal-line" key={`${i}-${line.slice(0, 12)}`}>
                  <span className="terminal-gutter">
                    {String(i + 1).padStart(2, "0")}
                  </span>
                  {line}
                </span>
              ))
            )}
            {live && revealed < logs.length && (
              <span className="terminal-cursor">▋</span>
            )}
          </pre>
        </div>
      </div>
    </div>
  );
}

function ScanDialog({
  open,
  onClose,
  onSubmit,
  scanning,
  progress,
  error,
}: {
  open: boolean;
  onClose: () => void;
  onSubmit: (input: ScanFormInput) => void;
  scanning: boolean;
  progress: number;
  error: string;
}) {
  const [repository, setRepository] = useState(
    "https://github.com/Commando-X/vuln-bank.git",
  );
  const [branch, setBranch] = useState("main");
  const [failOn, setFailOn] = useState<Severity>("high");
  const [offline, setOffline] = useState(false);
  const [validatePatches, setValidatePatches] = useState(false);
  const [sandbox, setSandbox] = useState(false);
  const [sandboxEngine, setSandboxEngine] =
    useState<SandboxEngine>("firecracker");
  const [attackInjection, setAttackInjection] = useState(true);
  const [attacks, setAttacks] = useState<string[]>([]);
  const [rulesYaml, setRulesYaml] = useState<string | null>(null);
  const [rulesName, setRulesName] = useState("");
  const [configYaml, setConfigYaml] = useState<string | null>(null);
  const [configName, setConfigName] = useState("");

  async function readFile(
    file: File | undefined,
    setText: (v: string | null) => void,
    setName: (v: string) => void,
  ) {
    if (!file) {
      setText(null);
      setName("");
      return;
    }
    setName(file.name);
    setText(await file.text());
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    onSubmit({
      repository,
      branch,
      failOn,
      offline,
      validatePatches,
      sandbox,
      sandboxEngine,
      attackInjection,
      attacks,
      rulesYaml,
      configYaml,
    });
  }

  if (!open) return null;

  return (
    <div className="dialog-backdrop">
      <div className="scan-dialog" role="dialog" aria-modal="true">
        <header>
          <div>
            <span className="eyebrow">New review</span>
            <h2>Scan a repository</h2>
          </div>
          {!scanning && (
            <button type="button" onClick={onClose} aria-label="Close">
              <CloseIcon />
            </button>
          )}
        </header>
        {scanning ? (
          <div className="scan-progress">
            <div className="radar">
              <ScopeIcon />
              <span />
            </div>
            <strong>
              Stage {Math.min(progress + 1, 7)} of 7 ·{" "}
              {scanStagePreview[Math.min(progress, 6)].shortName}
            </strong>
            <p>{scanStagePreview[Math.min(progress, 6)].detail}</p>
            <div className="progress-track">
              <span style={{ width: `${((progress + 1) / 7) * 100}%` }} />
            </div>
          </div>
        ) : (
          <form onSubmit={submit}>
            <label>
              Repository
              <div className="input-shell">
                <BranchIcon />
                <input
                  value={repository}
                  onChange={(event) => setRepository(event.target.value)}
                  placeholder="owner/repository or https://..."
                  required
                />
              </div>
            </label>
            <div className="form-row">
              <label>
                Branch
                <input
                  value={branch}
                  onChange={(event) => setBranch(event.target.value)}
                  required
                />
              </label>
              <label>
                Fail merge on
                <select
                  value={failOn}
                  onChange={(event) =>
                    setFailOn(event.target.value as Severity)
                  }
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                </select>
              </label>
            </div>
            <div className="scan-options">
              <label className="scan-option">
                <input
                  type="checkbox"
                  checked={offline}
                  onChange={(event) => setOffline(event.target.checked)}
                />
                <CheckIcon />
                <span>
                  <strong>Deterministic offline scan</strong>
                  Skip live OSV lookups and use the pinned rule pack.
                </span>
              </label>
              <label className="scan-option">
                <input
                  type="checkbox"
                  checked={validatePatches}
                  onChange={(event) => setValidatePatches(event.target.checked)}
                />
                <CheckIcon />
                <span>
                  <strong>Validate generated patches</strong>
                  Apply each deterministic patch in an isolated repository copy.
                </span>
              </label>
              <label className="scan-option">
                <input
                  type="checkbox"
                  checked={sandbox}
                  onChange={(event) => setSandbox(event.target.checked)}
                />
                <CheckIcon />
                <span>
                  <strong>Dynamic sandbox (DAST)</strong>
                  Boot the app in an isolated sandbox and attack it live.
                </span>
              </label>
            </div>

            {sandbox && (
              <div className="sandbox-config">
                <div className="engine-toggle" role="radiogroup" aria-label="Sandbox engine">
                  {(["firecracker", "docker"] as SandboxEngine[]).map((engine) => (
                    <button
                      type="button"
                      key={engine}
                      role="radio"
                      aria-checked={sandboxEngine === engine}
                      className={`engine-pill ${sandboxEngine === engine ? "active" : ""}`}
                      onClick={() => setSandboxEngine(engine)}
                    >
                      {engine === "firecracker" ? "🔥 Firecracker microVM" : "🐳 Docker sandbox"}
                    </button>
                  ))}
                </div>
                <label className="scan-option compact">
                  <input
                    type="checkbox"
                    checked={attackInjection}
                    onChange={(event) => setAttackInjection(event.target.checked)}
                  />
                  <CheckIcon />
                  <span>
                    <strong>Attack injection harness</strong>
                    Run offensive probes (SQLi, XSS, SSRF, DoS…) against the guest.
                  </span>
                </label>
                {attackInjection && (
                  <div className="attack-grid">
                    {ATTACK_CATALOG.map((atk) => {
                      const on = attacks.includes(atk.id);
                      return (
                        <button
                          type="button"
                          key={atk.id}
                          className={`attack-chip ${on ? "on" : ""}`}
                          onClick={() =>
                            setAttacks((cur) =>
                              on ? cur.filter((a) => a !== atk.id) : [...cur, atk.id],
                            )
                          }
                        >
                          {atk.label}
                        </button>
                      );
                    })}
                    <span className="attack-hint">
                      {attacks.length === 0
                        ? "None selected → full default suite runs."
                        : `${attacks.length} selected`}
                    </span>
                  </div>
                )}
              </div>
            )}

            <div className="yaml-uploads">
              <label className="yaml-upload">
                <span className="yaml-label">Custom rule pack (.yml)</span>
                <input
                  type="file"
                  accept=".yml,.yaml"
                  onChange={(e) =>
                    readFile(e.target.files?.[0], setRulesYaml, setRulesName)
                  }
                />
                <span className="yaml-name">
                  {rulesName || "Adds pattern + dependency rules to this scan"}
                </span>
              </label>
              <label className="yaml-upload">
                <span className="yaml-label">Gate config (securescope.yml)</span>
                <input
                  type="file"
                  accept=".yml,.yaml"
                  onChange={(e) =>
                    readFile(e.target.files?.[0], setConfigYaml, setConfigName)
                  }
                />
                <span className="yaml-name">
                  {configName || "Overrides fail-on, suppressions and DAST config"}
                </span>
              </label>
            </div>
            {error && <p className="form-error">{error}</p>}
            <button className="primary-button dialog-submit" type="submit">
              <PlayIcon /> Start scan
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

function lastDates(n: number): string[] {
  const out: string[] = [];
  for (let i = n - 1; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86_400_000);
    out.push(
      d.toLocaleDateString(undefined, { month: "short", day: "numeric" }).toUpperCase(),
    );
  }
  return out;
}

function LineChart({
  series,
  xLabels,
  yMax,
  yTitle,
  color = "#5fe39e",
}: {
  series: number[];
  xLabels: string[];
  yMax?: number;
  yTitle: string;
  color?: string;
}) {
  const has = series.length >= 2 && series.some((v) => v > 0);
  if (!has) {
    return <div className="gt-chart-empty">No data available</div>;
  }
  const max = yMax ?? Math.max(...series, 1);
  const n = series.length;
  const pts = series.map((v, i) => {
    const x = n === 1 ? 0 : (i / (n - 1)) * 100;
    const y = 100 - Math.min(v / max, 1) * 100;
    return `${x.toFixed(2)},${y.toFixed(2)}`;
  });
  const line = pts.join(" ");
  const area = `0,100 ${line} 100,100`;
  const gid = `gt-area-${yTitle.replace(/[^a-z]/gi, "")}`;
  const midLabel = max >= 4 ? Math.round(max / 2) : (max / 2).toFixed(1);
  return (
    <div className="gt-plot">
      <span className="gt-yaxis">{yTitle}</span>
      <div className="gt-ylabels">
        <span>{max}</span>
        <span>{midLabel}</span>
        <span>0</span>
      </div>
      <div className="gt-plot-area">
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="gt-chart-svg">
          <defs>
            <linearGradient id={gid} x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor={color} stopOpacity="0.28" />
              <stop offset="100%" stopColor={color} stopOpacity="0" />
            </linearGradient>
          </defs>
          <line x1="0" y1="2" x2="100" y2="2" className="gt-grid" />
          <line x1="0" y1="50" x2="100" y2="50" className="gt-grid" />
          <line x1="0" y1="98" x2="100" y2="98" className="gt-grid" />
          <polygon points={area} fill={`url(#${gid})`} />
          <polyline
            points={line}
            fill="none"
            stroke={color}
            strokeWidth="2"
            vectorEffect="non-scaling-stroke"
          />
        </svg>
        <div className="gt-xlabels">
          {xLabels.map((l, i) => (
            <span key={`${l}-${i}`}>{l}</span>
          ))}
        </div>
      </div>
    </div>
  );
}

function ChartCard({
  icon,
  label,
  control,
  children,
  footer,
}: {
  icon: React.ReactNode;
  label: string;
  control?: React.ReactNode;
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  return (
    <section className="gt-card">
      <header className="gt-card-head">
        <span className="gt-card-label">
          {icon}
          {label}
        </span>
        {control}
      </header>
      <div className="gt-card-body">{children}</div>
      {footer && <div className="gt-card-foot">{footer}</div>}
    </section>
  );
}



function AnalyticsView({
  displayScan,
  history,
  openFindings,
  rulePack,
  scan,
  onSeeFindings,
}: {
  displayScan: Scan;
  history: Scan[];
  openFindings: number;
  rulePack: RulePackInfo | null;
  scan: Scan | null;
  onSeeFindings: () => void;
}) {


  const chron = [...history].reverse();
  const real = chron.length >= 2;
  const xLabels = real
    ? chron.map((s) =>
        new Date(s.completedAt)
          .toLocaleDateString(undefined, { month: "short", day: "numeric" })
          .toUpperCase(),
      )
    : lastDates(7);

  const findingSeries = real
    ? chron.map(
        (s) => s.summary.critical + s.summary.high + s.summary.medium + s.summary.low,
      )
    : [];
  const reachableSeries = real
    ? chron.map((s) => s.summary.reachable)
    : [];
  const scoreSeries = real ? chron.map((s) => s.score) : [];

  const kpis = [
    ["Findings / scan", String(openFindings)],
    ["Scans run", String(history.length)],
    ["Avg posture", scan ? `${displayScan.score}` : "–"],
    ["Reachable bugs", String(displayScan.summary.reachable)],
  ] as const;

  const topRepos = chron
    .slice(-3)
    .reverse()
    .map((s) => [s.repository, `${s.score}/100`] as const);

  const topRules = Object.entries(rulePack?.weights ?? {})
    .sort((a, b) => b[1] - a[1])
    .slice(0, 3);

  return (
    <div className="gt-analytics">
      <div className="gt-analytics-top">
        <h1>Analytics</h1>
        <div className="gt-filters">
          {scan ? (
            <a
              className="gt-export"
              href={sarifUrl(displayScan.id)}
              target="_blank"
              rel="noreferrer"
            >
              <ExportIcon /> Export
            </a>
          ) : (
            <span className="gt-export is-disabled">
              <ExportIcon /> Export
            </span>
          )}
        </div>
      </div>



      <div className="gt-kpis">
        {kpis.map(([label, value]) => (
          <div key={label} className="gt-kpi">
            <span>{label}</span>
            <strong>{value}</strong>
          </div>
        ))}
      </div>

      <div className="gt-grid2">
        <ChartCard
          icon={<TargetIcon />}
          label="FINDINGS OVER TIME"
        >
          <LineChart series={findingSeries} xLabels={xLabels} yTitle="FINDINGS" />
        </ChartCard>
        <ChartCard
          icon={<BugIcon />}
          label="REACHABLE BUGS"
          footer={
            <button type="button" className="gt-seelink" onClick={onSeeFindings}>
              See all findings <ArrowRightIcon />
            </button>
          }
        >
          <LineChart
            series={reachableSeries}
            xLabels={xLabels}
            yTitle="REACHABLE"
            color="#ff7a3d"
          />
        </ChartCard>
      </div>

      <div className="gt-grid2">
        <ChartCard
          icon={<MergeTimeIcon />}
          label="POSTURE SCORE"
          footer={
            <div className="gt-subpanel">
              <span className="gt-subpanel-title">Top repos by posture</span>
              {topRepos.length === 0 ? (
                <div className="gt-chart-empty sm">No data available</div>
              ) : (
                <ul className="gt-mini-list">
                  {topRepos.map(([repo, score], i) => (
                    <li key={`${repo}-${i}`}>
                      <span>{repo}</span>
                      <code>{score}</code>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          }
        >
          <LineChart series={scoreSeries} xLabels={xLabels} yMax={100} yTitle="POSTURE" />
        </ChartCard>
        <ChartCard
          icon={<LoopIcon />}
          label="TOP RULES"
          control={<InfoIcon className="gt-info" />}
          footer={
            <div className="gt-subpanel">
              <span className="gt-subpanel-title">Most-triggered rules</span>
              {topRules.length === 0 ? (
                <div className="gt-chart-empty sm">No data available</div>
              ) : (
                <ul className="gt-mini-list">
                  {topRules.map(([rule, weight], i) => (
                    <li key={`${rule}-${i}`}>
                      <code>{rule}</code>
                      <span className="gt-weight">{weight.toFixed(2)}x</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          }
        >
          <LineChart
            series={(scoreSeries.map((s) => Math.max(0, Math.round((100 - s) / 12))))}
            xLabels={xLabels}
            yTitle="RULE HITS"
          />
        </ChartCard>
      </div>
    </div>
  );
}

export function Dashboard({ onHome }: { onHome: () => void }) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [activeNav, setActiveNav] = useState("Analytics");
  const [activeStage, setActiveStage] = useState(4);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);

  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [scanError, setScanError] = useState("");
  const [loadError, setLoadError] = useState("");
  const [history, setHistory] = useState<Scan[]>([]);
  const [rulePack, setRulePack] = useState<RulePackInfo | null>(null);
  const [learning, setLearning] = useState(false);
  const [learningMessage, setLearningMessage] = useState("");
  const [feedbackPending, setFeedbackPending] = useState(false);
  const [feedbackMessage, setFeedbackMessage] = useState("");

  useEffect(() => {
    Promise.all([getLatestScan(), listScans(), getRulePack()])
      .then(([latest, recent, pack]) => {
        if (latest) {
          setScan(latest);
          setSelectedFinding(latest.findings[0] ?? null);
        }
        setHistory(recent);
        setRulePack(pack);
        setLoadError("");
      })
      .catch((error) => {
        setLoadError(
          error instanceof Error
            ? error.message
            : "Could not load the latest scan.",
        );
      });
  }, []);

  useEffect(() => {
    setFeedbackMessage("");
  }, [selectedFinding?.id]);

  async function launchScan(input: ScanFormInput) {
    setScanning(true);
    setProgress(0);
    setScanError("");
    const timer = window.setInterval(
      () => setProgress((current) => Math.min(current + 1, 6)),
      420,
    );
    try {
      const next = await createScan(input);
      await new Promise((resolve) => window.setTimeout(resolve, 1000));
      setScan(next);
      setHistory((current) => [
        next,
        ...current.filter((item) => item.id !== next.id),
      ]);
      setSelectedFinding(next.findings[0] ?? null);
      setActiveStage(4);
      setDialogOpen(false);
      try {
        setRulePack(await getRulePack());
      } catch {
        // The scan result is still useful if the optional rule-pack refresh fails.
      }
    } catch (error) {
      setScanError(
        error instanceof Error
          ? error.message
          : "The scan could not be started.",
      );
    } finally {
      window.clearInterval(timer);
      setScanning(false);
      setProgress(0);
    }
  }

  async function handleLearning() {
    setLearning(true);
    setLearningMessage("");
    try {
      const nextPack = await runLearning();
      setRulePack(nextPack);
      setLearningMessage(
        "Learning cycle complete. New rule weights apply to the next scan.",
      );
      setLoadError("");
    } catch (error) {
      setLoadError(
        error instanceof Error ? error.message : "Learning run failed.",
      );
      setLearningMessage("Learning failed. Check the API connection.");
    } finally {
      setLearning(false);
    }
  }

  async function handleFeedback(action: FeedbackAction) {
    if (!selectedFinding || !scan) return;
    const id = selectedFinding.id;
    setFeedbackPending(true);
    setFeedbackMessage(`Saving ${feedbackLabels[action].toLowerCase()} decision...`);
    setScan((current) => ({
      ...(current ?? emptyScan),
      findings: (current ?? emptyScan).findings.map((finding) =>
        finding.id === id ? { ...finding, action } : finding,
      ),
    }));
    setSelectedFinding((current) =>
      current ? { ...current, action } : current,
    );
    try {
      await sendFeedback(id, action);
      setRulePack(await getRulePack());
      setFeedbackMessage(
        `${feedbackLabels[action]} recorded. Run learning to update future ranking.`,
      );
    } catch {
      setFeedbackMessage("Decision shown locally, but the API did not save it.");
    } finally {
      setFeedbackPending(false);
    }
  }

  const displayScan = scan ?? emptyScan;
  const openFindings =
    displayScan.summary.critical +
    displayScan.summary.high +
    displayScan.summary.medium +
    displayScan.summary.low;
  const reachabilityPercent =
    openFindings > 0
      ? Math.round((displayScan.summary.reachable / openFindings) * 100)
      : 0;

  const tabs = ["Analytics", "Findings", "Pipeline", "Sandbox", "Reports", "Rule pack"] as const;

  return (
    <div className={`app-shell gt ${selectedFinding ? "has-inspector" : ""}`}>
      <div className="gt-banner">
        <span className="gt-banner-text">
          SecureScope is reviewing in deterministic offline mode — connect a repository
          for continuous security review.
        </span>
        <button
          type="button"
          className="gt-banner-btn"
          onClick={() => setDialogOpen(true)}
        >
          <PlayIcon /> Run a scan
        </button>
      </div>

      <header className="gt-topbar">
        <div className="gt-topbar-inner">
          <button type="button" className="gt-org" onClick={onHome}>
            <span className="gt-org-mark">
              <LogoMark />
            </span>
            <span className="gt-org-name">securescope</span>
            <span className="gt-org-badge">Admin</span>
            <SwitchVertIcon className="gt-org-switch" />
          </button>
          <div className="gt-topbar-actions">
            <span className="gt-last">
              {scan ? `Synced ${relativeTime(displayScan.completedAt)}` : "No scans yet"}
            </span>
          </div>
        </div>
        <nav className="gt-tabs">
          {tabs.map((tab) => (
            <button
              key={tab}
              type="button"
              className={`gt-tab ${activeNav === tab ? "active" : ""}`}
              onClick={() => setActiveNav(tab)}
            >
              {tab}
            </button>
          ))}
        </nav>
      </header>

      <main className="main">
        <div className="content">
          {loadError && (
            <div className="api-warning" role="status">
              API unavailable: {loadError}
            </div>
          )}
          {displayScan.warnings.map((warning) => (
            <div className="scan-warning" key={warning}>
              {warning}
            </div>
          ))}

          {activeNav === "Analytics" && (
            <AnalyticsView
              displayScan={displayScan}
              history={history}
              openFindings={openFindings}
              rulePack={rulePack}
              scan={scan}
              onSeeFindings={() => setActiveNav("Findings")}
            />
          )}

          {activeNav === "Findings" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Finding review</span>
                <h1>Evidence, fixes, and team decisions in one queue.</h1>
              </section>
              <FindingsTable
                findings={displayScan.findings}
                selectedId={selectedFinding?.id ?? ""}
                onSelect={setSelectedFinding}
              />
            </>
          )}

          {activeNav === "Pipeline" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Execution graph</span>
                <h1>Each agent exposes its contract and result.</h1>
              </section>
              <ProjectProfileView scan={displayScan} />
              <StagePipeline
                scan={displayScan}
                activeStage={activeStage}
                onSelect={setActiveStage}
              />
            </>
          )}

          {activeNav === "Sandbox" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Dynamic analysis</span>
                <h1>Watch the target boot in an isolated sandbox and get attacked.</h1>
              </section>
              <SandboxLiveView dast={displayScan.dast ?? null} />
            </>
          )}

          {activeNav === "Reports" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Reports</span>
                <h1>One review, reports for humans and automation.</h1>
              </section>
              <ReportsWorkspace scan={displayScan} history={history} />
            </>
          )}

          {activeNav === "Rule pack" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Learning</span>
                <h1>Turn developer decisions into scanner memory.</h1>
              </section>
              <RulePackWorkspace
                info={rulePack}
                onLearn={handleLearning}
                learning={learning}
                message={learningMessage}
              />
            </>
          )}
        </div>
      </main>
      {selectedFinding && (
        <FindingInspector
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onAction={handleFeedback}
          feedbackPending={feedbackPending}
          feedbackMessage={feedbackMessage}
        />
      )}
      <ScanDialog
        open={dialogOpen}
        onClose={() => setDialogOpen(false)}
        onSubmit={launchScan}
        scanning={scanning}
        progress={progress}
        error={scanError}
      />
    </div>
  );
}
