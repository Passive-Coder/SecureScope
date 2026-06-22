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
  FeedbackAction,
  Finding,
  PatchBundle,
  RulePackInfo,
  Scan,
  ScanStage,
  Severity,
} from "@/lib/types";
import { GoogleLogin } from "@/components/GoogleLogin";
import {
  AlertIcon,
  BranchIcon,
  CheckIcon,
  ChevronIcon,
  CloseIcon,
  FlowIcon,
  GridIcon,
  MenuIcon,
  PlayIcon,
  ReportIcon,
  ScopeIcon,
  SearchIcon,
  TuneIcon,
} from "@/components/icons";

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
  repository: "No repository scanned",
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

function Sidebar({
  active,
  setActive,
  open,
  onClose,
  findingCount,
}: {
  active: string;
  setActive: (value: string) => void;
  open: boolean;
  onClose: () => void;
  findingCount: number;
}) {
  const items = [
    ["Overview", GridIcon],
    ["Findings", AlertIcon],
    ["Pipeline", FlowIcon],
    ["Reports", ReportIcon],
    ["Rule pack", TuneIcon],
  ] as const;

  return (
    <>
      <div
        className={`sidebar-backdrop ${open ? "is-open" : ""}`}
        onClick={onClose}
      />
      <aside className={`sidebar ${open ? "is-open" : ""}`}>
        <div className="brand">
          <span className="brand-mark">
            <ScopeIcon />
          </span>
          <span>SecureScope</span>
        </div>
        <nav className="nav">
          <span className="nav-label">Workspace</span>
          {items.map(([label, Icon]) => (
            <button
              type="button"
              key={label}
              className={active === label ? "active" : ""}
              onClick={() => {
                setActive(label);
                onClose();
              }}
            >
              <Icon />
              <span>{label}</span>
              {label === "Findings" && <b>{findingCount}</b>}
            </button>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="org-avatar">NS</div>
          <div>
            <strong>Northstar Labs</strong>
            <span>Production workspace</span>
          </div>
          <ChevronIcon />
        </div>
      </aside>
    </>
  );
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
          <span className="eyebrow">7-stage pipeline</span>
          <h2>Every finding has a traceable path.</h2>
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
                Download the current evidence set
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
            <h2>Generated changes stay reviewable.</h2>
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
            <h2>Recent repository scans</h2>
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
          <h2>Developer feedback adjusts future ranking.</h2>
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
          <span className="eyebrow">Ranked findings</span>
          <h2>Fix what is reachable first.</h2>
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
  onSubmit: (input: {
    repository: string;
    branch: string;
    failOn: Severity;
    offline: boolean;
    validatePatches: boolean;
  }) => void;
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

  function submit(event: FormEvent) {
    event.preventDefault();
    onSubmit({ repository, branch, failOn, offline, validatePatches });
  }

  if (!open) return null;

  return (
    <div className="dialog-backdrop">
      <div className="scan-dialog" role="dialog" aria-modal="true">
        <header>
          <div>
            <span className="eyebrow">New security run</span>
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

export function SecureScopeApp() {
  const [scan, setScan] = useState<Scan | null>(null);
  const [activeNav, setActiveNav] = useState("Overview");
  const [activeStage, setActiveStage] = useState(4);
  const [selectedFinding, setSelectedFinding] = useState<Finding | null>(null);
  const [dialogOpen, setDialogOpen] = useState(false);
  const [sidebarOpen, setSidebarOpen] = useState(false);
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

  async function launchScan(input: {
    repository: string;
    branch: string;
    failOn: Severity;
    offline: boolean;
    validatePatches: boolean;
  }) {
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

  return (
    <div className={`app-shell ${selectedFinding ? "has-inspector" : ""}`}>
      <Sidebar
        active={activeNav}
        setActive={setActiveNav}
        open={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
        findingCount={openFindings}
      />
      <main className="main">
        <header className="topbar">
          <button
            type="button"
            className="mobile-menu"
            onClick={() => setSidebarOpen(true)}
            aria-label="Open navigation"
          >
            <MenuIcon />
          </button>
          <div className="repo-switcher">
            <span className="repo-icon">
              <BranchIcon />
            </span>
            <div>
              <strong>{displayScan.repository}</strong>
              <span>
                {displayScan.branch} · {displayScan.commit}
              </span>
            </div>
            <ChevronIcon />
          </div>
          <div className="topbar-actions">
            <GoogleLogin />
            <span className="last-scan">
              {scan ? `Last scan ${relativeTime(displayScan.completedAt)}` : "No scans yet"}
            </span>
            {scan && (
              <a
                className="secondary-button export-sarif"
                href={sarifUrl(displayScan.id)}
                target="_blank"
                rel="noreferrer"
              >
                <ReportIcon /> SARIF
              </a>
            )}
            <button
              className="primary-button"
              type="button"
              onClick={() => setDialogOpen(true)}
            >
              <PlayIcon /> Run scan
            </button>
          </div>
        </header>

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

          {activeNav === "Overview" && (
            <>
              <section className="overview-head">
                <div>
                  <span className="eyebrow">Security overview</span>
                  <h1>Context changes the priority.</h1>
                  <p>
                    SecureScope ranks what can reach production, generates the
                    fix, and keeps the evidence attached.
                  </p>
                </div>
                <div className={`verdict verdict-${displayScan.verdict}`}>
                  <span>Merge verdict</span>
                  <strong>{displayScan.verdict}</strong>
                  <small>Threshold: {displayScan.failOn} or above</small>
                </div>
              </section>

              <section className="metrics">
                <article className="posture-metric">
                  <span>Security posture</span>
                  <div className="posture-score">
                    <strong>{displayScan.score}</strong>
                    <small>/100</small>
                  </div>
                  <div className="score-track">
                    <span style={{ width: `${displayScan.score}%` }} />
                  </div>
                  <p>
                    {scan
                      ? "Calculated from current findings"
                      : "Run a scan to calculate posture"}
                  </p>
                </article>
                <article>
                  <span>Open findings</span>
                  <strong>{openFindings}</strong>
                  <div className="severity-stack">
                    <i
                      className="critical"
                      style={{ flex: displayScan.summary.critical }}
                    />
                    <i
                      className="high"
                      style={{ flex: displayScan.summary.high }}
                    />
                    <i
                      className="medium"
                      style={{ flex: displayScan.summary.medium }}
                    />
                    <i
                      className="low"
                      style={{ flex: displayScan.summary.low }}
                    />
                  </div>
                  <p>
                    {displayScan.summary.critical} critical ·{" "}
                    {displayScan.summary.high} high
                  </p>
                </article>
                <article>
                  <span>Reachable now</span>
                  <strong>{displayScan.summary.reachable}</strong>
                  <div className="reach-ring">
                    <span>{reachabilityPercent}%</span>
                  </div>
                  <p>Import and sink evidence confirmed</p>
                </article>
                <article>
                  <span>Fix-ready</span>
                  <strong>{displayScan.summary.fixReady}</strong>
                  <div className="fix-bars">
                    <i />
                    <i />
                    <i />
                    <i />
                    <i className="muted" />
                  </div>
                  <p>Deterministic patch bundles</p>
                </article>
                <article className="trend-card">
                  <div>
                    <span>CI/CD gate</span>
                    <strong>On</strong>
                    <p>GitHub Action self-scan uploads SARIF</p>
                  </div>
                </article>
              </section>

              <StagePipeline
                scan={displayScan}
                activeStage={activeStage}
                onSelect={setActiveStage}
              />

              <FindingsTable
                findings={displayScan.findings}
                selectedId={selectedFinding?.id ?? ""}
                onSelect={setSelectedFinding}
              />
            </>
          )}

          {activeNav === "Findings" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Finding operations</span>
                <h1>Review evidence, remediation, and team decisions.</h1>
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
                <span className="eyebrow">Typed execution</span>
                <h1>Every stage exposes its contract and result.</h1>
              </section>
              <ProjectProfileView scan={displayScan} />
              <StagePipeline
                scan={displayScan}
                activeStage={activeStage}
                onSelect={setActiveStage}
              />
            </>
          )}

          {activeNav === "Reports" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Outputs</span>
                <h1>One scan, reports for humans and automation.</h1>
              </section>
              <ReportsWorkspace scan={displayScan} history={history} />
            </>
          )}

          {activeNav === "Rule pack" && (
            <>
              <section className="workspace-head">
                <span className="eyebrow">Continuous feedback</span>
                <h1>Turn developer decisions into ranking signals.</h1>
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
