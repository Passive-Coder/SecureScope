"use client";

import { FormEvent, useEffect, useMemo, useState } from "react";
import { createScan, getLatestScan, sarifUrl, sendFeedback } from "@/lib/api";
import type {
  FeedbackAction,
  Finding,
  Scan,
  ScanStage,
  Severity,
} from "@/lib/types";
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
  return (
    <section className="pipeline-section">
      <div className="section-heading">
        <div>
          <span className="eyebrow">7-stage pipeline</span>
          <h2>Every finding has a traceable path.</h2>
        </div>
        <button className="text-button" type="button">
          View run log <ChevronIcon />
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
          <strong>{scan.stages[activeStage - 1].name}</strong>
          <p>{scan.stages[activeStage - 1].detail}</p>
        </div>
        <span>{formatDuration(scan.stages[activeStage - 1].durationMs)}</span>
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
}: {
  finding: Finding;
  onClose: () => void;
  onAction: (action: FeedbackAction) => void;
}) {
  const [tab, setTab] = useState<"context" | "patch">("context");
  return (
    <aside className="inspector">
      <header>
        <div>
          <span>{finding.id}</span>
          <SeverityBadge severity={finding.severity} />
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
                    ? "Sandbox validation passed"
                    : "Manual validation required"}
                </strong>
                <span>
                  {finding.remediation.validated
                    ? "Smoke tests and build completed without regression."
                    : "Credential rotation cannot be fully validated in a sandbox."}
                </span>
              </div>
            </div>
          </div>
        )}
      </div>
      <footer>
        <button
          className="secondary-button"
          type="button"
          onClick={() => onAction("suppressed")}
        >
          Suppress
        </button>
        <button
          className="primary-button"
          type="button"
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

  function submit(event: FormEvent) {
    event.preventDefault();
    onSubmit({ repository, branch, failOn });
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
              <div>
                <CheckIcon />
                <span>
                  <strong>Source and manifest scan</strong>
                  Clone a Git URL or inspect an existing local directory.
                </span>
              </div>
              <div>
                <CheckIcon />
                <span>
                  <strong>Evidence-backed findings</strong>
                  Return real file, line, rule, and remediation details.
                </span>
              </div>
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

  useEffect(() => {
    getLatestScan()
      .then((latest) => {
        if (latest) {
          setScan(latest);
          setSelectedFinding(latest.findings[0] ?? null);
        }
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

  async function launchScan(input: {
    repository: string;
    branch: string;
    failOn: Severity;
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
      setSelectedFinding(next.findings[0] ?? null);
      setActiveStage(4);
      setDialogOpen(false);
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

  async function handleFeedback(action: FeedbackAction) {
    if (!selectedFinding || !scan) return;
    const id = selectedFinding.id;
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
    } catch {
      // The local UI keeps the action visible when the optional API is offline.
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
          <section className="overview-head">
            <div>
              <span className="eyebrow">Security overview</span>
              <h1>Context changes the priority.</h1>
              <p>
                SecureScope ranks what can reach production, validates the fix,
                and keeps the evidence attached.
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
                {scan ? "Calculated from current findings" : "Run a scan to calculate posture"}
              </p>
            </article>
            <article>
              <span>Open findings</span>
              <strong>{openFindings}</strong>
              <div className="severity-stack">
                <i className="critical" style={{ flex: displayScan.summary.critical }} />
                <i className="high" style={{ flex: displayScan.summary.high }} />
                <i className="medium" style={{ flex: displayScan.summary.medium }} />
                <i className="low" style={{ flex: displayScan.summary.low }} />
              </div>
              <p>
                {displayScan.summary.critical} critical · {displayScan.summary.high} high
              </p>
            </article>
            <article>
              <span>Reachable now</span>
              <strong>{displayScan.summary.reachable}</strong>
              <div className="reach-ring">
                <span>{reachabilityPercent}%</span>
              </div>
              <p>Call graph confirmed</p>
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
              <p>Sandbox-validated patches</p>
            </article>
            <article className="trend-card">
              <div>
                <span>Evidence set</span>
                <strong>{displayScan.findings.length}</strong>
                <p>Real file and line findings</p>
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
        </div>
      </main>
      {selectedFinding && (
        <FindingInspector
          finding={selectedFinding}
          onClose={() => setSelectedFinding(null)}
          onAction={handleFeedback}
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
