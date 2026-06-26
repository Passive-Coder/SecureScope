"use client";

import { useEffect, useState } from "react";
import { getLatestScan } from "@/lib/api";
import type { Scan } from "@/lib/types";
import { CheckIcon } from "@/components/icons";
import {
  ArrowRightIcon,
  BookIcon,
  BoxIcon,
  DiscordIcon,
  FooterMark,
  GitHubIcon,
  HeroScene,
  LinkedInIcon,
  LogoMark,
  MinusIcon,
  NodeGraphDiagram,
  PixelDivide,
  PlusIcon,
  ScanDiagram,
  ShieldIcon,
  SparkIcon,
  WindowIcon,
  WireGridDiagram,
  XIcon,
} from "@/components/landing-icons";

const navLinks = [
  ["How it works", "#agent", BoxIcon],
  ["Features", "#features", SparkIcon],
  ["Findings", "#catch", WindowIcon],
  ["FAQ", "#faq", BookIcon],
] as const;

const logoCloud = ["Northwind", "Vantatech", "Corelane", "Meridian", "Heliograph", "Quantica"];

const agentPanels = [
  {
    diagram: NodeGraphDiagram,
    title: "Graph index",
    body: "SecureScope builds a graph of files, imports, and call paths across the whole repository.",
  },
  {
    diagram: WireGridDiagram,
    title: "Agent swarm",
    body: "Specialised agents fan out — dependencies, secrets, configuration, and code-level risk.",
  },
  {
    diagram: ScanDiagram,
    title: "Reachability",
    body: "Every finding is ranked by whether your code can actually reach the vulnerable path.",
  },
];

const catches = [
  {
    sev: "crit" as const,
    repo: "payments-api",
    title: "Reachable SQL injection in order filter",
    body: "An unsanitized query parameter flows straight into a raw SQL string on a request path that's actually reachable from the router.",
    file: "src/orders/repository.ts:148",
  },
  {
    sev: "high" as const,
    repo: "auth-service",
    title: "Hardcoded JWT signing secret",
    body: "A signing key committed to source means any leaked snapshot of the repo can forge valid sessions for every user.",
    file: "config/tokens.py:22",
  },
  {
    sev: "med" as const,
    repo: "web-dashboard",
    title: "Vulnerable transitive dependency",
    body: "A prototype-pollution CVE three levels deep — flagged only because the vulnerable function is genuinely imported and called.",
    file: "package-lock.json",
  },
];

const stats = [
  ["7", "context-aware stages"],
  ["12+", "languages & ecosystems"],
  ["SARIF 2.1", "native CI output"],
  ["< 60s", "to first finding"],
];

const testimonials = [
  {
    quote:
      "Reachability scoring cut our triage backlog in half. We finally spend the security hour on bugs that can actually be exploited.",
    name: "Staff Platform Engineer",
    org: "fintech infrastructure",
    initials: "SP",
  },
  {
    quote:
      "Patches arrive already validated against our suite. Reviewing a SecureScope fix feels like reviewing a teammate's PR.",
    name: "Engineering Manager",
    org: "developer tools",
    initials: "EM",
  },
  {
    quote:
      "It learned our suppressions in a week. The noise dropped off and the team stopped ignoring the security checks.",
    name: "Head of AppSec",
    org: "B2B SaaS platform",
    initials: "HA",
  },
];

const faqs = [
  {
    q: "How is this different from a normal dependency scanner?",
    a: "SecureScope runs a seven-stage, context-aware pipeline. Instead of dumping every CVE in your lockfile, it profiles the project, proves reachability, and ranks findings by real exploitability before suggesting a validated fix.",
  },
  {
    q: "Which languages and ecosystems are supported?",
    a: "The rule pack covers 12+ languages and package managers across the most common open-source ecosystems, with import-level reachability analysis for the major ones.",
  },
  {
    q: "Can I self-host it?",
    a: "Yes. SecureScope ships as a Docker image and a GitHub Action, and the backend runs anywhere you can run a container — your cloud, your rules.",
  },
  {
    q: "Does it modify my repository?",
    a: "Never without your say-so. Patches are generated and validated in an isolated copy. You review the diff and decide whether to open a pull request.",
  },
  {
    q: "How does the learning loop work?",
    a: "Every accept, reject, suppress, or snooze becomes a signal. Run a learning cycle and the rule weights retune so future scans reflect your team's decisions.",
  },
];

function FaqItem({ q, a }: { q: string; a: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="lp-faq-item">
      <button type="button" onClick={() => setOpen((v) => !v)} aria-expanded={open}>
        <span>{q}</span>
        {open ? <MinusIcon /> : <PlusIcon />}
      </button>
      {open && <p>{a}</p>}
    </div>
  );
}

function ButtonGroup({ onLaunch, large }: { onLaunch: () => void; large?: boolean }) {
  const size = large ? "lp-btn-lg" : "";
  return (
    <div className="lp-btn-group">
      <button type="button" className={`lp-btn lp-btn-dark ${size}`} onClick={onLaunch}>
        Contact sales
      </button>
      <button type="button" className={`lp-btn lp-btn-green ${size}`} onClick={onLaunch}>
        Start now
      </button>
    </div>
  );
}

function ProductMock({ scan }: { scan: Scan | null }) {
  const repo = scan?.repository?.split("/").slice(-1)[0] ?? "payments-api";
  const finding = scan?.findings?.[0];
  const title = finding?.title ?? "Reachable SQL injection via unsanitized order filter";
  const pkg = finding ? `${finding.package} ${finding.installedVersion}` : "sequelize 6.6.2";
  const loc = finding ? `${finding.file}:${finding.line}` : "src/orders/repository.ts:148";

  return (
    <div className="lp-mock" aria-hidden="true">
      <div className="lp-mock-bar">
        <span className="lp-dot" />
        <span className="lp-dot" />
        <span className="lp-dot" />
        <span className="lp-mock-repo lp-mono">{repo} · pull/482</span>
        <span className="lp-mock-verdict">fail</span>
      </div>
      <div className="lp-mock-body">
        <div className="lp-mock-left">
          <div className="lp-mock-comment">
            <span className="lp-mock-ava">
              <LogoMark />
            </span>
            <div>
              <div className="lp-mock-who">
                securescope <span>· bot reviewed 1 critical issue</span>
              </div>
              <p>
                <strong>{title}</strong>
              </p>
              <div>
                <span className="lp-chip lp-chip-crit">CRITICAL</span>
                <span className="lp-chip">reachable</span>
                <span className="lp-chip">CWE-89</span>
              </div>
            </div>
          </div>
          <pre className="lp-diff">
            <div className="ctx">{loc}</div>
            <div className="del">- db.query(`SELECT * FROM orders WHERE status='${"{filter}"}'`)</div>
            <div className="add">+ db.query("SELECT * FROM orders WHERE status = $1", [filter])</div>
          </pre>
        </div>
        <div className="lp-mock-right">
          <div className="lp-mono" style={{ fontSize: 12, color: "var(--gt-muted)", marginBottom: 12 }}>
            REACHABILITY PATH
          </div>
          {["router.post(/orders)", "OrderController.list()", "OrderRepository.byStatus()", "db.query()"].map(
            (step, i) => (
              <div key={step} style={{ display: "flex", gap: 10, marginBottom: 10, alignItems: "center" }}>
                <span className="lp-mono" style={{ color: "var(--gt-green-deep)", fontSize: 12 }}>
                  {i + 1}
                </span>
                <code className="lp-mono" style={{ fontSize: 12.5 }}>
                  {step}
                </code>
              </div>
            ),
          )}
          <div className="lp-chip lp-chip-green" style={{ marginTop: 10 }}>
            <CheckIcon /> Validated patch ready
          </div>
          <div className="lp-mono" style={{ fontSize: 11.5, color: "var(--gt-muted)", marginTop: 8 }}>
            {pkg}
          </div>
        </div>
      </div>
    </div>
  );
}

export function LandingPage({ onLaunch }: { onLaunch: () => void }) {
  const [scan, setScan] = useState<Scan | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);

  useEffect(() => {
    getLatestScan()
      .then((latest) => latest && setScan(latest))
      .catch(() => {
        /* Marketing page renders with sample data when the API is offline. */
      });
  }, []);

  return (
    <div className="lp">
      {/* Announcement banner */}
      <div className="lp-banner">
        <ShieldIcon />
        <span className="lp-mono">
          Introducing SecureScope Agent — context-aware security review on every pull request.
        </span>
        <a href="#agent" className="lp-banner-x">
          Learn more <ArrowRightIcon />
        </a>
      </div>

      {/* Nav */}
      <header className="lp-nav">
        <div className="lp-nav-inner">
          <button type="button" className="lp-brand" onClick={onLaunch}>
            <span className="lp-brand-mark">
              <LogoMark />
            </span>
            SecureScope
          </button>
          <nav className={`lp-nav-links ${menuOpen ? "is-open" : ""}`}>
            {navLinks.map(([label, href, Icon]) => (
              <a key={label as string} href={href as string} onClick={() => setMenuOpen(false)}>
                <Icon />
                {label as string}
              </a>
            ))}
          </nav>
          <div className="lp-nav-actions">
            <div className="lp-btn-group">
              <button type="button" className="lp-btn lp-btn-dark lp-btn-sm" onClick={onLaunch}>
                Contact sales
              </button>
              <button type="button" className="lp-btn lp-btn-green lp-btn-sm" onClick={onLaunch}>
                Sign up
              </button>
            </div>
            <button
              type="button"
              className="lp-burger"
              aria-label="Toggle menu"
              onClick={() => setMenuOpen((v) => !v)}
            >
              <span />
              <span />
              <span />
            </button>
          </div>
        </div>
      </header>

      {/* Hero */}
      <section className="lp-hero" id="product">
        <div className="lp-hero-inner">
          <div className="lp-hero-art">
            <img
              className="lp-hero-img"
              src="/hero-creature.webp"
              width={460}
              height={560}
              alt=""
              aria-hidden="true"
            />
          </div>
          <h1>The AI Security Reviewer.</h1>
          <p className="lp-hero-sub">
            AI agents that scan dependencies and pull requests with full context of the codebase.
          </p>
          <div className="lp-hero-cta">
            <ButtonGroup onLaunch={onLaunch} large />
          </div>
        </div>
      </section>

      {/* Logo cloud */}
      <section className="lp-logos">
        <div className="lp-logos-inner">


        </div>
      </section>

      {/* Agent / how it works — dark technical section */}
      <section className="lp-agent" id="agent">
        <div className="lp-agent-inner">
          <a className="lp-btn lp-btn-lilac lp-agent-learn" href="#features">
            Learn more <ArrowRightIcon />
          </a>
          <span className="lp-eyebrow lp-eyebrow-lilac">[ AGENT ]</span>
          <h2>How SecureScope reviews every PR</h2>
          <p>
            SecureScope constructs a graph index of your codebase, then uses a swarm of agents to
            catch the security issues humans miss.
          </p>
          <span className="lp-howbadge lp-mono">HOW IT WORKS</span>
        </div>
        <div className="lp-agent-panels">
          {agentPanels.map((panel) => {
            const Diagram = panel.diagram;
            return (
              <article key={panel.title} className="lp-agent-card">
                <div className="lp-agent-diagram">
                  <Diagram />
                </div>
                <h3>{panel.title}</h3>
                <p>{panel.body}</p>
              </article>
            );
          })}
        </div>
      </section>

      {/* Pixel transition: dark -> light */}
      <PixelDivide top="#403a52" bottom="#e7e7e3" className="lp-pixdiv" />

      {/* Personalization / features */}
      <section className="lp-section" id="features">
        <div className="lp-section-head is-center">
          <span className="lp-eyebrow">[ PERSONALIZATION ]</span>
          <h2>Reviews that adapt to your team.</h2>
          <p>From reachability to continuous learning, SecureScope gets smarter about your codebase with every review.</p>
        </div>

        <div className="lp-split">
          <div>
            <h3>Find what&apos;s actually reachable.</h3>
            <p>
              Most scanners drown you in theoretical CVEs. SecureScope traces imports and call paths
              so you fix the vulnerabilities your code can really hit.
            </p>
            <ul>
              <li>
                <CheckIcon /> Import- and sink-level reachability evidence
              </li>
              <li>
                <CheckIcon /> Context risk scoring beyond raw CVSS
              </li>
              <li>
                <CheckIcon /> Secret and misconfiguration detection
              </li>
            </ul>
          </div>
          <div className="lp-split-media">
            <div className="lp-mock-bar">
              <span className="lp-dot" />
              <span className="lp-dot" />
              <span className="lp-dot" />
              <span className="lp-mock-repo lp-mono">reachability.json</span>
            </div>
            <div className="lp-kv">
              {[
                ["Reachability", "0.92", true],
                ["CVSS base", "9.8", false],
                ["Exposure", "0.74", false],
                ["Environment", "prod", false],
                ["Confidence", "high", true],
              ].map(([k, v, hot]) => (
                <div key={k as string} className="lp-kv-row">
                  <span>{k as string}</span>
                  <span className={hot ? "hot" : ""}>{v as string}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="lp-split is-flip">
          <div>
            <h3>It learns from every decision.</h3>
            <p>
              Accept, reject, suppress, or snooze a finding and SecureScope retunes its rule weights —
              so the next review sounds like your reviewers, not a generic scanner.
            </p>
            <ul>
              <li>
                <CheckIcon /> Feedback-driven rule weights
              </li>
              <li>
                <CheckIcon /> Per-repository memory
              </li>
              <li>
                <CheckIcon /> Fewer false positives over time
              </li>
            </ul>
          </div>
          <div className="lp-split-media">
            <div className="lp-mock-bar">
              <span className="lp-dot" />
              <span className="lp-dot" />
              <span className="lp-dot" />
              <span className="lp-mock-repo lp-mono">learned-weights</span>
            </div>
            <div className="lp-kv">
              {[
                ["rule.sql-injection", "1.40x"],
                ["rule.hardcoded-secret", "1.25x"],
                ["rule.weak-crypto", "0.80x"],
                ["rule.verbose-logging", "0.45x"],
              ].map(([k, v]) => (
                <div key={k} className="lp-kv-row">
                  <code>{k}</code>
                  <span className="hot">{v}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </section>

      {/* Catch what matters + product mock */}
      <section className="lp-section" id="catch">
        <div className="lp-section-head is-center">
          <span className="lp-eyebrow">[ FINDINGS ]</span>
          <h2>Real findings, ranked by real risk.</h2>
          <p>A sample of what a single context-aware review surfaces — and what it safely sets aside.</p>
        </div>
        <div className="lp-catch">
          {catches.map((c) => (
            <article key={c.title} className="lp-catch-card">
              <div className="lp-catch-top lp-mono">
                <span className={`lp-sev-tag ${c.sev}`}>
                  {c.sev === "crit" ? "critical" : c.sev === "high" ? "high" : "medium"}
                </span>
                <span>{c.repo}</span>
              </div>
              <strong>{c.title}</strong>
              <p>{c.body}</p>
              <code>{c.file}</code>
            </article>
          ))}
        </div>
        <ProductMock scan={scan} />
        <div className="lp-stats">
          {stats.map(([big, small]) => (
            <div key={small} className="lp-stat">
              <strong>{big}</strong>
              <span className="lp-mono">{small}</span>
            </div>
          ))}
        </div>
      </section>

      {/* Testimonials */}
      <section className="lp-section">
        <div className="lp-section-head is-center">
          <span className="lp-eyebrow">[ FROM THE TEAMS USING IT ]</span>
          <h2>Less noise. More merged fixes.</h2>
        </div>
        <div className="lp-quotes">
          {testimonials.map((t) => (
            <figure key={t.name} className="lp-quote">
              <blockquote>&ldquo;{t.quote}&rdquo;</blockquote>
              <figcaption>
                <span className="lp-quote-ava">{t.initials}</span>
                <div>
                  <strong>{t.name}</strong>
                  <span>{t.org}</span>
                </div>
              </figcaption>
            </figure>
          ))}
        </div>
      </section>

      {/* FAQ */}
      <section className="lp-section" id="faq">
        <div className="lp-section-head is-center">
          <span className="lp-eyebrow">[ FAQ ]</span>
          <h2>Questions, answered.</h2>
        </div>
        <div className="lp-faq">
          {faqs.map((item) => (
            <FaqItem key={item.q} q={item.q} a={item.a} />
          ))}
        </div>
      </section>

      {/* CTA band */}
      <section className="lp-cta">
        <img
          className="lp-cta-art"
          src="/hero-creature.webp"
          width={460}
          height={560}
          alt=""
          aria-hidden="true"
        />
        <h2>Ship secure code. Without the noise.</h2>
        <p>Run your first context-aware scan in under a minute.</p>
        <button type="button" className="lp-btn lp-btn-green lp-btn-lg" onClick={onLaunch}>
          Launch SecureScope <ArrowRightIcon />
        </button>
      </section>

      {/* Pixel transition into footer */}
      <PixelDivide top="#e7e7e3" bottom="#26262f" className="lp-pixdiv lp-pixdiv-footer" />

      {/* Footer */}
      <footer className="lp-footer">
        <div className="lp-footer-inner">
          <div className="lp-footer-brand">
            <button type="button" className="lp-brand" onClick={onLaunch}>
              <span className="lp-brand-mark">
                <FooterMark />
              </span>
              SecureScope
            </button>
            <p>Context-aware open-source security analysis, remediation, and continuous feedback.</p>
            <div className="lp-socials">
              <a href="https://github.com/Passive-Coder/SecureScope" aria-label="GitHub" target="_blank" rel="noreferrer">
                <GitHubIcon />
              </a>
              <a href="#product" aria-label="X">
                <XIcon />
              </a>
              <a href="#product" aria-label="LinkedIn">
                <LinkedInIcon />
              </a>
              <a href="#product" aria-label="Discord">
                <DiscordIcon />
              </a>
            </div>
          </div>
          <div className="lp-footer-cols">
            {[
              ["Product", ["Overview", "Features", "Findings", "Changelog", "Docs"]],
              ["Resources", ["GitHub Action", "SARIF export", "Rule packs", "Self-hosting"]],
              ["Company", ["About", "Blog", "Careers", "Security"]],
              ["Legal", ["Privacy", "Terms", "DPA"]],
            ].map(([title, items]) => (
              <div key={title as string} className="lp-footer-col">
                <span>{title as string}</span>
                {(items as string[]).map((i) => (
                  <a key={i} href="#product">
                    {i}
                  </a>
                ))}
              </div>
            ))}
          </div>
        </div>
        <div className="lp-footer-bottom lp-mono">
          <span>© 2026 SecureScope. All rights reserved.</span>
          <span>Built with a context-aware pipeline.</span>
        </div>
      </footer>
    </div>
  );
}
