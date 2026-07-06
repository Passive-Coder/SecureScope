# SecureScope

A full-spectrum security scanner combining **SAST + SCA + DAST** in an
8-stage workflow for context-aware analysis of open-source dependencies — no
loose ends. SecureScope clones a repository, builds a typed graph of its code,
configs, secrets, and dependencies, cross-references known CVEs, optionally
**builds and probes the running application** for runtime vulnerabilities, ranks
findings by **reachability** (not just CVSS), generates remediation, and ships
as a CI/CD gate that **learns** from developer feedback.

> Vimalaadhityan (Lead) · Sree Raj Muthaiya · Adhyan Jain — VIT Vellore

## The eight stages

| # | Stage | What it does | Key tech |
| --- | --- | --- | --- |
| 01 | **Ingestion** | Clone/profile the repo, build a file inventory | Git, FastAPI, Typer, Pydantic, `.securescopeignore` |
| 02 | **Extraction** | Parse imports/ASTs, dependency graph, secrets, configs | `ast`, regex + **Shannon entropy**, **PURL** |
| 03 | **Analysis** | CVE lookup + YAML rule engine + taint heuristics | **OSV.dev `/querybatch`**, **CVSS v3.1 calc**, YAML rule pack |
| 04 | **DAST** _(opt-in)_ | Build & run the app in Docker, probe with Nuclei | **Docker**, **Nuclei**, isolated network, sandboxed containers |
| 05 | **Correlation** | Dedupe, reachability, contextual scoring, suppress | import reachability, `suppress.yml` |
| 06 | **Remediation** | Version-aware fix hints + diffs per finding | upgrade/patch templates |
| 07 | **Reporting** | SARIF, REST, GraphQL, dashboard | **SARIF 2.1.0**, FastAPI, **Strawberry GraphQL**, Next.js |
| 08 | **CI/CD + Feedback** | Merge gate + learning loop | **GitHub Action**, GitLab, Jenkins, feedback → rule pack |

## Architecture

```
Next.js dashboard ──HTTP──▶ FastAPI (REST) ──▶ 8-stage pipeline
                                                  │
        securescope CLI ─────────────────────────┤  (same engine)
                                                  │
        GitHub Action (Docker) ───────────────────┘  → SARIF → Code Scanning
```

- **Backend** (`backend/app`): the pipeline, REST API, GraphQL, SARIF emitter,
  OSV client, CVSS calculator, YAML rule engine, DAST engine, and the
  `securescope` CLI.
- **DAST engine** (`backend/app/dast`): Docker sandbox orchestrator, Nuclei
  scanner adapter, and finding converter.
- **Frontend** (`app`, `components`, `lib`): the operator dashboard.

## Quick start

```bash
# 1. Dependencies
npm install
python3.12 -m pip install --target backend/.vendor -r backend/requirements.txt

# 2. Run the API and the dashboard (two terminals)
npm run api      # http://localhost:8000  (/docs)
npm run dev      # http://localhost:3000

# Or the whole stack in Docker:
docker compose up --build
```

## CLI

```bash
pip install ./backend                       # installs `securescope`
securescope scan .                          # scan the current repo
securescope scan owner/repo --fail-on high  # scan a GitHub repo
securescope scan . --format sarif -o out.sarif
securescope rulepack                        # show the loaded rule pack
securescope serve                           # run the API
```

Exit codes: `0` gate passed, `1` gate failed, `2` scan error.

## Use as a GitHub Action

SecureScope can be integrated into your GitHub Actions CI/CD pipeline to scan every Pull Request automatically.

### 1. Create Workflow File

Add a workflow file at `.github/workflows/securescope.yml` in your target repository. Because DAST builds and runs your application inside isolated containers, it requires a Docker daemon. GitHub-hosted `ubuntu-latest` runners have Docker pre-installed.

```yaml
name: SecureScope Security Scan

on:
  push:
    branches: [ main ]
  pull_request:
    branches: [ main ]

permissions:
  contents: read
  security-events: write # Required to upload SARIF to GitHub Code Scanning

jobs:
  scan:
    name: SecureScope Scan
    runs-on: ubuntu-latest # Has Docker pre-installed
    steps:
      - name: Checkout Code
        uses: actions/checkout@v4

      - name: Run SecureScope Action
        id: securescope
        uses: Passive-Coder/SecureScope@v1
        continue-on-error: true # Ensures SARIF uploads even if the gate fails
        with:
          repository: "."
          fail-on: high
          sarif-file: securescope.sarif

      - name: Upload SARIF to Code Scanning
        if: always() && hashFiles('securescope.sarif') != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: securescope.sarif
          category: securescope

      - name: Enforce Gate
        if: steps.securescope.outcome == 'failure'
        run: |
          echo "::error::SecureScope gate failed due to high or critical findings."
          exit 1
```

This repository dogfoods its own action in
[`.github/workflows/securescope.yml`](.github/workflows/securescope.yml).

## Configuration

`securescope.yml` (gate + scan options) and `.securescope/suppress.yml`
(suppressions) at the repo root, plus `.securescopeignore` for inventory
exclusions. See the files in this repo for working examples.

## OSV.dev

Stage 03 queries the live [OSV.dev](https://osv.dev) database for real CVEs and
derives severity from each advisory's CVSS vector using the bundled v3.1
calculator. Set `SECURESCOPE_OFFLINE=1` (or `--offline`) to use only the bundled
rule pack — CI runs offline for determinism.

## DAST (Dynamic Application Security Testing)

Stage 04 can optionally build your application from its Dockerfile and probe it
at runtime with [Nuclei](https://github.com/projectdiscovery/nuclei) to find
vulnerabilities that static analysis cannot detect: XSS, SQLi, SSRF, missing
security headers, CORS misconfigurations, and more.

DAST is **opt-in** — add a `dast:` block to `securescope.yml`:

```yaml
dast:
  enabled: true
  dockerfile: Dockerfile
  target_port: 8080
  healthcheck:
    path: /health
    expected_status: 200
```

**Sandbox guarantees** — the target app runs inside an isolated Docker network
with no internet egress, strict memory/CPU limits, a read-only filesystem, and
all Linux capabilities dropped.  Everything is torn down after the scan.

For Firecracker, run the microVM on a Linux/KVM host. To use a remote AWS host
instead of the local machine, set `SECURESCOPE_FIRECRACKER_REMOTE_HOST`, for
example `ec2-user@13.60.31.7`. The remote host must expose `/dev/kvm` and have
`firecracker` on `PATH`; non-metal EC2 instances usually fail this preflight.

## Verify

```bash
npm run lint                       # tsc --noEmit
npm run build                      # next build
PYTHONPATH=backend npm run test:api # pytest (or: pytest backend/tests)
```

## Deployment

Docker, single-binary CLI, Helm chart, and Vercel + Railway — see
[`deploy/README.md`](deploy/README.md).
