# Deploying SecureScope

SecureScope ships in four shapes, matching the deck's deployment row:
Docker, a single-binary CLI, a Helm chart, and SaaS (Vercel + Railway).

## 1. Docker (dev deployment)

The fastest way to run the whole stack locally:

```bash
docker compose up --build
```

| Service | URL |
| --- | --- |
| Dashboard | http://localhost:3000 |
| API (REST) | http://localhost:8000 |
| API docs | http://localhost:8000/docs |
| GraphQL | http://localhost:8000/graphql |

The compose file also starts Redis (OSV cache) and PostgreSQL (advisory cache /
future persistence). Both are optional — the API runs without them.

## 2. Single-binary CLI

```bash
pip install ./backend          # installs the `securescope` command
securescope scan .             # scan the current repo
securescope scan owner/repo --fail-on high --format sarif --output out.sarif
securescope serve --port 8000  # run the API
```

## 3. Helm (Kubernetes)

```bash
helm upgrade --install securescope deploy/helm/securescope \
  --set web.apiUrl=https://securescope.example.com/api \
  --set ingress.enabled=true \
  --set ingress.host=securescope.example.com
```

Render the manifests without applying them:

```bash
helm template securescope deploy/helm/securescope
```

## 4. SaaS (Vercel + Railway)

- **Frontend → Vercel.** `vercel.json` configures the Next.js build. Import the
  repo in Vercel (Git-connected, so each push gets a preview deployment) and set
  the `NEXT_PUBLIC_API_URL` environment variable to your API URL.
- **Backend → Railway.** `railway.json` builds `backend/Dockerfile` and runs
  the API with a `/health` healthcheck. Add Redis/Postgres plugins and set
  `REDIS_URL` / `DATABASE_URL`.

## Container images

CI publishes images to GHCR on tagged releases (see
`.github/workflows/release.yml`):

- `ghcr.io/passive-coder/securescope-api`
- `ghcr.io/passive-coder/securescope-web`
- `ghcr.io/passive-coder/securescope-action`
