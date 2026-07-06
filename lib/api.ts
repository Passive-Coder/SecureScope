import type {
  FeedbackAction,
  RulePackInfo,
  Scan,
  Severity,
} from "@/lib/types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ??
  (process.env.NODE_ENV === "production" ? "/api" : "http://127.0.0.1:8000");
const SCAN_TIMEOUT_MS = 1_800_000;

async function readError(response: Response, fallback: string) {
  try {
    const payload = (await response.json()) as { detail?: string };
    return payload.detail ?? fallback;
  } catch {
    return fallback;
  }
}

function scanFetchError(error: unknown): string {
  if (error instanceof DOMException && error.name === "TimeoutError") {
    return "Scan timed out after 30 minutes. The sandbox may still be running on the API host.";
  }
  if (error instanceof TypeError && error.message === "Failed to fetch") {
    return `SecureScope API is not reachable at ${API_BASE}. Start it with npm run api.`;
  }
  return error instanceof Error ? error.message : "Scan could not be started.";
}

export async function getLatestScan(): Promise<Scan | null> {
  const response = await fetch(`${API_BASE}/v1/scans/latest`, {
    cache: "no-store",
    signal: AbortSignal.timeout(10_000),
  });
  if (response.status === 404) return null;
  if (!response.ok) {
    throw new Error(await readError(response, `API returned ${response.status}`));
  }
  return (await response.json()) as Scan;
}

export async function createScan(input: {
  repository: string;
  branch: string;
  failOn: Severity;
  offline?: boolean;
  validatePatches?: boolean;
  sandbox?: boolean;
  sandboxEngine?: "docker" | "firecracker";
  attackInjection?: boolean;
  attacks?: string[];
  rulesYaml?: string | null;
  configYaml?: string | null;
}): Promise<Scan> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE}/v1/scans`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        repository: input.repository,
        branch: input.branch,
        fail_on: input.failOn,
        offline: input.offline ?? false,
        validate_patches: input.validatePatches ?? false,
        sandbox: input.sandbox ?? false,
        sandbox_engine: input.sandboxEngine ?? "docker",
        attack_injection: input.attackInjection ?? false,
        attacks: input.attacks ?? [],
        rules_yaml: input.rulesYaml ?? null,
        config_yaml: input.configYaml ?? null,
      }),
      signal: AbortSignal.timeout(SCAN_TIMEOUT_MS),
    });
  } catch (error) {
    throw new Error(scanFetchError(error));
  }
  if (!response.ok) {
    throw new Error(await readError(response, "Scan could not be started."));
  }
  return (await response.json()) as Scan;
}

export function sarifUrl(scanId: string): string {
  return `${API_BASE}/v1/scans/${scanId}/sarif`;
}

export function reportUrl(
  scanId: string,
  format: "json" | "sarif" | "csv",
): string {
  return `${API_BASE}/v1/scans/${scanId}/report?format=${format}`;
}

export async function listScans(): Promise<Scan[]> {
  const response = await fetch(`${API_BASE}/v1/scans?limit=30`, {
    cache: "no-store",
  });
  if (!response.ok) throw new Error("Scan history could not be loaded.");
  return (await response.json()) as Scan[];
}

export async function getRulePack(): Promise<RulePackInfo> {
  const response = await fetch(`${API_BASE}/v1/rule-pack`, {
    cache: "no-store",
  });
  if (!response.ok) throw new Error("Rule pack could not be loaded.");
  return (await response.json()) as RulePackInfo;
}

export async function runLearning(): Promise<RulePackInfo> {
  const response = await fetch(`${API_BASE}/v1/learning/run`, {
    method: "POST",
  });
  if (!response.ok) throw new Error("Learning run could not be started.");
  await response.json();
  return getRulePack();
}

export async function sendFeedback(
  findingId: string,
  action: FeedbackAction,
  reason?: string,
): Promise<void> {
  const response = await fetch(`${API_BASE}/v1/findings/${findingId}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action, reason, actor: "dashboard" }),
  });
  if (!response.ok) throw new Error("Feedback could not be saved.");
}
