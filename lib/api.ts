import type { FeedbackAction, Scan, Severity } from "@/lib/types";

const API_BASE =
  process.env.NEXT_PUBLIC_API_URL?.replace(/\/$/, "") ??
  "http://localhost:8000";

async function readError(response: Response, fallback: string) {
  try {
    const payload = (await response.json()) as { detail?: string };
    return payload.detail ?? fallback;
  } catch {
    return fallback;
  }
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
}): Promise<Scan> {
  const response = await fetch(`${API_BASE}/v1/scans`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      repository: input.repository,
      branch: input.branch,
      fail_on: input.failOn,
    }),
    signal: AbortSignal.timeout(120_000),
  });
  if (!response.ok) {
    throw new Error(await readError(response, "Scan could not be started."));
  }
  return (await response.json()) as Scan;
}

export function sarifUrl(scanId: string): string {
  return `${API_BASE}/v1/scans/${scanId}/sarif`;
}

export async function sendFeedback(
  findingId: string,
  action: FeedbackAction,
): Promise<void> {
  const response = await fetch(`${API_BASE}/v1/findings/${findingId}/action`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ action }),
  });
  if (!response.ok) throw new Error("Feedback could not be saved.");
}
