"""Attack-injection harness — the offensive core of the DAST stage.

Unlike the Nuclei sidecar (which runs as a container against the internal
Docker network), this harness is a **sandbox-agnostic, in-process** set of
active probes.  It is given a reachable ``base_url`` — the IP:port of the
booted Firecracker microVM's tap interface, or any HTTP endpoint — and it
injects a battery of adversarial requests to confirm classes of runtime
vulnerabilities.

Design goals
------------
* **No third-party dependencies.**  Uses only the standard library
  (``urllib``) so it stays inside SecureScope's vendored-deps convention and
  runs offline in CI against a local mock server.
* **Bounded & polite by default.**  Every probe caps request counts and
  honours a global timeout.  The DoS/flood probe is the only one that issues
  concurrent load, and it is rate-capped and short.
* **Confirmation over speculation.**  A probe only emits an
  :class:`AttackResult` when the response carries a concrete signal (an SQL
  error banner, a reflected marker, ``root:...:0:0:`` from ``/etc/passwd``,
  etc.).  Heuristic-only signals are marked ``confidence != "high"``.

Each probe is a generator yielding :class:`AttackResult`.  The
:func:`run_attacks` orchestrator selects probes, streams progress through an
optional ``log_sink``, and returns the confirmed results plus a run log.
"""

from __future__ import annotations

import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator

logger = logging.getLogger("securescope.dast.attacks")

# A unique, greppable marker injected into payloads so reflections are
# unambiguous (avoids false positives from the app echoing generic input).
MARKER = "ScScOpE7"

_USER_AGENT = "SecureScope-DAST/1.0 (+attack-injection)"
_BODY_CAP = 20_000  # bytes of response body we retain for signal matching

# Parameter names to fuzz when an endpoint exposes none of its own.
_COMMON_PARAMS = ("q", "query", "search", "id", "name", "file", "path", "url", "page")

# Sensitive paths probed for missing authentication / broken access control.
_SENSITIVE_PATHS = (
    "/admin", "/admin/", "/api/admin", "/administrator", "/manage",
    "/accounts", "/account", "/users", "/api/users", "/transactions",
    "/transfer", "/payments", "/internal", "/debug", "/config", "/.env",
    "/actuator", "/actuator/env", "/actuator/health", "/metrics",
    "/server-status", "/.git/config", "/backup", "/dashboard",
)

# Payment-like endpoints probed for non-idempotent money movement.
_PAYMENT_PATHS = (
    "/pay", "/payment", "/payments", "/transfer", "/transfers",
    "/api/pay", "/api/payment", "/api/transfer", "/checkout", "/charge",
)


# --------------------------------------------------------------------------- #
# HTTP client
# --------------------------------------------------------------------------- #
@dataclass
class HttpResponse:
    """A single HTTP response (or transport error) captured by the client."""

    status: int
    headers: dict[str, str]
    body: str
    elapsed_ms: float
    url: str
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and 0 < self.status < 600


class HttpClient:
    """Minimal, redirect-capped HTTP client over :mod:`urllib`.

    All transport failures (DNS, refused, reset, timeout) are captured as an
    :class:`HttpResponse` with ``status == 0`` and ``error`` set, so probes
    never raise on a dead endpoint.
    """

    def __init__(self, *, timeout: float = 8.0, max_redirects: int = 3) -> None:
        self.timeout = timeout
        # An opener that does NOT auto-follow redirects lets probes observe
        # 3xx responses (relevant for open-redirect / auth flows).
        self._opener = urllib.request.build_opener(_NoRedirect())

    def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, str] | None = None,
        data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpResponse:
        if params:
            sep = "&" if urllib.parse.urlparse(url).query else "?"
            url = f"{url}{sep}{urllib.parse.urlencode(params)}"

        req_headers = {"User-Agent": _USER_AGENT, "Accept": "*/*"}
        if headers:
            req_headers.update(headers)

        req = urllib.request.Request(url, data=data, headers=req_headers, method=method.upper())
        start = time.perf_counter()
        try:
            with self._opener.open(req, timeout=self.timeout) as resp:
                body = resp.read(_BODY_CAP)
                return HttpResponse(
                    status=resp.status,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    body=body.decode("utf-8", "replace"),
                    elapsed_ms=(time.perf_counter() - start) * 1000,
                    url=url,
                )
        except urllib.error.HTTPError as exc:  # 4xx / 5xx carry a body too
            body = b""
            try:
                body = exc.read(_BODY_CAP)
            except Exception:  # pragma: no cover - defensive
                pass
            return HttpResponse(
                status=exc.code,
                headers={k.lower(): v for k, v in (exc.headers or {}).items()},
                body=body.decode("utf-8", "replace"),
                elapsed_ms=(time.perf_counter() - start) * 1000,
                url=url,
            )
        except Exception as exc:  # transport-level failure
            return HttpResponse(
                status=0,
                headers={},
                body="",
                elapsed_ms=(time.perf_counter() - start) * 1000,
                url=url,
                error=str(exc),
            )


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirect handler that surfaces the 3xx instead of following it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None


# --------------------------------------------------------------------------- #
# Result model
# --------------------------------------------------------------------------- #
@dataclass
class AttackResult:
    """A confirmed (or strongly-suspected) runtime vulnerability."""

    attack_id: str           # stable id of the probe, e.g. "sql_injection"
    name: str                # human-readable title
    category: str            # grouping, e.g. "injection", "dos", "auth"
    severity: str            # critical | high | medium | low
    cwe: str                 # e.g. "CWE-89"
    endpoint: str            # the URL the vulnerability was confirmed at
    method: str              # HTTP method used
    payload: str             # the injected payload / request shape
    evidence: str            # the concrete signal proving the finding
    description: str
    confidence: str = "high"  # high | medium | low
    references: tuple[str, ...] = ()


@dataclass
class Endpoint:
    """A crawlable/injectable HTTP entry point."""

    url: str
    method: str = "GET"
    params: tuple[str, ...] = ()


# --------------------------------------------------------------------------- #
# Endpoint discovery
# --------------------------------------------------------------------------- #
_HREF_RE = re.compile(r"""(?:href|src|action)\s*=\s*["']([^"'#>]+)["']""", re.I)
_PARAM_RE = re.compile(r"""[?&]([A-Za-z0-9_\-]{1,40})=""")
_INPUT_NAME_RE = re.compile(r"""<input[^>]*\bname\s*=\s*["']([^"']+)["']""", re.I)


def discover_endpoints(
    client: HttpClient,
    base_url: str,
    *,
    seeds: Iterable[str] = (),
    max_endpoints: int = 40,
) -> list[Endpoint]:
    """Best-effort same-origin crawl to seed the injection probes.

    Parses anchors/forms/query-strings from the landing page.  Always
    includes the base URL and any caller-provided seed paths so a headless
    JSON API (no HTML to crawl) is still probed.
    """
    base = base_url.rstrip("/")
    origin = urllib.parse.urlparse(base)
    found: dict[str, Endpoint] = {base + "/": Endpoint(base + "/", "GET")}

    def _add(url: str, params: Iterable[str]) -> None:
        # Store the query-less path so probes inject a single controlled value
        # instead of appending a duplicate parameter behind the sample one.
        parts = urllib.parse.urlparse(url)
        clean = urllib.parse.urlunparse((parts.scheme, parts.netloc, parts.path, "", "", ""))
        existing = found.get(clean)
        merged = tuple(sorted(set(existing.params if existing else ()) | set(params)))
        found[clean] = Endpoint(clean, "GET", merged)

    for seed in seeds:
        u = seed if seed.startswith("http") else base + "/" + seed.lstrip("/")
        _add(u, urllib.parse.parse_qs(urllib.parse.urlparse(u).query).keys())

    resp = client.request("GET", base + "/")
    if resp.ok and "html" in resp.headers.get("content-type", ""):
        for raw in _HREF_RE.findall(resp.body):
            joined = urllib.parse.urljoin(base + "/", raw)
            p = urllib.parse.urlparse(joined)
            if p.netloc and p.netloc != origin.netloc:
                continue  # stay same-origin
            _add(joined, _PARAM_RE.findall(joined))
            if len(found) >= max_endpoints:
                break
        # Form input names become injectable params on the base URL.
        input_names = _INPUT_NAME_RE.findall(resp.body)
        if input_names:
            _add(base + "/", input_names)

    return list(found.values())[:max_endpoints]


# --------------------------------------------------------------------------- #
# Signal libraries
# --------------------------------------------------------------------------- #
_SQL_ERROR_SIGNS = (
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark after the character string",
    "quoted string not properly terminated",
    "pg::syntaxerror",
    "psycopg2.errors",
    "sqlite3.operationalerror",
    "sqlstate[",
    "ora-01756",
    "ora-00933",
    "org.hibernate.queryexception",
    "com.mysql.jdbc",
    "native client error",
)

_STACK_TRACE_SIGNS = (
    "traceback (most recent call last)",
    "at org.springframework",
    "at java.base/",
    "werkzeug.exceptions",
    "django.core.exceptions",
    "nodejs.org",
    "    at object.<anonymous>",
    "goroutine ",
)

# Card number (13-19 digits, optionally grouped) — validated with Luhn below.
_PAN_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_AWS_KEY_RE = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b")

_SECURITY_HEADERS = {
    "strict-transport-security": ("CWE-319", "HSTS not set — traffic can be downgraded to cleartext."),
    "content-security-policy": ("CWE-1021", "No CSP — page is exposed to injection / clickjacking."),
    "x-content-type-options": ("CWE-16", "MIME sniffing not disabled (missing nosniff)."),
    "x-frame-options": ("CWE-1021", "No framing protection — clickjacking possible."),
}


def _luhn_ok(digits: str) -> bool:
    nums = [int(c) for c in digits if c.isdigit()]
    if not 13 <= len(nums) <= 19:
        return False
    total, alt = 0, False
    for d in reversed(nums):
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


# --------------------------------------------------------------------------- #
# Individual probes
# --------------------------------------------------------------------------- #
def probe_dos_flood(
    client: HttpClient,
    base_url: str,
    endpoints: list[Endpoint],
    *,
    requests: int = 60,
    concurrency: int = 12,
) -> Iterator[AttackResult]:
    """Simulate a short traffic flood and check for rate-limiting / resilience.

    This is the "fake DDoS" injection.  It fires ``requests`` requests at
    ``concurrency`` in parallel and inspects the outcome:

    * If the app **never** responds with 429 or emits any rate-limit header,
      it has no request throttling — a DoS-amplification risk (medium).
    * If a meaningful fraction of requests fail with 5xx / connection errors
      under this modest load, the service degrades under load (high).
    """
    target = base_url.rstrip("/") + "/"
    # Baseline latency from a single quiet request.
    baseline = client.request("GET", target)
    baseline_ms = baseline.elapsed_ms if baseline.ok else 0.0

    statuses: list[int] = []
    errors = 0
    saw_rate_limit = False

    def _hit(_: int) -> HttpResponse:
        return client.request("GET", target)

    with ThreadPoolExecutor(max_workers=concurrency) as pool:
        futures = [pool.submit(_hit, i) for i in range(requests)]
        for fut in as_completed(futures):
            r = fut.result()
            statuses.append(r.status)
            if r.status == 429 or "retry-after" in r.headers or "x-ratelimit-limit" in r.headers:
                saw_rate_limit = True
            if r.status == 0 or r.status >= 500:
                errors += 1

    total = len(statuses) or 1
    error_ratio = errors / total

    if error_ratio >= 0.20:
        yield AttackResult(
            attack_id="dos_flood",
            name="Service degrades under load (DoS resilience)",
            category="dos",
            severity="high",
            cwe="CWE-400",
            endpoint=target,
            method="GET",
            payload=f"{requests} requests @ concurrency {concurrency}",
            evidence=(
                f"{errors}/{total} requests failed (5xx/connection) under a short "
                f"burst; baseline latency {baseline_ms:.0f}ms. Uncontrolled resource "
                f"consumption / no load shedding."
            ),
            description=(
                "Under a modest concurrent burst the application returned server "
                "errors or dropped connections, indicating it cannot shed load. "
                "An attacker can exhaust resources and deny service to legitimate "
                "users."
            ),
            references=("https://cwe.mitre.org/data/definitions/400.html",),
        )
    elif not saw_rate_limit:
        yield AttackResult(
            attack_id="dos_flood",
            name="No request rate limiting (DoS amplification)",
            category="dos",
            severity="medium",
            cwe="CWE-770",
            endpoint=target,
            method="GET",
            payload=f"{requests} requests @ concurrency {concurrency}",
            evidence=(
                f"All {total} burst requests were accepted with no 429 and no "
                f"rate-limit headers. The endpoint applies no throttling."
            ),
            description=(
                "The endpoint served a rapid burst of requests without any rate "
                "limiting (no HTTP 429, no Retry-After / X-RateLimit headers). "
                "Absent throttling, the service is vulnerable to volumetric abuse, "
                "credential stuffing and DoS amplification."
            ),
            confidence="medium",
            references=("https://cwe.mitre.org/data/definitions/770.html",),
        )


def _inject_params(endpoint: Endpoint) -> tuple[str, ...]:
    return endpoint.params or _COMMON_PARAMS


def probe_sql_injection(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    payloads = ("'", "' OR '1'='1", "1');--", "\" OR \"\"=\"")
    for ep in endpoints:
        for param in _inject_params(ep):
            for payload in payloads:
                r = client.request(ep.method, ep.url, params={param: payload})
                low = r.body.lower()
                hit = next((s for s in _SQL_ERROR_SIGNS if s in low), None)
                if hit:
                    yield AttackResult(
                        attack_id="sql_injection",
                        name="SQL injection",
                        category="injection",
                        severity="critical",
                        cwe="CWE-89",
                        endpoint=ep.url,
                        method=ep.method,
                        payload=f"{param}={payload}",
                        evidence=f"Database error surfaced in response: '{hit}'",
                        description=(
                            "Injecting SQL metacharacters into the "
                            f"'{param}' parameter produced a database error, "
                            "confirming the input is concatenated into a query. "
                            "This allows data exfiltration, auth bypass and, on "
                            "banking ledgers, silent balance tampering."
                        ),
                        references=("https://cwe.mitre.org/data/definitions/89.html",),
                    )
                    break  # one confirmation per param is enough


def probe_command_injection(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    token = f"echo{MARKER}"
    payloads = (f"; echo {MARKER}", f"| echo {MARKER}", f"$(echo {MARKER})", f"`echo {MARKER}`")
    for ep in endpoints:
        for param in _inject_params(ep):
            for payload in payloads:
                r = client.request(ep.method, ep.url, params={param: payload})
                # The marker echoed back (without the literal 'echo') means the
                # shell executed our command.
                if MARKER in r.body and token not in r.body.replace(" ", ""):
                    yield AttackResult(
                        attack_id="command_injection",
                        name="OS command injection",
                        category="injection",
                        severity="critical",
                        cwe="CWE-78",
                        endpoint=ep.url,
                        method=ep.method,
                        payload=f"{param}={payload}",
                        evidence=f"Injected shell command output ('{MARKER}') reflected in response.",
                        description=(
                            f"The '{param}' parameter is passed to a shell; an "
                            "injected `echo` executed and its output returned. "
                            "This grants arbitrary code execution on the host."
                        ),
                        references=("https://cwe.mitre.org/data/definitions/78.html",),
                    )
                    break


def probe_path_traversal(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    payloads = (
        "../../../../../../etc/passwd",
        "..%2f..%2f..%2f..%2fetc%2fpasswd",
        "....//....//....//etc/passwd",
    )
    passwd_re = re.compile(r"root:.*:0:0:")
    for ep in endpoints:
        for param in _inject_params(ep):
            for payload in payloads:
                r = client.request(ep.method, ep.url, params={param: payload})
                if passwd_re.search(r.body):
                    yield AttackResult(
                        attack_id="path_traversal",
                        name="Path traversal / local file inclusion",
                        category="injection",
                        severity="high",
                        cwe="CWE-22",
                        endpoint=ep.url,
                        method=ep.method,
                        payload=f"{param}={payload}",
                        evidence="Response contained /etc/passwd contents (root:...:0:0:).",
                        description=(
                            f"The '{param}' parameter resolves attacker-controlled "
                            "paths, allowing arbitrary files to be read from the "
                            "server (here, /etc/passwd)."
                        ),
                        references=("https://cwe.mitre.org/data/definitions/22.html",),
                    )
                    break


def probe_reflected_xss(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    payload = f"<svg/onload=alert('{MARKER}')>"
    for ep in endpoints:
        for param in _inject_params(ep):
            r = client.request(ep.method, ep.url, params={param: payload})
            # Reflected verbatim (unescaped) into an HTML response.
            if payload in r.body and "html" in r.headers.get("content-type", ""):
                yield AttackResult(
                    attack_id="reflected_xss",
                    name="Reflected cross-site scripting",
                    category="injection",
                    severity="medium",
                    cwe="CWE-79",
                    endpoint=ep.url,
                    method=ep.method,
                    payload=f"{param}={payload}",
                    evidence="Script payload reflected unescaped in an HTML response.",
                    description=(
                        f"The '{param}' parameter is echoed into the HTML response "
                        "without output encoding, letting an attacker run script in "
                        "a victim's session."
                    ),
                    references=("https://cwe.mitre.org/data/definitions/79.html",),
                )
                break


def probe_ssrf(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    metadata = "http://169.254.169.254/latest/meta-data/"
    ssrf_params = {"url", "uri", "target", "dest", "redirect", "callback", "webhook", "next", "image", "fetch"}
    signs = ("ami-id", "instance-id", "meta-data", "iam/security-credentials")
    for ep in endpoints:
        candidate = [p for p in _inject_params(ep) if p.lower() in ssrf_params]
        for param in candidate:
            r = client.request(ep.method, ep.url, params={param: metadata})
            low = r.body.lower()
            if any(s in low for s in signs):
                yield AttackResult(
                    attack_id="ssrf",
                    name="Server-side request forgery",
                    category="ssrf",
                    severity="high",
                    cwe="CWE-918",
                    endpoint=ep.url,
                    method=ep.method,
                    payload=f"{param}={metadata}",
                    evidence="Cloud metadata service contents returned via the parameter.",
                    description=(
                        f"The '{param}' parameter causes the server to fetch an "
                        "attacker-supplied URL; the cloud metadata endpoint was "
                        "reachable, exposing credentials and internal services."
                    ),
                    confidence="medium",
                    references=("https://cwe.mitre.org/data/definitions/918.html",),
                )
                break


def probe_auth_bypass(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    """Forced browsing to sensitive paths with no credentials."""
    base = base_url.rstrip("/")
    for path in _SENSITIVE_PATHS:
        url = base + path
        r = client.request("GET", url)
        # 200 with a non-trivial body and no auth challenge = exposed.
        if r.status == 200 and len(r.body.strip()) > 40 and "login" not in r.body.lower()[:400]:
            yield AttackResult(
                attack_id="auth_bypass",
                name="Missing authentication on sensitive endpoint",
                category="auth",
                severity="high",
                cwe="CWE-306",
                endpoint=url,
                method="GET",
                payload="unauthenticated GET",
                evidence=f"HTTP 200 with {len(r.body)} bytes and no auth challenge.",
                description=(
                    f"The sensitive path '{path}' served content to an "
                    "unauthenticated request. Enforce authentication and "
                    "least-privilege access control (segregation of duties) "
                    "before exposing administrative or account data."
                ),
                confidence="medium",
                references=("https://cwe.mitre.org/data/definitions/306.html",),
            )


def probe_security_headers(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    r = client.request("GET", base_url.rstrip("/") + "/")
    if not r.ok:
        return
    for header, (cwe, desc) in _SECURITY_HEADERS.items():
        if header not in r.headers:
            yield AttackResult(
                attack_id="security_headers",
                name=f"Missing security header: {header}",
                category="hardening",
                severity="low",
                cwe=cwe,
                endpoint=r.url,
                method="GET",
                payload="header inspection",
                evidence=f"Response is missing the '{header}' header.",
                description=desc,
                confidence="high",
                references=("https://owasp.org/www-project-secure-headers/",),
            )


def probe_sensitive_data(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    """Detect leaked secrets, card numbers and verbose stack traces."""
    base = base_url.rstrip("/")
    # Trigger an error to surface stack traces.
    probes = [base + "/", base + "/'\";error", base + "/%00", base + "/nonexistent-" + MARKER]
    seen_signals: set[str] = set()
    for url in probes:
        r = client.request("GET", url)
        if not r.body:
            continue
        low = r.body.lower()

        trace = next((s for s in _STACK_TRACE_SIGNS if s in low), None)
        if trace and "stacktrace" not in seen_signals:
            seen_signals.add("stacktrace")
            yield AttackResult(
                attack_id="sensitive_data",
                name="Verbose error / stack trace exposure",
                category="disclosure",
                severity="medium",
                cwe="CWE-209",
                endpoint=url,
                method="GET",
                payload="malformed request",
                evidence=f"Stack-trace signature in response: '{trace}'.",
                description=(
                    "The application returns framework stack traces to clients, "
                    "leaking internal paths, library versions and query structure. "
                    "Disable debug mode in production."
                ),
                references=("https://cwe.mitre.org/data/definitions/209.html",),
            )

        for m in _PAN_RE.findall(r.body):
            if _luhn_ok(m) and "pan" not in seen_signals:
                seen_signals.add("pan")
                yield AttackResult(
                    attack_id="sensitive_data",
                    name="Payment card number (PAN) exposure",
                    category="disclosure",
                    severity="high",
                    cwe="CWE-311",
                    endpoint=url,
                    method="GET",
                    payload="response inspection",
                    evidence=f"Luhn-valid card number returned: {m[:4]}********.",
                    description=(
                        "A response returned a Luhn-valid payment card number in "
                        "cleartext. PCI DSS requires PAN be masked/encrypted; never "
                        "return full card numbers to clients."
                    ),
                    references=("https://cwe.mitre.org/data/definitions/311.html",),
                )
                break

        if _AWS_KEY_RE.search(r.body) and "awskey" not in seen_signals:
            seen_signals.add("awskey")
            yield AttackResult(
                attack_id="sensitive_data",
                name="Cloud access key exposure",
                category="disclosure",
                severity="critical",
                cwe="CWE-798",
                endpoint=url,
                method="GET",
                payload="response inspection",
                evidence="AWS access key id (AKIA...) present in response.",
                description=(
                    "A long-lived AWS access key was returned to the client. "
                    "Rotate the key immediately and move secrets to a vault/HSM."
                ),
                references=("https://cwe.mitre.org/data/definitions/798.html",),
            )


def probe_payment_idempotency(
    client: HttpClient, base_url: str, endpoints: list[Endpoint]
) -> Iterator[AttackResult]:
    """Banking control: replay the same payment and check for de-duplication.

    Sends two identical POSTs to payment-like endpoints carrying the same
    ``Idempotency-Key``.  If both are accepted as *distinct* successful money
    movements, duplicate-payment protection is missing.
    """
    base = base_url.rstrip("/")
    body = b'{"amount": 100, "currency": "USD", "to": "acct-test"}'
    for path in _PAYMENT_PATHS:
        url = base + path
        key = f"{MARKER}-idem-key-001"
        headers = {"Content-Type": "application/json", "Idempotency-Key": key}
        first = client.request("POST", url, data=body, headers=headers)
        if first.status in (0, 404, 405):
            continue  # no such payment endpoint
        second = client.request("POST", url, data=body, headers=headers)
        both_ok = first.status in (200, 201) and second.status in (200, 201)
        # Distinct success responses (different bodies) → two settlements.
        if both_ok and first.body != second.body and second.status != 409:
            yield AttackResult(
                attack_id="payment_idempotency",
                name="Non-idempotent payment (duplicate charge)",
                category="banking",
                severity="high",
                cwe="CWE-837",
                endpoint=url,
                method="POST",
                payload=f"2x POST with identical Idempotency-Key {key}",
                evidence=(
                    "Replaying the identical request produced a second distinct "
                    f"success ({first.status} then {second.status}, differing "
                    "bodies) instead of 409/idempotent replay."
                ),
                description=(
                    "The payment endpoint accepted a replayed request with the "
                    "same Idempotency-Key as a new money movement. Retries and "
                    "network timeouts will double-charge customers. Enforce "
                    "idempotency keys and duplicate detection at the ledger."
                ),
                confidence="medium",
                references=("https://cwe.mitre.org/data/definitions/837.html",),
            )


# --------------------------------------------------------------------------- #
# Registry & orchestrator
# --------------------------------------------------------------------------- #
ProbeFn = Callable[[HttpClient, str, list[Endpoint]], Iterator[AttackResult]]

# Ordered so cheap/passive probes run before the flood.
ATTACK_REGISTRY: dict[str, ProbeFn] = {
    "security_headers": probe_security_headers,
    "sensitive_data": probe_sensitive_data,
    "auth_bypass": probe_auth_bypass,
    "sql_injection": probe_sql_injection,
    "command_injection": probe_command_injection,
    "path_traversal": probe_path_traversal,
    "reflected_xss": probe_reflected_xss,
    "ssrf": probe_ssrf,
    "payment_idempotency": probe_payment_idempotency,
    "dos_flood": probe_dos_flood,  # last: it is the only load-generating probe
}

# Default suite when the user does not pin a specific list.
DEFAULT_ATTACKS = tuple(ATTACK_REGISTRY.keys())


@dataclass
class AttackRun:
    results: list[AttackResult] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    attacks_run: list[str] = field(default_factory=list)


def run_attacks(
    base_url: str,
    *,
    attacks: Iterable[str] | None = None,
    seeds: Iterable[str] = (),
    timeout: float = 8.0,
    max_endpoints: int = 40,
    dos_requests: int = 60,
    log_sink: Callable[[str], None] | None = None,
) -> AttackRun:
    """Run the selected attack probes against ``base_url``.

    Parameters
    ----------
    base_url:
        Reachable root URL of the target (e.g. the microVM's tap IP:port).
    attacks:
        Iterable of probe ids to run; defaults to :data:`DEFAULT_ATTACKS`.
        Unknown ids are skipped with a warning in the run log.
    seeds:
        Extra paths/URLs to inject even when crawling finds nothing (useful
        for JSON APIs).
    log_sink:
        Optional callback streamed a human-readable line per step, wired to
        the dashboard's live scan log.
    """
    run = AttackRun()

    def audit(message: str) -> None:
        run.log.append(message)
        if log_sink is not None:
            log_sink(message)

    selected = list(attacks) if attacks is not None else list(DEFAULT_ATTACKS)
    client = HttpClient(timeout=timeout)

    audit(f"Attack harness engaging target {base_url}.")
    endpoints = discover_endpoints(client, base_url, seeds=seeds, max_endpoints=max_endpoints)
    audit(f"Discovered {len(endpoints)} endpoint(s) to fuzz.")

    for name in selected:
        probe = ATTACK_REGISTRY.get(name)
        if probe is None:
            audit(f"Unknown attack '{name}' skipped.")
            continue
        run.attacks_run.append(name)
        audit(f"Injecting '{name}' attack vector.")
        try:
            if name == "dos_flood":
                emitted = list(
                    probe_dos_flood(client, base_url, endpoints, requests=dos_requests)
                )
            else:
                emitted = list(probe(client, base_url, endpoints))
        except Exception as exc:  # a single probe must never abort the run
            logger.warning("Attack probe '%s' errored: %s", name, exc)
            audit(f"Attack '{name}' errored: {exc}")
            continue
        for res in emitted:
            run.results.append(res)
            audit(
                f"[{res.severity.upper()}] {res.name} confirmed at "
                f"{res.endpoint} ({res.cwe})."
            )
        if not emitted:
            audit(f"'{name}' found no issue.")

    audit(f"Attack harness complete: {len(run.results)} vulnerability(ies) confirmed.")
    return run
