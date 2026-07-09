#!/usr/bin/env python3
"""
Web Security Auditor
---------------------
A small, safe, non-destructive CLI tool that checks a website for common
web security misconfigurations (missing security headers, weak cookie
flags, information disclosure, missing HTTPS redirect, and permissive
CORS) and generates a clean Markdown (and optional JSON) report.

This tool is a student portfolio project. It is intentionally limited in
scope: it only sends a small number of ordinary GET/HEAD/OPTIONS requests
and does not attempt to exploit, brute-force, fuzz, or crawl anything.

LEGAL / ETHICAL NOTICE
-----------------------
Only run this tool against:
  - Websites you own,
  - Systems you have explicit written permission to test, or
  - Dedicated legal test targets (e.g. your own local demo server).

Running security scanning tools against systems you do not own or do not
have permission to test may be illegal in your jurisdiction. The author
takes no responsibility for misuse of this tool.
"""

import argparse
import datetime
import json
import socket
import ssl
import sys
from urllib.parse import urlparse

import requests
from requests.exceptions import ConnectionError, SSLError, Timeout, RequestException

# Security-relevant response headers we check for.
SECURITY_HEADERS = {
    "Content-Security-Policy": {
        "severity": "Medium",
        "impact": (
            "Without a Content-Security-Policy, the browser has no extra "
            "restriction on which scripts, styles, or resources may run on "
            "the page. This makes exploitation of any Cross-Site Scripting "
            "(XSS) bug more reliable, since injected scripts run without "
            "restriction."
        ),
        "remediation": (
            "Define a Content-Security-Policy header that restricts script, "
            "style, and resource origins to a trusted allowlist, for example: "
            "`Content-Security-Policy: default-src 'self'`."
        ),
    },
    "Strict-Transport-Security": {
        "severity": "Medium",
        "impact": (
            "Without HSTS, browsers may still attempt plain HTTP connections "
            "in some situations, which opens a window for SSL-stripping or "
            "downgrade attacks on the network path."
        ),
        "remediation": (
            "Add `Strict-Transport-Security: max-age=31536000; "
            "includeSubDomains` once the site is fully served over HTTPS."
        ),
    },
    "X-Frame-Options": {
        "severity": "Low",
        "impact": (
            "Without X-Frame-Options (or an equivalent frame-ancestors CSP "
            "directive), the page can potentially be embedded in an iframe "
            "on a malicious site, enabling clickjacking attacks."
        ),
        "remediation": (
            "Add `X-Frame-Options: DENY` or `SAMEORIGIN`, or use the CSP "
            "directive `frame-ancestors 'self'`."
        ),
    },
    "X-Content-Type-Options": {
        "severity": "Low",
        "impact": (
            "Without this header, some older browsers may try to guess "
            "(\"sniff\") the content type of a response, which can lead to "
            "content being interpreted in unexpected and unsafe ways."
        ),
        "remediation": "Add `X-Content-Type-Options: nosniff`.",
    },
    "Referrer-Policy": {
        "severity": "Info",
        "impact": (
            "Without a Referrer-Policy, the browser may send the full "
            "referring URL (including sensitive query parameters) to "
            "third-party sites linked from this page."
        ),
        "remediation": (
            "Add `Referrer-Policy: strict-origin-when-cross-origin` or a "
            "stricter policy such as `no-referrer`."
        ),
    },
    "Permissions-Policy": {
        "severity": "Info",
        "impact": (
            "Without a Permissions-Policy, the page does not explicitly "
            "restrict access to sensitive browser features (camera, "
            "microphone, geolocation, etc.) for itself and any embedded "
            "content."
        ),
        "remediation": (
            "Add a Permissions-Policy header that disables features that "
            "are not needed, e.g. `Permissions-Policy: geolocation=(), "
            "camera=(), microphone=()`."
        ),
    },
}


def normalize_url(raw_url: str) -> str:
    """Ensure the URL has a scheme; default to https:// if missing."""
    raw_url = raw_url.strip()
    if not raw_url.startswith(("http://", "https://")):
        raw_url = "https://" + raw_url
    parsed = urlparse(raw_url)
    if not parsed.netloc:
        raise ValueError(f"'{raw_url}' does not look like a valid URL.")
    return raw_url


class Finding:
    """A single audit finding used to build the report."""

    def __init__(self, title, severity, evidence, impact, remediation, category):
        self.title = title
        self.severity = severity  # High / Medium / Low / Info
        self.evidence = evidence
        self.impact = impact
        self.remediation = remediation
        self.category = category

    def to_dict(self):
        return {
            "title": self.title,
            "severity": self.severity,
            "category": self.category,
            "evidence": self.evidence,
            "impact": self.impact,
            "remediation": self.remediation,
        }


class WebSecurityAuditor:
    """Runs a set of safe, read-only checks against a single target URL."""

    def __init__(self, url: str, timeout: int = 10, verify_ssl: bool = True):
        self.url = url
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.findings = []
        self.errors = []
        self.get_response = None
        self.head_response = None

    # ---- request helpers -------------------------------------------------

    def _request(self, method: str, url: str, **kwargs):
        default_headers = {"User-Agent": "WebSecurityAuditor/1.0 (student portfolio project)"}
        extra_headers = kwargs.pop("headers", None)
        if extra_headers:
            default_headers.update(extra_headers)
        kwargs.setdefault("allow_redirects", True)
        try:
            return requests.request(
                method,
                url,
                timeout=self.timeout,
                verify=self.verify_ssl,
                headers=default_headers,
                **kwargs,
            )
        except SSLError as exc:
            self.errors.append(f"SSL error while connecting to {url}: {exc}")
        except Timeout:
            self.errors.append(f"Connection to {url} timed out after {self.timeout}s.")
        except ConnectionError as exc:
            self.errors.append(f"Could not connect to {url}: {exc}")
        except RequestException as exc:
            self.errors.append(f"Unexpected request error for {url}: {exc}")
        return None

    def run(self):
        """Run all checks. Returns True if at least one request succeeded."""
        self.get_response = self._request("GET", self.url)
        self.head_response = self._request("HEAD", self.url)

        if self.get_response is None:
            # Nothing else can be checked without a live response.
            return False

        self._check_security_headers()
        self._check_cookies()
        self._check_server_disclosure()
        self._check_https_redirect()
        self._check_cors()
        return True

    # ---- individual checks -------------------------------------------------

    def _check_security_headers(self):
        headers = self.get_response.headers
        for header_name, meta in SECURITY_HEADERS.items():
            if header_name not in headers:
                self.findings.append(
                    Finding(
                        title=f"Missing {header_name} header",
                        severity=meta["severity"],
                        evidence=f"No '{header_name}' header was present in the response.",
                        impact=meta["impact"],
                        remediation=meta["remediation"],
                        category="Security Headers",
                    )
                )
            else:
                self.findings.append(
                    Finding(
                        title=f"{header_name} header present",
                        severity="Info",
                        evidence=f"{header_name}: {headers[header_name]}",
                        impact="No issue. Listed for completeness of the report.",
                        remediation="No action required.",
                        category="Security Headers",
                    )
                )

    def _check_cookies(self):
        # requests exposes raw Set-Cookie headers via the underlying urllib3
        # HTTPHeaderDict, which supports get_all/getlist depending on version.
        raw_headers = self.get_response.raw.headers
        try:
            set_cookie_headers = raw_headers.getlist("Set-Cookie")
        except AttributeError:
            single = raw_headers.get("Set-Cookie")
            set_cookie_headers = [single] if single else []

        if not set_cookie_headers:
            self.findings.append(
                Finding(
                    title="No cookies set",
                    severity="Info",
                    evidence="The response did not set any cookies.",
                    impact="Not applicable.",
                    remediation="Not applicable.",
                    category="Cookies",
                )
            )
            return

        for raw_cookie in set_cookie_headers:
            cookie_name = raw_cookie.split("=", 1)[0].strip()
            lower_cookie = raw_cookie.lower()
            missing_flags = []
            if "secure" not in lower_cookie:
                missing_flags.append("Secure")
            if "httponly" not in lower_cookie:
                missing_flags.append("HttpOnly")
            if "samesite" not in lower_cookie:
                missing_flags.append("SameSite")

            if missing_flags:
                self.findings.append(
                    Finding(
                        title=f"Cookie '{cookie_name}' missing flag(s): {', '.join(missing_flags)}",
                        severity="Medium" if "Secure" in missing_flags or "HttpOnly" in missing_flags else "Low",
                        evidence=f"Set-Cookie: {raw_cookie}",
                        impact=(
                            "Missing Secure allows the cookie to be sent over plain HTTP. "
                            "Missing HttpOnly allows JavaScript (e.g. via XSS) to read the "
                            "cookie. Missing SameSite increases exposure to CSRF attacks."
                        ),
                        remediation=(
                            "Set the missing flag(s) on this cookie, e.g. "
                            "`Set-Cookie: name=value; Secure; HttpOnly; SameSite=Strict`."
                        ),
                        category="Cookies",
                    )
                )
            else:
                self.findings.append(
                    Finding(
                        title=f"Cookie '{cookie_name}' has recommended flags",
                        severity="Info",
                        evidence=f"Set-Cookie: {raw_cookie}",
                        impact="No issue.",
                        remediation="No action required.",
                        category="Cookies",
                    )
                )

    def _check_server_disclosure(self):
        headers = self.get_response.headers
        for header_name in ("Server", "X-Powered-By"):
            if header_name in headers:
                value = headers[header_name]
                self.findings.append(
                    Finding(
                        title=f"{header_name} header discloses software information",
                        severity="Low",
                        evidence=f"{header_name}: {value}",
                        impact=(
                            "Revealing exact server software and versions makes it easier "
                            "for an attacker to look up known vulnerabilities for that "
                            "specific version."
                        ),
                        remediation=(
                            f"Remove or generalize the {header_name} header at the web "
                            "server or reverse proxy level."
                        ),
                        category="Information Disclosure",
                    )
                )

    def _check_https_redirect(self):
        parsed = urlparse(self.url)
        if parsed.scheme != "https":
            # We were asked to test an http:// URL directly; note this instead.
            self.findings.append(
                Finding(
                    title="Target was requested over HTTP",
                    severity="Info",
                    evidence=f"Scanned URL was {self.url}",
                    impact="Could not verify HTTPS redirect behavior from this scan.",
                    remediation="Re-run the tool against the https:// version of the site.",
                    category="Transport Security",
                )
            )
            return

        http_url = "http://" + parsed.netloc + parsed.path
        response = self._request("GET", http_url, allow_redirects=False)
        if response is None:
            self.findings.append(
                Finding(
                    title="HTTP endpoint unreachable",
                    severity="Info",
                    evidence=f"Could not connect to {http_url} to test redirect behavior.",
                    impact="Not applicable — plain HTTP may simply be closed/unavailable, which is a good sign.",
                    remediation="No action required if HTTP is intentionally disabled.",
                    category="Transport Security",
                )
            )
            return

        location = response.headers.get("Location", "")
        if response.status_code in (301, 302, 307, 308) and location.startswith("https://"):
            self.findings.append(
                Finding(
                    title="HTTP redirects to HTTPS",
                    severity="Info",
                    evidence=f"GET {http_url} -> {response.status_code} redirect to {location}",
                    impact="No issue.",
                    remediation="No action required.",
                    category="Transport Security",
                )
            )
        else:
            self.findings.append(
                Finding(
                    title="HTTP does not redirect to HTTPS",
                    severity="High",
                    evidence=f"GET {http_url} -> status {response.status_code}, Location: '{location or 'none'}'",
                    impact=(
                        "Visitors who type the domain without 'https://' may load the "
                        "site (or parts of it) over an unencrypted connection, exposing "
                        "traffic to interception or modification on the network path."
                    ),
                    remediation=(
                        "Configure the web server or load balancer to redirect all HTTP "
                        "requests to the HTTPS equivalent with a 301 redirect."
                    ),
                    category="Transport Security",
                )
            )

    def _check_cors(self):
        test_origin = "https://cors-test.example"
        response = self._request(
            "GET", self.url, headers={"Origin": test_origin}
        )
        if response is None:
            return

        acao = response.headers.get("Access-Control-Allow-Origin")
        acac = response.headers.get("Access-Control-Allow-Credentials")

        if acao is None:
            self.findings.append(
                Finding(
                    title="No CORS headers present",
                    severity="Info",
                    evidence="Access-Control-Allow-Origin was not present in the response.",
                    impact="Not applicable — cross-origin access is not explicitly enabled.",
                    remediation="No action required.",
                    category="CORS",
                )
            )
            return

        if acao == "*":
            severity = "Low"
            note = "Wildcard CORS origin. Low risk unless credentials are also allowed."
        elif acao == test_origin:
            severity = "High"
            note = "The server reflected an arbitrary Origin value back verbatim."
        else:
            severity = "Info"
            note = "A specific, presumably intentional origin is allowed."

        if acao == test_origin and acac and acac.lower() == "true":
            severity = "High"
            note = (
                "The server reflects an arbitrary Origin AND allows credentials. "
                "This can allow a malicious site to make authenticated requests "
                "on behalf of a logged-in victim."
            )

        self.findings.append(
            Finding(
                title="CORS configuration reviewed",
                severity=severity,
                evidence=(
                    f"Sent Origin: {test_origin} -> "
                    f"Access-Control-Allow-Origin: {acao}, "
                    f"Access-Control-Allow-Credentials: {acac}"
                ),
                impact=note,
                remediation=(
                    "Only reflect Origin values from an explicit allowlist, and never "
                    "combine a reflected/wildcard origin with "
                    "Access-Control-Allow-Credentials: true."
                ),
                category="CORS",
            )
        )


# ---- report generation ---------------------------------------------------

SEVERITY_ORDER = ["High", "Medium", "Low", "Info"]


def build_markdown_report(target: str, findings, errors, scanned_at: str) -> str:
    lines = []
    lines.append(f"# Web Security Audit Report")
    lines.append("")
    lines.append(f"**Target:** {target}  ")
    lines.append(f"**Scanned at:** {scanned_at}  ")
    lines.append(f"**Tool:** Web Security Auditor v1.0 (student project)")
    lines.append("")
    lines.append(
        "> This report was generated by a non-destructive, header- and "
        "configuration-level scanning tool. It does not attempt exploitation "
        "and should be treated as a starting point, not a full penetration "
        "test."
    )
    lines.append("")

    if errors:
        lines.append("## Connection Notes")
        lines.append("")
        for err in errors:
            lines.append(f"- {err}")
        lines.append("")

    if not findings:
        lines.append("No checks could be completed for this target.")
        return "\n".join(lines)

    # Summary table
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines.append("## Summary")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|----------|-------|")
    for sev in SEVERITY_ORDER:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |")
    lines.append("")

    lines.append("| # | Finding | Severity | Category |")
    lines.append("|---|---------|----------|----------|")
    for i, f in enumerate(findings, start=1):
        lines.append(f"| {i} | {f.title} | {f.severity} | {f.category} |")
    lines.append("")

    # Grouped detail sections
    lines.append("## Findings")
    lines.append("")
    for sev in SEVERITY_ORDER:
        sev_findings = [f for f in findings if f.severity == sev]
        if not sev_findings:
            continue
        lines.append(f"### {sev}")
        lines.append("")
        for f in sev_findings:
            lines.append(f"#### {f.title}")
            lines.append("")
            lines.append(f"- **Category:** {f.category}")
            lines.append(f"- **Evidence:** {f.evidence}")
            lines.append(f"- **Impact:** {f.impact}")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")

    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "- This tool only inspects HTTP response headers, cookie attributes, "
        "and basic CORS/redirect behavior on the single URL provided.\n"
        "- It does not crawl the site, brute-force paths, or test for "
        "application-logic vulnerabilities (e.g. SQL injection, authentication "
        "bypass, business logic flaws).\n"
        "- A missing header is a configuration gap, not proof of an exploitable "
        "vulnerability — findings should be verified manually before acting on "
        "them.\n"
        "- See `docs/limitations.md` in the project repository for the full list."
    )
    lines.append("")

    return "\n".join(lines)


def build_json_report(target: str, findings, errors, scanned_at: str) -> dict:
    return {
        "tool": "Web Security Auditor",
        "version": "1.0",
        "target": target,
        "scanned_at": scanned_at,
        "errors": errors,
        "findings": [f.to_dict() for f in findings],
    }


# ---- CLI ------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="websec_auditor.py",
        description=(
            "Web Security Auditor - a safe, non-destructive scanner for common "
            "web security misconfigurations. Only use against systems you own "
            "or have explicit permission to test."
        ),
    )
    parser.add_argument("url", help="Target URL, e.g. https://example.com")
    parser.add_argument(
        "--output", "-o",
        default=None,
        help="Path to write the Markdown report to (default: print to stdout).",
    )
    parser.add_argument(
        "--json",
        dest="json_output",
        default=None,
        help="Optional path to also write a JSON report.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=10,
        help="Request timeout in seconds (default: 10).",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Disable SSL certificate verification. Use with caution.",
    )
    args = parser.parse_args()

    try:
        target_url = normalize_url(args.url)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        sys.exit(1)

    if args.insecure:
        print(
            "Warning: SSL certificate verification is disabled (--insecure). "
            "Do not use this against production systems.",
            file=sys.stderr,
        )
        # Silence the noisy urllib3 InsecureRequestWarning in this mode.
        try:
            import urllib3
            urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        except Exception:
            pass

    print(f"Scanning {target_url} ...")
    auditor = WebSecurityAuditor(
        url=target_url, timeout=args.timeout, verify_ssl=not args.insecure
    )
    success = auditor.run()
    scanned_at = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    if not success:
        print("Scan could not complete. See errors below.", file=sys.stderr)
        for err in auditor.errors:
            print(f"  - {err}", file=sys.stderr)
        report = build_markdown_report(target_url, [], auditor.errors, scanned_at)
    else:
        report = build_markdown_report(
            target_url, auditor.findings, auditor.errors, scanned_at
        )

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(report)
        print(f"Markdown report written to {args.output}")
    else:
        print("\n" + report)

    if args.json_output:
        json_report = build_json_report(
            target_url, auditor.findings, auditor.errors, scanned_at
        )
        with open(args.json_output, "w", encoding="utf-8") as f:
            json.dump(json_report, f, indent=2)
        print(f"JSON report written to {args.json_output}")

    sys.exit(0 if success else 2)


if __name__ == "__main__":
    main()
