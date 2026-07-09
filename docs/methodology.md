# Methodology

Web Security Auditor performs a single-pass, read-only assessment of one
URL. It is designed to mirror the first step of a real web application
security review — checking configuration-level controls before any deeper,
manual testing begins.

## What the tool does, step by step

1. **Normalize input.** If the user provides a bare domain (e.g. `example.com`),
   the tool assumes `https://` and builds a full URL.
2. **Send a GET request** to the target URL with a short timeout and a
   descriptive User-Agent string.
3. **Send a HEAD request** to the same URL (used for basic reachability;
   most checks rely on the GET response since some servers omit headers on
   HEAD).
4. **Inspect response headers** for the presence of six commonly recommended
   security headers (CSP, HSTS, X-Frame-Options, X-Content-Type-Options,
   Referrer-Policy, Permissions-Policy). Each missing header becomes a
   finding with a severity, impact explanation, and remediation.
5. **Inspect Set-Cookie headers** for the Secure, HttpOnly, and SameSite
   attributes on every cookie returned.
6. **Inspect Server / X-Powered-By headers** for software/version
   disclosure.
7. **Test the HTTP → HTTPS redirect** by separately requesting the
   `http://` version of the same host and checking whether it issues a
   301/302/307/308 redirect to `https://`.
8. **Test basic CORS behavior** by sending a request with a deliberately
   unrelated `Origin` header and observing whether
   `Access-Control-Allow-Origin` reflects it back, and whether
   `Access-Control-Allow-Credentials` is also set to `true`.
9. **Assemble findings into a report**, grouped by severity, each with
   evidence (the literal header/value observed), impact, and remediation
   advice.

## Severity model

| Severity | Meaning in this tool |
|----------|----------------------|
| High     | A configuration that plausibly leads directly to a vulnerability being exploitable (e.g. reflected CORS + credentials, or no forced HTTPS). |
| Medium   | A missing control that meaningfully weakens a real defense-in-depth layer (e.g. missing CSP, missing HSTS, cookie missing Secure/HttpOnly). |
| Low      | A missing best-practice control with narrower or context-dependent impact (e.g. missing X-Frame-Options, version disclosure). |
| Info     | Present-and-fine checks, or observations with no direct security impact, included for completeness of the report. |

This severity model is intentionally simple and conservative. It reflects
general web security guidance (e.g. OWASP Secure Headers Project) rather
than a CVSS-style calculation, and it does not account for
application-specific context that only a human reviewer can judge.

## Why this approach

The goal of this project is to demonstrate:

- Understanding of common web security headers, cookie attributes, and
  CORS misconfigurations, and *why* each one matters.
- The ability to turn that knowledge into a working, well-structured
  Python tool.
- The ability to communicate findings clearly, the way a report to a
  client or team would need to.

It deliberately does **not** attempt to demonstrate offensive exploitation
skill — see `limitations.md` for what is out of scope and why.
