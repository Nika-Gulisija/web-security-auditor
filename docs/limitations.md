# Limitations

This tool is intentionally narrow in scope. Being explicit about what it
does *not* do is part of using it responsibly, and part of showing that
its findings are a starting point rather than a full assessment.

## What this tool does NOT do

- **No crawling.** It only requests the single URL provided — it does not
  discover or follow links, sitemaps, or subdomains.
- **No brute forcing.** It does not attempt to guess directories, files,
  parameters, or credentials.
- **No fuzzing.** It does not send malformed, oversized, or randomized
  input to the target.
- **No exploit attempts.** It never tries to trigger, confirm, or exploit
  vulnerabilities such as SQL injection, XSS, authentication bypass,
  SSRF, or path traversal.
- **No authenticated testing.** It does not log in, manage sessions, or
  test access-control logic behind authentication.
- **No denial-of-service behavior.** It sends a small, fixed number of
  ordinary requests per scan (roughly 3–4), each with a timeout.
- **No JavaScript execution.** It does not render pages in a browser, so
  it cannot see security controls that are only enforced or added
  client-side via JavaScript.
- **No deep CORS/business-logic testing.** The CORS check is a single
  probe with one test Origin — it is a configuration smell-test, not a
  full CORS security assessment.

## Known technical limitations

- Some servers behave differently for GET vs HEAD vs OPTIONS requests;
  this tool primarily relies on the GET response.
- Header presence is checked case-sensitively against exact names as
  received by the `requests` library, which already normalizes header
  case, but unusual proxies or CDNs could still alter behavior.
- The severity ratings are a simplified, opinionated model (see
  `methodology.md`) and are not a substitute for CVSS scoring or manual
  risk assessment in a real engagement.
- Findings reflect a single point in time; security headers and cookie
  behavior can change between requests (e.g. A/B tests, load balancers
  with inconsistent configuration).

## What this means for using the report

Findings from this tool should be treated as **leads for manual review**,
not as confirmed vulnerabilities. A "Missing Content-Security-Policy"
finding, for example, does not by itself mean the site is exploitable —
it means that particular defense-in-depth layer is absent and worth
looking into further.
