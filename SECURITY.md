# Security Policy

## Supported versions

| Version | Supported |
| --- | --- |
| latest `v0.x` release | ✅ |
| older releases | ❌ |

Until `v1.0.0`, security fixes ship only in the latest minor release.

## Reporting a vulnerability

**Please do not report security vulnerabilities through public GitHub issues,
discussions or pull requests.**

Report them privately through GitHub's
[private vulnerability reporting](https://github.com/eastsheen-dev/fox-runner/security/advisories/new).

Please include:

- the affected version or commit,
- a description of the issue and its impact,
- a minimal reproduction (a test case, a declarative YAML case, or a code snippet),
- any suggested mitigation.

We aim to acknowledge reports within **3 business days** and to provide a fix or
mitigation plan within **30 days**. We will credit you in the advisory unless
you ask us not to.

## Scope

The following are especially in scope:

- credential leakage (redirect header forwarding, reports, logs, JUnit/HTML/JSON output, error chains),
- redaction bypasses in `off`, `mask` or `strict` modes,
- workspace boundary escapes (path traversal, symlink races) in platform-managed mode,
- unsafe retries of non-idempotent requests,
- HTML report script injection.

## Security-relevant defaults

- On cross-origin redirects, only a small allowlist of headers is forwarded:
  `Accept*`, `Cache-Control`, `Content-Type`, `Content-Language`, `Pragma`,
  `User-Agent`, and the tracing headers `traceparent`, `tracestate`,
  `X-Request-Id`, `X-Trace-Id` and `X-Correlation-Id`. Opt out per config or per
  step with `PreserveRedirectHeaders(true)` / `preserve_redirect_headers: true`.
- An invalid `FOX_REDACT` or `FOX_REPORT_FORMAT` value fails closed: runs return
  `ErrConfig` until the value is fixed or overridden with `WithRedact` /
  `WithReportFormats`.
- In platform mode (`--tenant-id`), workspace file access (case files, assets,
  parameters, uploads, rubrics, `${file_base64(...)}`, `.env` files) goes
  through an `os.Root` anchored at the workspace, so symlinks cannot escape it.
  A missing workspace root fails closed.
