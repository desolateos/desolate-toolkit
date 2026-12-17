# Security Policy

## Reporting a vulnerability

If you find a security issue in desolateos (for example input validation that
can be bypassed, a way to leak API keys or webhook tokens, or a crash caused by
untrusted remote data), please open a private report via GitHub Security
Advisories on this repository or contact **@desolateos** directly. Please do
not publish details until a fix is available.

Include the affected version, the command or menu path you used, and a minimal
reproduction. Reports are usually acknowledged within a few days.

## Scope

In scope:

- the code in this repository (`desolateos.py`, `desolateos_pkg/`, `selftest.py`)
- credential handling for the optional environment variables (`GITHUB_TOKEN`,
  `HIBP_API_KEY`, `HUNTER_API_KEY`, `NUMLOOKUP_API_KEY`)
- terminal output handling of untrusted data returned by third-party APIs

Out of scope:

- vulnerabilities in third-party APIs or services the tool queries
- rate limits, blocks or account restrictions imposed by those services
- findings that require a malicious local user with the same privileges as the
  person running the tool

## How the tool tries to stay safe

- Only `http://` and `https://` URLs are fetched, TLS verification is always on,
  redirects are capped and timeouts are bounded.
- User input is validated before it is placed into URLs or passed to OS
  utilities (`ping`, `tracert`, `traceroute`); subprocesses are invoked with
  argument lists, never through a shell.
- Untrusted text from APIs and command output is stripped of ANSI/control
  sequences before printing, and query strings (which may hold API keys or
  webhook tokens) are removed from error messages.
- API keys are read from environment variables only; nothing is hardcoded and
  nothing is written to disk.
- `stealer` hides password/login values in both display output and JSON export.

## Safe usage reminder

Port scanning, ping sweeps, traceroutes and blacklist lookups are active probes.
Use them only on systems you own or are explicitly authorized to test.
