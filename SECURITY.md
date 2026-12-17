# Security Policy

## About this project

credsweep is a local, offline credential scanner and a Rust fork of
[LVogels/credsweep](https://github.com/LVogels/credsweep), the original credsweep written
in Python. It reads files on the machine it is run on and prints findings to
stdout/stderr; it does not make network requests or transmit any data. Run it only on
systems you own or are explicitly authorized to test.

## Supported versions

Security fixes target the latest release on the `main` branch (currently the `0.1.x`
series).

## Reporting a vulnerability

Please report security issues in credsweep **privately** using GitHub's private
vulnerability reporting:

1. Open the repository's **Security** tab on GitHub.
2. Click **Report a vulnerability** and fill in the advisory form.

Do not open a public issue for anything sensitive. Useful reports include:

- masking bypasses, where a secret appears in default (non-`--raw`) output;
- private key bodies or other sensitive file contents being printed, including with
  `--raw`;
- terminal escape sequence injection or path/log injection through malicious file names,
  paths or file contents;
- crash, hang or denial-of-service issues triggered by crafted files (for example during
  key parsing, decoding or walking);
- any unexpected network or filesystem access.

Please include the credsweep version (`credsweep --version`), your OS, the command line
used, and a minimal reproduction using **fake** secrets only. Never attach real
credentials or other people's data. If you accidentally exposed a real secret, revoke or
rotate it immediately; do not wait for a fix.

## Not vulnerabilities

- Reports that credsweep finds secrets in files you pointed it at — that is its purpose.
- Findings on fake or placeholder values in `tests/fixtures/`.
- Running with `--raw`: it warns loudly on stderr that secrets are printed unmasked.
- Missing detections of a particular secret format (these are feature requests; open an
  issue with a fake example).

We will acknowledge reports as soon as possible and coordinate disclosure and a fix
through the GitHub advisory.
