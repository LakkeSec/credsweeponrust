# credsweep

[![CI](https://github.com/LakkeSec/credsweeponrust/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LakkeSec/credsweeponrust/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Rust 2021](https://img.shields.io/badge/Rust-2021-orange?logo=rust&logoColor=white)](#quick-start)
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-lightgrey?logo=linux&logoColor=white)](#what-it-looks-at)

> **Fork notice:** credsweep is a Rust fork of
> [LVogels/credsweep](https://github.com/LVogels/credsweep), the original credsweep
> written in Python. The upstream Python implementation is not part of this repository.

A local credential hunter for Linux. It searches a filesystem for passwords, API keys,
tokens and private keys left in config files, shell history, `.env` files and backups,
and **masks every secret in its output**, so results can go straight into a screenshot,
ticket or report.

> **Only run credsweep on systems you own or are explicitly authorized to test.**

## Features

- **Single Rust binary.** Build it once and copy it to any Linux box; no interpreter or
  toolchain is needed on the target.
- **Rust fork of the original Python credsweep.** Rewritten from
  [LVogels/credsweep](https://github.com/LVogels/credsweep), with no Python runtime
  required.
- **No network.** It never sends, uploads or uses what it finds.
- **Low noise.** Vendor-specific patterns, entropy checks, nearby-context checks and a
  placeholder filter (`changeme`, `${VAR}`, `<your-key>`, `os.environ[...]`, ...).
- **Safe by default.** Secrets are masked in every output format. Private key bodies are
  never printed, even with `--raw`.
- **Made for reports.** Human-readable table, Markdown table for reports, or stable JSON
  for scripting (`jq`).
- **Progress bar.** Long scans show live file progress and percentage on stderr while
  scanning; force it with `--progress` or hide it with `--no-progress`.

## Quick start

Requires a stable Rust toolchain (1.87 or newer for the locked dependencies).

```sh
git clone https://github.com/LakkeSec/credsweeponrust.git
cd credsweeponrust

# build the release binary
cargo build --release --locked
./target/release/credsweep --help

# or install it onto your PATH (~/.cargo/bin)
cargo install --path . --locked
credsweep --version
```

To run it on another machine, copy the single binary over:

```sh
scp target/release/credsweep user@target:/tmp/
ssh user@target /tmp/credsweep
```

Run it as root (`sudo credsweep`) to read other users' homes, `/root` and protected files
in `/etc`. As a normal user it scans what it can and counts the rest as "permission
denied" in the summary.

## Usage

```
credsweep [OPTIONS] [PATH]...
```

With no `PATH`, it scans the default locations that exist: `/home`, `/root`, `/etc`,
`/opt`, `/var/www`, `/srv` and `/tmp`. Each `PATH` can be a directory or a single file.

When run in a terminal, credsweep shows an ASCII banner and colors. The banner, scanning
status line, progress bar and warnings go to **stderr**; findings go to **stdout**, so
redirecting or piping the output gives you only the findings. A progress bar appears on
stderr during scans when it is a terminal; pass `--progress` to force it in non-terminal
logs or `--no-progress` to hide it. See [Output formats](#output-formats) for where the
summary goes in each format.

Example on the included fake-secret fixtures:

```console
$ credsweep tests/fixtures -q
SEVERITY | RULE               | FILE:LINE                                    | MASKED VALUE                           | CONTEXT
---------+--------------------+----------------------------------------------+----------------------------------------+---------------------------------------------------------------------------------
HIGH     | aws-access-key     | tests/fixtures/home/alice/.aws/credentials:2 | AKIA**************LE                   | aws_access_key_id = AKIA**************LE
HIGH     | aws-secret-key     | tests/fixtures/home/alice/.aws/credentials:3 | wJal********************************EY | aws_secret_access_key = wJal********************************EY
HIGH     | mysql-cli-password | tests/fixtures/home/alice/.bash_history:2    | Fake*****w!                            | mysql -u root -pFake*****w! appdb
HIGH     | github-token       | tests/fixtures/home/alice/.bash_history:5    | ghp_********************************qr | export GITHUB_TOKEN=ghp_********************************qr
HIGH     | private-key        | tests/fixtures/home/alice/.ssh/id_rsa:1      | PRIVATE KEY (RSA, 2048-bit)            | -----BEGIN RSA PRIVATE KEY-----
HIGH     | connection-string  | tests/fixtures/opt/app/.env:3                | Fake******77                           | DATABASE_URL=postgres://app:Fake******77@db.internal:5432/app
MED      | keepass-db         | tests/fixtures/home/alice/passwords.kdbx     | [file exists]                          |
LOW      | generic-secret     | tests/fixtures/opt/app/.env:6                | summ****24                             | SMTP_PASSWORD=summ****24
```

(Excerpt; the fixture set produces 14 findings: 9 high, 4 med, 1 low.)

Without `-q`, the summary is printed as well:

```
Scanned 9 files in 0.01s (skipped: 1 binary, 0 too large, 0 by type; 0 permission denied, 0 other errors)
Findings: 9 high, 4 med, 1 low
```

On narrow terminals the banner shrinks to fit, and `--no-banner` or `-q` turns it off
completely.

### Common recipes

```sh
# scan the default locations
sudo credsweep

# scan specific places
credsweep /var/www ~/projects /mnt/backup

# only the important stuff
credsweep --min-severity high

# Markdown table for a pentest report
credsweep /var/www -o md > findings.md

# JSON for scripting (stdout is always valid JSON; -q silences stderr)
credsweep -o json -q > findings.json
credsweep -o json -q | jq '.[] | select(.severity == "high") | "\(.path):\(.line) \(.rule_id)"'
credsweep -o json -q | jq 'group_by(.rule_id) | map({rule: .[0].rule_id, count: length})'

# skip noisy places
credsweep / --exclude '/usr/*' --exclude '*.log' --exclude 'testdata'

# big config dumps: raise the size limit (MB)
credsweep /srv --max-size 50

# fewer low-confidence generic hits
credsweep --entropy 4.0

# go easy on a slow or fragile box
credsweep --threads 2

# self-audit a repository before pushing
credsweep . --exclude '.venv' --exclude 'target' --min-severity med
```

### Showing the actual secrets (`--raw`)

```sh
credsweep /opt/app --raw
```

`--raw` prints values unmasked, writes a red warning to stderr first, and switches the
banner to `RAW MODE`. Only use it when you need the actual value (for example, to confirm
a finding is real during an authorized test), and do not paste that output anywhere.
Private key bodies are never printed, even with `--raw`.

### Options

| Option | Default | Description |
|---|---|---|
| `PATH ...` | default locations | Files or directories to scan |
| `-o, --output {table,json,md}` | `table` | Output format; `json` is a JSON array with stable keys, `md` is a Markdown table |
| `--raw` | off | Print unmasked values (warns on stderr); `masked` becomes `false` in JSON |
| `--min-severity {low,med,high}` | `low` | Hide findings below this severity |
| `--include-hidden` / `--no-hidden` | include | `--no-hidden` still scans known credential files and directories (`.env`, `.aws/`, histories, ...); the two flags cannot be combined |
| `--max-size MB` | `5` | Skip files larger than this (supports decimals) |
| `--exclude GLOB` | none | Extra exclude pattern matched against the full path and basename; repeatable |
| `--threads N` | logical CPU count | Number of worker threads |
| `--entropy BITS` | `3.5` | Generic findings below this entropy are reported as `low` |
| `--follow-symlinks` | off | Follow symlinks (loop-safe) |
| `--no-color` | off | Disable colors; colors are also off when stdout/stderr is not a TTY or `NO_COLOR` is set |
| `--no-banner` | off | Skip the ASCII banner (only shown when stderr is a terminal anyway) |
| `--progress` / `--no-progress` | auto | Draw the stderr progress bar; auto means enabled when stderr is a terminal, forced off by `-q` |
| `-q, --quiet` | off | Print findings only: no banner, status line, progress bar or summary (the `--raw` warning is still printed) |
| `-V, --version` | | Print the version and exit |
| `-h, --help` | | Show help |

## Output formats

- **table** (default): columns `SEVERITY | RULE | FILE:LINE | MASKED VALUE | CONTEXT`, sorted
  by severity, then path, line and rule. Colors and column widths adapt to the terminal
  (or `COLUMNS`). The summary is printed to stdout after the table. With no findings it
  prints `No findings.` (unless `-q`).
- **json**: a JSON array with one object per finding, always with the same keys in the
  same order:

  ```json
  {
    "severity": "high",
    "rule_id": "aws-access-key",
    "rule": "AWS access key ID",
    "path": "tests/fixtures/home/alice/.aws/credentials",
    "line": 2,
    "value": "AKIA**************LE",
    "context": "aws_access_key_id = AKIA**************LE",
    "entropy": 3.68,
    "masked": true
  }
  ```

  `masked` is `false` only with `--raw`. `line` is `null` for findings reported by
  filename alone (for example `*.kdbx`). The summary goes to **stderr** unless `-q` is
  set, so stdout is always valid JSON. With no findings stdout is `[]`.
- **md**: a Markdown table for reports, followed by the summary in a fenced code block on
  stdout. With no findings it prints `_No findings._`.

## Severity

| Level | Meaning |
|---|---|
| `high` | Vendor-format token, private key, connection string with a password, or a password on a command line: almost certainly real |
| `med` | Strong signal that needs a look: generic `password = ...` with a random-looking value, JWTs, encrypted private keys, credential stores like `.kdbx`, Bearer tokens |
| `low` | Generic match with a low-entropy value (`summer2024`): often a weak real password, sometimes noise |

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Scan finished (whether or not findings were reported) |
| `2` | Bad arguments, or none of the given paths exist |
| `130` | Interrupted with Ctrl-C (SIGINT) |

## What it looks at

Every non-binary regular file up to `--max-size` under the given paths, subject to:

- **Skipped paths:** `/proc`, `/sys`, `/dev`, `/run`, `node_modules`, `.git/objects`,
  virtualenvs (`venv`, `.venv`, `.tox`), `site-packages` / `dist-packages`,
  `__pycache__`, and the tool's own cache directories (`.mypy_cache`, `.pytest_cache`,
  `.ruff_cache`).
- **Hidden files and directories:** included by default. With `--no-hidden`, hidden
  entries are skipped except high-value ones (`.aws`, `.azure`, `.config`, `.docker`,
  `.kube`, `.ssh`, `.gnupg`, and known credential files such as `.env*`, histories and
  `.npmrc`).
- **Symlinks:** not followed unless `--follow-symlinks` is given, and directory loops are
  avoided using device/inode tracking.
- **Special files:** FIFOs, sockets and devices are never opened. Files whose first 8 KB
  contain a NUL byte are treated as binary and skipped, except vim swap files (`*.swp`,
  `*.swo`, `*.swn`), where text fragments are recovered.
- **Size:** files larger than `--max-size` MB are counted as too large and skipped.
- **Encodings:** UTF-8 (invalid bytes replaced) and UTF-16 with BOM (common for Windows
  configs) are decoded. CRLF line endings are handled.

Known credential files and paths are flagged as high-value so they are still scanned even
under `--no-hidden` and even if their extension is normally skipped: shell and
DB-client histories, `.env*`/`*.env`, `*.conf/cnf/ini/yaml/yml/json/xml/properties/toml/
tfvars/tfstate`, `wp-config.php`, `config.php`, `settings.py`, `database.yml`,
`appsettings*.json`, `web.config`, `credentials`, `.git-credentials`, `.netrc`/`_netrc`,
`.pgpass`, `.my.cnf`, `.npmrc`, `.pypirc`, `.htpasswd`, `shadow`/`shadow-`/`gshadow`,
SSH key files (`id_rsa`, `id_dsa`, `id_ecdsa`, `id_ed25519`), `*.pem`/`*.key`/`*.ppk`,
`*.kdbx`, backups (`*.bak`, `*.old`, `*.orig`, `*~`, `*.save`, `*.swp`, `*.swo`), and
paths under `/.aws/`, `/.azure/`, `/.config/gcloud/`, `/.docker/`, `/.kube/`, `/.ssh/`.

## Detection rules

credsweep ships with 56 content rules and 3 filename rules.

| Rule ID | Detects | Severity |
|---|---|---|
| `private-key` | PEM private keys (RSA/EC/DSA/OpenSSH/PKCS#8/PGP), described with type and size | high (med if encrypted) |
| `putty-key` | PuTTY `.ppk` private keys | high (med if encrypted) |
| `aws-access-key` | AWS access key IDs (`AKIA…`, `ASIA…`) | high |
| `aws-secret-key` | Labeled AWS secret access key (`aws_secret_access_key = …`) | high |
| `aws-secret-near-key` | Unlabeled 40-char secret within 3 lines of AWS context | high |
| `github-token` | GitHub tokens (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`) | high |
| `github-pat` | GitHub fine-grained personal access tokens (`github_pat_…`) | high |
| `gitlab-pat` | GitLab personal access tokens (`glpat-…`) | high |
| `slack-token` | Slack tokens (`xox[abeprs]-…`) | high |
| `slack-webhook` | Slack webhook URLs (`hooks.slack.com/…`) | med |
| `discord-bot-token` | Discord bot tokens near discord/bot/token context | high |
| `discord-webhook` | Discord webhook URLs | med |
| `stripe-secret` | Stripe live secret and restricted keys (`sk_live_…`, `rk_live_…`) | high |
| `google-api-key` | Google API keys (`AIza…`) | high |
| `gcp-service-account` | GCP service account JSON keys | high |
| `openai-key` | OpenAI API keys (`sk-…`) | high |
| `anthropic-key` | Anthropic API keys (`sk-ant-…`) | high |
| `sendgrid-key` | SendGrid API keys (`SG.…`) | high |
| `npm-token` | npm access tokens (`npm_…`) | high |
| `npmrc-auth` | `_auth` / `_authToken` entries in `.npmrc` | high |
| `jwt` | JSON Web Tokens (`eyJ….eyJ….…`) | med |
| `cloudflare-api-token` | Cloudflare API tokens labeled `CLOUDFLARE_API_TOKEN` / `CF_API_TOKEN` | high |
| `cloudflare-global-key` | Cloudflare 37-hex global API keys (`CLOUDFLARE_API_KEY`, `X-Auth-Key`) | high |
| `digitalocean-token` | DigitalOcean tokens (`dop_v1_…`, `doo_v1_…`, `dor_v1_…`) | high |
| `twilio-api-key` | Twilio API keys (`SK…` near `twilio`) | high |
| `twilio-auth-token` | Twilio auth tokens (32 hex near `twilio`) | high |
| `mailgun-key` | Mailgun API keys (`key-…`) | high |
| `heroku-api-key` | Heroku API keys (UUID near `heroku`) | high |
| `hashicorp-vault-token` | HashiCorp Vault tokens (`hvs.…`, `hvb.…`, `hvr.…`) | high |
| `vault-legacy-token` | Legacy Vault tokens (`s.` + 24 chars near `vault`) | high |
| `pypi-token` | PyPI API tokens (`pypi-…`) | high |
| `datadog-api-key` | Datadog API keys (`DD_API_KEY`, `DATADOG_API_KEY`) | high |
| `datadog-app-key` | Datadog application keys (`DD_APP_KEY`, `DATADOG_APP_KEY`) | high |
| `linear-api-key` | Linear API keys (`lin_api_…`) | high |
| `shopify-token` | Shopify access tokens (`shpat_…`, `shpca_…`, `shppa_…`, `shpss_…`) | high |
| `telegram-bot-token` | Telegram bot tokens (`123456789:AA…`) | high |
| `kubeconfig-client-key-data` | Base64 client keys in kubeconfig (`client-key-data: LS0t…`) | high |
| `connection-string` | Database, mail or broker URLs with a password (`mysql`, `mariadb`, `postgres`, `mongodb(+srv)`, `redis`, `amqp`, `mssql`/`sqlserver`, `ldap`, `(s)ftp`, `smtp`) | high |
| `url-credentials` | URLs with embedded credentials (`https://user:pass@host`, e.g. `.git-credentials`) | high |
| `basic-auth-header` | `Authorization: Basic …` headers | high |
| `bearer-token` | `Authorization: Bearer …` headers | med |
| `mysql-cli-password` | MySQL password on the command line (`-p…`) | high |
| `sshpass` | `sshpass -p …` password | high |
| `curl-basic-auth` | `curl -u user:password …` | high |
| `smb-user-password` | `user%password` on SMB command lines | high |
| `sudo-stdin-password` | Password piped into `sudo -S` | high |
| `sql-identified-by` | `CREATE USER … IDENTIFIED BY '…'` | high |
| `sql-password-literal` | SQL password literals (`PASSWORD '…'`) | med |
| `cli-password-flag` | `--password=…` and similar command-line flags | med |
| `docker-auth` | Docker registry `auth` entries in `.docker/config.json` | high |
| `netrc-password` | Passwords in `.netrc` / `_netrc` | high |
| `pgpass-entry` | PostgreSQL `.pgpass` entries | high |
| `unix-password-hash` | Crypt password hashes in shadow / htpasswd format | high |
| `php-define-secret` | Secrets in `define('DB_PASSWORD', …)` style PHP config | med |
| `xml-secret` | Secrets in XML elements (`<password>…</password>`) | med |
| `generic-secret` | Generic `password = …`, `secret: …`, `api_key=…` and similar assignments | med, or low if entropy is below `--entropy` |
| `keepass-db` | KeePass `*.kdbx` / `*.kdb` files (reported by filename only, never opened) | med |
| `keystore` | PKCS#12 / Java keystore files (`*.p12`, `*.pfx`, `*.jks`, `*.keystore`) | med |
| `gcloud-credential-db` | gcloud `credentials.db` / `access_tokens.db` under `/gcloud/` (reported by filename only) | high |

### Placeholders and generic matches

Generic rules skip obvious non-secrets: placeholder words (`changeme`, `example`,
`your_api_key`, ...), variable/template syntax (`${VAR}`, `{{ ... }}`, `<...>`, `%VAR%`),
redaction markers (`****`, `xxxxxx`, `[REDACTED]`), variable references and paths,
function calls and prose, regex patterns, and unquoted values in source code
(`password = get_password()` is code, not a secret). Values with too little entropy such
as `summer2024` are still reported as `low`, because weak real passwords are exactly
what you want to find.

## Masking

- Values keep the first 4 and last 2 characters: `ghp_********************************qr`
  (at most 32 `*`).
- Values of 8 characters or fewer show only their length: `[8 chars]`.
- Private keys show only a description:
  `PRIVATE KEY (OPENSSH Ed25519, 256-bit, encrypted)`. The key body is never printed,
  even with `--raw`.
- Masking also applies to the context column, including other secrets on the same line,
  in every output format. Control characters are stripped so a hostile file cannot
  inject terminal escape sequences.

## Development

```sh
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --all-targets --locked
cargo build --release --locked
```

The test suite has 2 unit tests, 32 integration tests and 8 end-to-end CLI tests (42
total). The tests use a fixture corpus under `tests/fixtures/`; every value there is
obviously fake (AWS's documented example key, tokens containing `FAKE`, synthetic
non-functional key material). Never add a real credential, not even an expired one.

The original Python implementation lives upstream at
[LVogels/credsweep](https://github.com/LVogels/credsweep); this fork is Rust-only.

See [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines and [SECURITY.md](SECURITY.md) for
how to report a vulnerability privately.

## License

MIT. See [LICENSE](LICENSE).
