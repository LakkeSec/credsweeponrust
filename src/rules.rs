//! Detection rules (content + filename rules) and filesystem constants.

use std::sync::LazyLock;

use fancy_regex::Regex;

use crate::util::{basename, fnmatch};

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

pub const SEVERITIES: [&str; 3] = ["low", "med", "high"];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    Low,
    Med,
    High,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Low => "low",
            Severity::Med => "med",
            Severity::High => "high",
        }
    }

    pub fn parse(s: &str) -> Option<Severity> {
        match s {
            "low" => Some(Severity::Low),
            "med" => Some(Severity::Med),
            "high" => Some(Severity::High),
            _ => None,
        }
    }
}

pub const DEFAULT_PATHS: [&str; 7] = ["/home", "/root", "/etc", "/opt", "/var/www", "/srv", "/tmp"];
pub const DEFAULT_ENTROPY: f64 = 3.5;
pub const DEFAULT_MAX_SIZE_MB: f64 = 5.0;
pub const BINARY_SNIFF_BYTES: usize = 8192;
pub const MAX_KEY_LINES: usize = 400;
pub const CONTEXT_WIDTH: usize = 120;
pub const CONTEXT_WINDOW: usize = 3; // lines either side for context_keywords

pub const SKIP_ABS_DIRS: &[&str] = &["/proc", "/sys", "/dev", "/run"];
pub const SKIP_DIR_NAMES: &[&str] = &[
    "node_modules",
    "__pycache__",
    "venv",
    ".venv",
    ".tox",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    "site-packages", // installed libraries: full of documented example keys
    "dist-packages",
];

/// Hidden directories that are always entered, even with --no-hidden.
pub const HIGH_VALUE_DIRS: &[&str] = &[
    ".aws", ".azure", ".config", ".docker", ".kube", ".ssh", ".gnupg",
];

pub const SKIP_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".tif", ".tiff", ".psd", ".svgz",
    ".mp3", ".mp4", ".m4a", ".avi", ".mkv", ".mov", ".wav", ".flac", ".ogg", ".webm", ".zip",
    ".gz", ".tgz", ".bz2", ".xz", ".zst", ".7z", ".rar", ".tar", ".jar", ".war", ".whl", ".egg",
    ".so", ".o", ".a", ".dll", ".exe", ".bin", ".pyc", ".pyo", ".class", ".wasm", ".woff",
    ".woff2", ".ttf", ".otf", ".eot", ".iso", ".img", ".qcow2", ".vmdk", ".vdi", ".deb", ".rpm",
    ".apk", ".pdf", ".sqlite", ".sqlite3", ".db",
];

pub const HISTORY_FILES: &[&str] = &[
    ".bash_history",
    ".zsh_history",
    ".sh_history",
    ".history",
    ".python_history",
    ".mysql_history",
    ".psql_history",
    ".sqlite_history",
    ".rediscli_history",
    ".node_repl_history",
];

pub const HIGH_VALUE_GLOBS: &[&str] = &[
    ".env",
    ".env.*",
    "*.env",
    "*.conf",
    "*.cnf",
    "*.ini",
    "*.yaml",
    "*.yml",
    "*.json",
    "*.xml",
    "*.properties",
    "*.toml",
    "*.tfvars",
    "*.tfstate",
    "wp-config.php",
    "config.php",
    "settings.py",
    "database.yml",
    "appsettings*.json",
    "web.config",
    "credentials",
    ".git-credentials",
    ".netrc",
    "_netrc",
    ".pgpass",
    ".my.cnf",
    ".npmrc",
    ".pypirc",
    ".htpasswd",
    "shadow",
    "shadow-",
    "gshadow",
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "*.pem",
    "*.key",
    "*.ppk",
    "*.kdbx",
    "*.bak",
    "*.old",
    "*.orig",
    "*.swp",
    "*.swo",
    "*~",
    "*.save",
];

pub const HIGH_VALUE_PATH_PARTS: &[&str] = &[
    "/.aws/",
    "/.azure/",
    "/.config/gcloud/",
    "/.docker/",
    "/.kube/",
    "/.ssh/",
];

/// Files where an unquoted value after `password =` is code, not a literal.
pub const CODE_EXTENSIONS: &[&str] = &[
    ".py", ".pyi", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".php", ".rb", ".go",
    ".java", ".kt", ".kts", ".scala", ".groovy", ".cs", ".rs", ".c", ".h", ".cc", ".cpp", ".hpp",
    ".swift", ".lua", ".pl", ".pm", ".dart",
];

pub const VIM_SWAP_EXTENSIONS: &[&str] = &[".swp", ".swo", ".swn"];

// ---------------------------------------------------------------------------
// Data types
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleKind {
    Secret,
    PrivateKey,
    PuttyKey,
}

pub struct Rule {
    pub id: &'static str,
    pub name: &'static str,
    pub regex: Regex,
    pub severity: Severity,
    pub entropy_min: Option<f64>,
    pub context_keywords: &'static [&'static str],
    pub prefilter: &'static [&'static str],
    pub file_globs: &'static [&'static str],
    pub generic: bool,
    pub strict: bool,
    pub kind: RuleKind,
}

impl std::fmt::Debug for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Rule")
            .field("id", &self.id)
            .field("severity", &self.severity)
            .finish()
    }
}

/// Flags a file by name only; its contents are never read.
pub struct FileRule {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: Severity,
    pub globs: &'static [&'static str],
    pub path_contains: Option<&'static str>,
}

pub struct RuleBuilder {
    pub id: &'static str,
    pub name: &'static str,
    pub pattern: String,
    pub severity: Severity,
    pub entropy_min: Option<f64>,
    pub context_keywords: &'static [&'static str],
    pub prefilter: &'static [&'static str],
    pub file_globs: &'static [&'static str],
    pub generic: bool,
    pub strict: bool,
    pub kind: RuleKind,
}

impl RuleBuilder {
    fn build(self) -> Rule {
        let regex = Regex::new(&self.pattern)
            .unwrap_or_else(|e| panic!("bad rule regex {}: {}", self.id, e));
        Rule {
            id: self.id,
            name: self.name,
            regex,
            severity: self.severity,
            entropy_min: self.entropy_min,
            context_keywords: self.context_keywords,
            prefilter: self.prefilter,
            file_globs: self.file_globs,
            generic: self.generic,
            strict: self.strict,
            kind: self.kind,
        }
    }
}

/// A value that may be single-, double- or back-quoted (quotes stripped later).
pub const Q: &str = r#"(?:'[^'\n]+'|"[^"\n]+"|[^\s'"]+)"#;

pub const GENERIC_KEYS: &str = r"(?:pass(?:word|wd|wort|phrase)?|pwd|secret|token|api_?key|apikey|access_?key|auth_?key|private_?key|client_?secret|credentials?)";

fn b(
    id: &'static str,
    name: &'static str,
    pattern: impl Into<String>,
    severity: Severity,
) -> RuleBuilder {
    RuleBuilder {
        id,
        name,
        pattern: pattern.into(),
        severity,
        entropy_min: None,
        context_keywords: &[],
        prefilter: &[],
        file_globs: &[],
        generic: false,
        strict: false,
        kind: RuleKind::Secret,
    }
}

impl RuleBuilder {
    fn entropy(mut self, v: f64) -> Self {
        self.entropy_min = Some(v);
        self
    }
    fn context(mut self, v: &'static [&'static str]) -> Self {
        self.context_keywords = v;
        self
    }
    fn pre(mut self, v: &'static [&'static str]) -> Self {
        self.prefilter = v;
        self
    }
    fn globs(mut self, v: &'static [&'static str]) -> Self {
        self.file_globs = v;
        self
    }
    fn generic(mut self) -> Self {
        self.generic = true;
        self
    }
    fn strict(mut self) -> Self {
        self.strict = true;
        self
    }
    fn kind(mut self, v: RuleKind) -> Self {
        self.kind = v;
        self
    }
}

// ---------------------------------------------------------------------------
// Rules (priority order matters)
// ---------------------------------------------------------------------------

pub static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Severity::{High, Med};
    let rules = vec![
        // --- keys --------------------------------------------------------- //
        b(
            "private-key",
            "Private key",
            r"-----BEGIN (?P<s>(?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?)-----",
            High,
        )
        .pre(&["private key"])
        .kind(RuleKind::PrivateKey),
        b(
            "putty-key",
            "PuTTY private key",
            r"^PuTTY-User-Key-File-\d+:\s*(?P<s>\S+)",
            High,
        )
        .pre(&["putty-user-key-file"])
        .kind(RuleKind::PuttyKey),
        // --- vendor tokens ------------------------------------------------ //
        b(
            "aws-access-key",
            "AWS access key ID",
            r"(?<![A-Z0-9])(?P<s>(?:AKIA|ASIA)[A-Z0-9]{16})(?![A-Z0-9])",
            High,
        )
        .pre(&["akia", "asia"]),
        b(
            "aws-secret-key",
            "AWS secret access key",
            r#"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*(?::|=>?)\s*[\"']?(?P<s>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])"#,
            High,
        )
        .pre(&["secret"]),
        b(
            "aws-secret-near-key",
            "Possible AWS secret key (near AWS context)",
            r#"(?<=[=:"',|\s])(?=[A-Za-z0-9/+]*[a-z])(?=[A-Za-z0-9/+]*[A-Z]{2})(?=[A-Za-z/+]*[0-9])(?P<s>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=._-])"#,
            High,
        )
        .entropy(4.2)
        .context(&["akia", "asia", "aws"])
        .strict(),
        b(
            "github-token",
            "GitHub token",
            r"(?<![A-Za-z0-9_])(?P<s>gh[pousr]_[A-Za-z0-9]{36,255})(?![A-Za-z0-9_])",
            High,
        )
        .pre(&["ghp_", "gho_", "ghu_", "ghs_", "ghr_"]),
        b(
            "github-pat",
            "GitHub fine-grained PAT",
            r"(?P<s>github_pat_[A-Za-z0-9_]{60,255})",
            High,
        )
        .pre(&["github_pat_"]),
        b(
            "gitlab-pat",
            "GitLab personal access token",
            r"(?P<s>glpat-[A-Za-z0-9_-]{20,})",
            High,
        )
        .pre(&["glpat-"]),
        b(
            "slack-token",
            "Slack token",
            r"(?<![A-Za-z0-9-])(?P<s>xox[abeprs]-[A-Za-z0-9-]{10,250})",
            High,
        )
        .pre(&["xoxa-", "xoxb-", "xoxe-", "xoxp-", "xoxr-", "xoxs-"]),
        b(
            "slack-webhook",
            "Slack webhook URL",
            r"(?P<s>https://hooks\.slack\.com/(?:services|workflows)/[A-Za-z0-9+/_-]{20,})",
            Med,
        )
        .pre(&["hooks.slack.com"]),
        b(
            "discord-bot-token",
            "Discord bot token",
            r"(?<![A-Za-z0-9_-])(?P<s>[MNO][A-Za-z0-9_-]{23,27}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,40})(?![A-Za-z0-9_-])",
            High,
        )
        .context(&["discord", "bot", "token"]),
        b(
            "discord-webhook",
            "Discord webhook URL",
            r"(?P<s>https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]{50,})",
            Med,
        )
        .pre(&["discord"]),
        b(
            "stripe-secret",
            "Stripe live secret key",
            r"(?<![A-Za-z0-9])(?P<s>(?:sk|rk)_live_[A-Za-z0-9]{20,247})",
            High,
        )
        .pre(&["sk_live_", "rk_live_"]),
        b(
            "google-api-key",
            "Google API key",
            r"(?P<s>AIza[0-9A-Za-z_-]{35})(?![0-9A-Za-z_-])",
            High,
        )
        .pre(&["aiza"]),
        b(
            "gcp-service-account",
            "GCP service account key",
            r#""private_key_id"\s*:\s*"(?P<s>[a-f0-9]{40})""#,
            High,
        )
        .pre(&["private_key_id"]),
        b(
            "openai-key",
            "OpenAI API key",
            r"(?P<s>sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}T3BlbkFJ[A-Za-z0-9_-]{20,})",
            High,
        )
        .pre(&["t3blbkfj"]),
        b(
            "anthropic-key",
            "Anthropic API key",
            r"(?P<s>sk-ant-(?:api|admin)\d{2}-[A-Za-z0-9_-]{80,120})",
            High,
        )
        .pre(&["sk-ant-"]),
        b(
            "sendgrid-key",
            "SendGrid API key",
            r"(?P<s>SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})",
            High,
        )
        .pre(&["sg."]),
        b(
            "npm-token",
            "npm access token",
            r"(?<![A-Za-z0-9_])(?P<s>npm_[A-Za-z0-9]{36})(?![A-Za-z0-9])",
            High,
        )
        .pre(&["npm_"]),
        b(
            "npmrc-auth",
            "npm registry auth",
            r#"(?:^|:)_auth(?:Token)?\s*=\s*(?P<s>[^\s'\"]{8,})"#,
            High,
        )
        .pre(&["_auth"])
        .globs(&[".npmrc", "*.npmrc", "npmrc"])
        .strict(),
        b(
            "jwt",
            "JSON Web Token",
            r"(?<![A-Za-z0-9_-])(?P<s>eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{16,})",
            Med,
        )
        .pre(&["eyj"]),
        // --- more cloud / SaaS tokens ------------------------------------- //
        b(
            "cloudflare-api-token",
            "Cloudflare API token",
            r#"(?i)\b(?:cloudflare|cf)_(?:api_?)?(?:token|key)\b["']?\s*[:=]\s*["']?(?P<s>[A-Za-z0-9_-]{40})["']?"#,
            High,
        )
        .pre(&["cloudflare", "cf_api", "cf_token", "cf_key"]),
        b(
            "cloudflare-global-key",
            "Cloudflare global API key",
            r#"(?i)\b(?:x-auth-key|cloudflare(?:_global)?_?(?:api_?)?key|cf_global_key)\b["']?\s*[:=]\s*["']?(?P<s>[a-f0-9]{37})(?![a-f0-9])["']?"#,
            High,
        )
        .pre(&["x-auth-key", "cloudflare", "cf_global"]),
        b(
            "digitalocean-token",
            "DigitalOcean access token",
            r"(?<![A-Za-z0-9_])(?P<s>do[por]_v1_[a-f0-9]{64})(?![A-Za-z0-9_])",
            High,
        )
        .pre(&["dop_v1_", "doo_v1_", "dor_v1_"]),
        b(
            "twilio-api-key",
            "Twilio API key",
            r"(?i)\btwilio(?:\b|_)[^\n]{0,100}?(?P<s>SK[0-9a-f]{32})(?![0-9a-f])",
            High,
        )
        .pre(&["twilio"]),
        b(
            "twilio-auth-token",
            "Twilio auth token",
            r#"(?i)\btwilio(?:\b|_)[^\n]{0,100}?(?:auth[_-]?token|token)\b["']?\s*[:=]\s*["']?(?P<s>[0-9a-f]{32})(?![0-9a-f])"#,
            High,
        )
        .pre(&["twilio"]),
        b(
            "mailgun-key",
            "Mailgun API key",
            r"(?<![A-Za-z0-9_-])(?P<s>key-[A-Za-z0-9]{32})(?![A-Za-z0-9_-])",
            High,
        )
        .pre(&["key-"])
        .entropy(3.0),
        b(
            "heroku-api-key",
            "Heroku API key",
            r"(?i)\bheroku(?:\b|_)[^\n]{0,100}?(?P<s>[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12})(?![0-9a-f])",
            High,
        )
        .pre(&["heroku"]),
        b(
            "hashicorp-vault-token",
            "HashiCorp Vault token",
            r"(?<![A-Za-z0-9_-])(?P<s>hv[sbr]\.[A-Za-z0-9_-]{24,})(?![A-Za-z0-9_-])",
            High,
        )
        .pre(&["hvs.", "hvb.", "hvr."]),
        b(
            "vault-legacy-token",
            "HashiCorp Vault legacy token",
            r"(?i)\bvault(?:\b|_)[^\n]{0,80}?(?P<s>s\.[A-Za-z0-9]{24})(?![A-Za-z0-9])",
            High,
        )
        .pre(&["vault"]),
        b(
            "pypi-token",
            "PyPI API token",
            r"(?<![A-Za-z0-9_-])(?P<s>pypi-[A-Za-z0-9_-]{50,}={0,2})(?![A-Za-z0-9_=-])",
            High,
        )
        .pre(&["pypi-"]),
        b(
            "datadog-api-key",
            "Datadog API key",
            r#"(?i)\b(?:datadog|dd)_api_?key\b["']?\s*[:=]\s*["']?(?P<s>[a-f0-9]{32})["']?"#,
            High,
        )
        .pre(&["datadog", "dd_api"]),
        b(
            "datadog-app-key",
            "Datadog application key",
            r#"(?i)\b(?:datadog|dd)_app_?key\b["']?\s*[:=]\s*["']?(?P<s>[a-f0-9]{40})["']?"#,
            High,
        )
        .pre(&["datadog", "dd_app"]),
        b(
            "linear-api-key",
            "Linear API key",
            r"(?<![A-Za-z0-9_])(?P<s>lin_api_[A-Za-z0-9]{40})(?![A-Za-z0-9_])",
            High,
        )
        .pre(&["lin_api_"]),
        b(
            "shopify-token",
            "Shopify access token",
            r"(?i)(?<![A-Za-z0-9_])(?P<s>shp(?:at|ca|pa|ss)_[a-f0-9]{32})(?![A-Za-z0-9_])",
            High,
        )
        .pre(&["shpat_", "shpca_", "shppa_", "shpss_"]),
        b(
            "telegram-bot-token",
            "Telegram bot token",
            r"(?<![0-9A-Za-z_-])(?P<s>\d{8,10}:[A-Za-z0-9_-]{35})(?![A-Za-z0-9_-])",
            High,
        ),
        b(
            "kubeconfig-client-key-data",
            "Kubernetes client key data",
            r#"(?i)\bclient-key-data\b["']?\s*[:=]\s*["']?(?P<s>LS0t[A-Za-z0-9+/=]{40,})["']?"#,
            High,
        )
        .pre(&["client-key-data"]),
        // --- URLs with embedded credentials ------------------------------- //
        b(
            "connection-string",
            "Database/queue connection string with password",
            r#"(?i)(?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|rediss?|amqps?|mssql|sqlserver|ldaps?|s?ftp|smtps?)://[^:/\s'"@]*:(?P<s>[^@\s'"/]+)@[^\s'"/]+"#,
            High,
        )
        .pre(&[
            "sql://",
            "mariadb://",
            "postgres",
            "mongodb",
            "redis",
            "amqp",
            "sqlserver://",
            "ldap",
            "ftp://",
            "smtp",
        ])
        .strict(),
        b(
            "url-credentials",
            "URL with embedded credentials",
            r#"(?i)\bhttps?://[^:/\s'"@]+:(?P<s>[^@\s'"/]{3,})@[A-Za-z0-9.-]+"#,
            High,
        )
        .pre(&["://"])
        .strict(),
        b(
            "basic-auth-header",
            "HTTP Basic auth header",
            r#"(?i)authorization["']?\s*[:=]\s*["']?basic\s+(?P<s>[A-Za-z0-9+/]{12,}={0,2})"#,
            High,
        )
        .pre(&["basic"]),
        b(
            "bearer-token",
            "HTTP Bearer token",
            r"(?i)\bbearer\s+(?P<s>[A-Za-z0-9._~+/-]{20,}=*)",
            Med,
        )
        .pre(&["bearer"])
        .strict(),
        // --- shell history / command lines -------------------------------- //
        b(
            "mysql-cli-password",
            "MySQL password on command line",
            format!(r#"\bmysql(?:dump|admin|import|show)?\b[^\n|;&]*?\s-p(?P<s>{})"#, Q),
            High,
        )
        .pre(&["mysql"]),
        b(
            "sshpass",
            "sshpass password",
            format!(r#"\bsshpass\b[^\n|;&]*?\s-p\s*(?P<s>{})"#, Q),
            High,
        )
        .pre(&["sshpass"]),
        b(
            "curl-basic-auth",
            "curl user:password",
            r#"\bcurl\b[^\n|;&]*?\s(?:-u|--user)\s*['"]?[^:\s'"]+:(?P<s>[^\s'"]+)"#,
            High,
        )
        .pre(&["curl"]),
        b(
            "smb-user-password",
            "user%password on command line",
            r#"(?:\s-U|--user(?:name)?)[=\s]+['"]?[^%\s'"]+%(?P<s>[^\s'"]+)"#,
            High,
        )
        .pre(&["-u", "--user"]),
        b(
            "sudo-stdin-password",
            "Password piped into sudo -S",
            format!(
                r#"\becho\s+(?:-n\s+)?(?P<s>{})\s*\|\s*sudo\s+(?:-\w+\s+)*-S"#,
                Q
            ),
            High,
        )
        .pre(&["sudo"]),
        b(
            "sql-identified-by",
            "SQL password (IDENTIFIED BY)",
            r#"(?i)\b(?:user|role|login)\b.*?\bidentified\s+(?:with\s+\w+\s+)?by\s+(?P<s>'[^'\n]+'|"[^"\n]+")"#,
            High,
        )
        .pre(&["identified"])
        .strict(),
        b(
            "sql-password-literal",
            "SQL password literal",
            r#"(?i)\b(?:encrypted\s+)?password\s+(?P<s>'[^'\n]{4,}')"#,
            Med,
        )
        .pre(&["password '"])
        .strict(),
        b(
            "cli-password-flag",
            "--password flag",
            r#"(?<![\w-])--(?:db-?|http-|ftp-|admin-|bind-|root-)?pass(?:word|wd)?(?:=|\s+)(?P<s>'[^'\n]+'|"[^"\n]+"|[^\s'"-][^\s'"]*)"#,
            Med,
        )
        .pre(&[
            "--pass",
            "--db-pass",
            "--dbpass",
            "--http-pass",
            "--ftp-pass",
            "--admin-pass",
            "--bind-pass",
            "--root-pass",
        ])
        .strict(),
        // --- specific credential files ------------------------------------ //
        b(
            "docker-auth",
            "Docker registry auth",
            r#""auth"\s*:\s*"(?P<s>[A-Za-z0-9+/]{12,}={0,2})""#,
            High,
        )
        .pre(&[r#""auth""#]),
        b(
            "netrc-password",
            ".netrc password",
            r"\bpassword\s+(?P<s>\S+)",
            High,
        )
        .pre(&["password"])
        .globs(&[".netrc", "_netrc"])
        .strict(),
        b(
            "pgpass-entry",
            ".pgpass password",
            r"^[^:#\s][^:]*:(?:\d+|\*):[^:]+:[^:]+:(?P<s>.+)$",
            High,
        )
        .globs(&[".pgpass", "pgpass.conf"]),
        b(
            "unix-password-hash",
            "Password hash (shadow/htpasswd)",
            r"^[A-Za-z0-9._-]+:(?P<s>\$(?:1|2[abxy]?|5|6|y|gy|7|apr1|sha1|argon2id?|argon2i)\$[^:\s]+)(?::|$)",
            High,
        )
        .pre(&[
            "$1$", "$2", "$5$", "$6$", "$y$", "$gy$", "$7$", "$apr1$", "$sha1$", "$argon2",
        ]),
        // --- generic keyword = value (lowest priority) -------------------- //
        b(
            "php-define-secret",
            "PHP define() secret",
            r#"define\(\s*['"](?P<k>\w*(?i:password|pass|key|secret|salt|token)\w*)['"]\s*,\s*(?P<s>'[^'\n]{4,}'|"[^"\n]{4,}")"#,
            Med,
        )
        .pre(&["define"])
        .generic(),
        b(
            "xml-secret",
            "XML secret element",
            r"(?i)<(?P<k>(?:\w+:)?(?:password|passwd|pwd|secret|api_?key|access_?key|token|client_?secret))\b[^>]*>(?P<s>[^<\n]{4,})</",
            Med,
        )
        .pre(&[
            "password>",
            "passwd>",
            "pwd>",
            "secret>",
            "key>",
            "token>",
        ])
        .generic(),
        b(
            "generic-secret",
            "Generic secret assignment",
            format!(
                r#"(?i){}(?:_?key)?[\"']?\s*(?::=|=>|:|=)\s*(?P<s>\"[^\"\n]{{6,200}}\"|'[^'\n]{{6,200}}'|`[^`\n]{{6,200}}`|[^\s\"'`;&<>,]{{6,200}})"#,
                GENERIC_KEYS
            ),
            Med,
        )
        .pre(&["pass", "pwd", "secret", "token", "key", "cred"])
        .generic(),
    ];
    rules.into_iter().map(RuleBuilder::build).collect()
});

pub static FILE_RULES: LazyLock<Vec<FileRule>> = LazyLock::new(|| {
    vec![
        FileRule {
            id: "keepass-db",
            name: "KeePass database",
            severity: Severity::Med,
            globs: &["*.kdbx", "*.kdb"],
            path_contains: None,
        },
        FileRule {
            id: "keystore",
            name: "PKCS#12 / Java keystore",
            severity: Severity::Med,
            globs: &["*.p12", "*.pfx", "*.jks", "*.keystore"],
            path_contains: None,
        },
        FileRule {
            id: "gcloud-credential-db",
            name: "gcloud credential database",
            severity: Severity::High,
            globs: &["credentials.db", "access_tokens.db"],
            path_contains: Some("/gcloud/"),
        },
    ]
});

// ---------------------------------------------------------------------------
// File classification helpers
// ---------------------------------------------------------------------------

pub fn match_file_rule(path: &str) -> Option<&'static FileRule> {
    let base = basename(path);
    FILE_RULES.iter().find(|fr| {
        fr.globs.iter().any(|g| fnmatch(base, g))
            && fr.path_contains.map(|c| path.contains(c)).unwrap_or(true)
    })
}

pub fn is_high_value(path: &str) -> bool {
    let base = basename(path);
    if HISTORY_FILES.contains(&base) {
        return true;
    }
    if HIGH_VALUE_GLOBS.iter().any(|g| fnmatch(base, g)) {
        return true;
    }
    HIGH_VALUE_PATH_PARTS.iter().any(|part| path.contains(part))
}
