//! Integration tests for the credsweep library.
//! Every secret here is fake.

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use credsweep::banner::render_banner;
use credsweep::output::finding_view;
use credsweep::rules::{RuleKind, Severity, DEFAULT_ENTROPY, RULES};
use credsweep::scan::{scan_file, scan_text, Config, Finding};
use credsweep::util::{mask, shannon_entropy};
use credsweep::walk::{iter_files, Stats};
use credsweep::VERSION;

const AWS_KEY: &str = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const GH_TOKEN: &str = "ghp_FAKE0123456789abcdefFAKEghijklmnopqr";
const FAKE62: &str = "FAKEa1b2c3d4e5f6g7h8i9j0kLmNoPqRsTuVwXyZFAKEq9w8e7r6t5y4u3i2o1";

// Vendor token prefixes are assembled at runtime so repository secret scanners do not
// mistake these obviously fake test values for real credentials.
fn fake_gitlab_pat() -> String {
    format!("glpat-{}", "FAKEa1B2c3D4e5F6g7H8")
}

fn fake_slack_token() -> String {
    format!("xoxb-{}", "1234567890-9876543210-FAKEa1B2c3D4e5F6")
}

fn fake_stripe_key() -> String {
    format!("sk_live_{}", "FAKEa1B2c3D4e5F6g7H8i9J0")
}

fn fake_google_api_key() -> String {
    format!("AIza{}", "SyFAKE-a1B2c3D4e5F6g7H8i9J0k1L2m3N4")
}

fn fake_openai_key() -> String {
    format!(
        "sk-proj-{}T3BlbkFJ{}",
        "FAKEa1B2c3D4e5F6g7H8", "FAKEz9Y8x7W6v5U4t3S2"
    )
}

fn fake_sendgrid_key() -> String {
    format!(
        "SG.{}.{}",
        "FAKEa1B2c3D4e5F6g7H8i9", "FAKEz9Y8x7W6v5U4t3S2r1Q0p9O8n7M6l5K4j3I2h1G"
    )
}

fn fake_npm_token() -> String {
    format!("npm_{}", "FAKEa1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6")
}

fn fake_cloudflare_token() -> String {
    "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0".to_string()
}

fn fake_cloudflare_global_key() -> String {
    "0f1e2d3c4b5a69788796a5b4c3d2e1f0abc12".to_string()
}

fn fake_digitalocean_token() -> String {
    format!("do{}_v1_{}", "p", "a1b2c3d4e5f60718".repeat(4))
}

fn fake_twilio_api_key() -> String {
    format!("SK{}", "0123456789abcdef0123456789abcdef")
}

fn fake_twilio_auth_token() -> String {
    "fedcba9876543210fedcba9876543210".to_string()
}

fn fake_mailgun_key() -> String {
    format!("key-{}", "m9Kd2Qw7Xz4Vb8Np1Rt6Hy3Ls0Jf5Gc2")
}

fn fake_heroku_api_key() -> String {
    "8c1f6b2e-4d3a-4f8e-9b7c-2a1d0e9f8b7c".to_string()
}

fn fake_vault_token() -> String {
    format!(
        "hvs.{}",
        "CAESFakeVaultTokenAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    )
}

fn fake_vault_legacy_token() -> String {
    format!("s.{}", "AbCdEfGh12345678IjKlMnOp")
}

fn fake_pypi_token() -> String {
    format!(
        "pypi-{}",
        "AgEIcHlwaS5vcmcFAKEtokenAbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    )
}

fn fake_datadog_api_key() -> String {
    "a1b2c3d4e5f60718293a4b5c6d7e8f90".to_string()
}

fn fake_datadog_app_key() -> String {
    "0f1e2d3c4b5a69788796a5b4c3d2e1f0abcdef12".to_string()
}

fn fake_linear_api_key() -> String {
    format!("lin_api_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8S9t0")
}

fn fake_shopify_token() -> String {
    format!("shpat_{}", "a1b2c3d4e5f60718293a4b5c6d7e8f90")
}

fn fake_telegram_bot_token() -> String {
    format!(
        "{}{}{}",
        "1234567890", ":", "AAHfakeTelegramBotTokenAbCdEfGhIjKl"
    )
}

fn fake_kubeconfig_client_key_data() -> String {
    format!("LS0t{}", "LS1GQUtFLVBLRVktREFUQQ".repeat(3))
}

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn fixtures() -> PathBuf {
    root().join("tests/fixtures")
}

fn scan(text: &str, path: &str) -> Vec<Finding> {
    scan_text(text, path, DEFAULT_ENTROPY)
}

fn ids(text: &str, path: &str) -> Vec<String> {
    scan(text, path).iter().map(|f| f.rule_id.clone()).collect()
}

fn values(text: &str, path: &str) -> Vec<String> {
    scan(text, path).iter().map(|f| f.secret.clone()).collect()
}

fn b64(bytes: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[((n >> 18) & 63) as usize] as char);
        out.push(T[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

// ---------------------------------------------------------------------------
// Per-rule: one true positive, one placeholder/negative that must NOT match
// (rule_id, filename, positive line, expected secret, negative line)
// ---------------------------------------------------------------------------

fn rule_cases() -> Vec<(&'static str, &'static str, String, String, String)> {
    vec![
        (
            "aws-access-key",
            "x.ini",
            format!("key_id = {}", AWS_KEY),
            AWS_KEY.to_string(),
            "key_id = AKIAXXXXXXXXXXXXXXXX".to_string(),
        ),
        (
            "aws-secret-key",
            "credentials",
            format!("aws_secret_access_key = {}", AWS_SECRET),
            AWS_SECRET.to_string(),
            "aws_secret_access_key = ****************************************".to_string(),
        ),
        (
            "aws-secret-near-key",
            "deploy.sh",
            "# aws prod\nexport S=Zq8Lr2Vx9Tk4Mw7Pn3Bc6Hd1Fg5Js0Ya2Ue8RoAA".to_string(),
            "Zq8Lr2Vx9Tk4Mw7Pn3Bc6Hd1Fg5Js0Ya2Ue8RoAA".to_string(),
            "# aws commit\nref 3f786850e387550fdab836ed7e6dc881de23001b".to_string(),
        ),
        (
            "github-token",
            "x.txt",
            format!("token {}", GH_TOKEN),
            GH_TOKEN.to_string(),
            format!("token ghp_{}", "x".repeat(36)),
        ),
        (
            "github-pat",
            "x.txt",
            format!("github_pat_{}Zz9Yy8Xx7Ww6Vv5Uu4", FAKE62),
            format!("github_pat_{}Zz9Yy8Xx7Ww6Vv5Uu4", FAKE62),
            format!("github_pat_{}", "x".repeat(70)),
        ),
        (
            "gitlab-pat",
            "x.txt",
            fake_gitlab_pat(),
            fake_gitlab_pat(),
            format!("glpat-{}", "X".repeat(20)),
        ),
        (
            "slack-token",
            "x.txt",
            fake_slack_token(),
            fake_slack_token(),
            "xoxb-XXXXXXXXXXXX".to_string(),
        ),
        (
            "slack-webhook",
            "x.txt",
            "url: https://hooks.slack.com/services/T0FAKE01/B0FAKE02/FakeFakeHook123".to_string(),
            "https://hooks.slack.com/services/T0FAKE01/B0FAKE02/FakeFakeHook123".to_string(),
            "url: https://hooks.slack.com/services/".to_string(),
        ),
        (
            "discord-bot-token",
            "bot.cfg",
            "discord_token: MTAxFAKEaXRzQm90VG9rZW4x.GhFaKe.FAKEsIgNaTuReAbCdEfGhIjKlMnOp1".to_string(),
            "MTAxFAKEaXRzQm90VG9rZW4x.GhFaKe.FAKEsIgNaTuReAbCdEfGhIjKlMnOp1".to_string(),
            "version: MTAxFAKEaXRzQm90VG9rZW4x.GhFaKe.FAKEsIgNaTuReAbCdEfGhIjKlMnOp1".to_string(),
        ),
        (
            "discord-webhook",
            "x.txt",
            "https://discord.com/api/webhooks/123456789012345678/FAKEaB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7sU9wY1aB3dE5gH7jK9mN1pQ3".to_string(),
            "https://discord.com/api/webhooks/123456789012345678/FAKEaB3dE5gH7jK9mN1pQ3sT5vX7zA9cE1gI3kM5oQ7sU9wY1aB3dE5gH7jK9mN1pQ3".to_string(),
            "https://discord.com/api/webhooks/123/short".to_string(),
        ),
        (
            "stripe-secret",
            "x.txt",
            format!("stripe = {}", fake_stripe_key()),
            fake_stripe_key(),
            format!("stripe = sk_live_{}", "x".repeat(24)),
        ),
        (
            "google-api-key",
            "x.txt",
            format!("key={}", fake_google_api_key()),
            fake_google_api_key(),
            format!("key=AIza{}", "X".repeat(35)),
        ),
        (
            "gcp-service-account",
            "sa.json",
            "\"private_key_id\": \"0f1e2d3c4b5a69788796a5b4c3d2e1f0abcdef12\",".to_string(),
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0abcdef12".to_string(),
            format!("\"private_key_id\": \"{}\",", "0".repeat(40)),
        ),
        (
            "openai-key",
            "x.txt",
            fake_openai_key(),
            fake_openai_key(),
            format!("sk-proj-{}T3BlbkFJ{}", "x".repeat(20), "x".repeat(20)),
        ),
        (
            "anthropic-key",
            "x.txt",
            format!("sk-ant-api03-{}{}", FAKE62, "FAKEa1B2c3D4e5F6g7H8i9J0"),
            format!("sk-ant-api03-{}{}", FAKE62, "FAKEa1B2c3D4e5F6g7H8i9J0"),
            format!("sk-ant-api03-{}", "x".repeat(90)),
        ),
        (
            "sendgrid-key",
            "x.txt",
            fake_sendgrid_key(),
            fake_sendgrid_key(),
            format!("SG.{}.{}", "x".repeat(22), "x".repeat(43)),
        ),
        (
            "npm-token",
            "x.txt",
            fake_npm_token(),
            fake_npm_token(),
            format!("npm_{}", "0".repeat(36)),
        ),
        (
            "npmrc-auth",
            ".npmrc",
            "//registry.npmjs.org/:_authToken=Fk9Qw2Lp7Zx3Vb8N".to_string(),
            "Fk9Qw2Lp7Zx3Vb8N".to_string(),
            "//registry.npmjs.org/:_authToken=${NPM_TOKEN}".to_string(),
        ),
        (
            "jwt",
            "x.txt",
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureAbCdEf123".to_string(),
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJmYWtlIn0.FAKEsignatureAbCdEf123".to_string(),
            "eyJ...eyJ...".to_string(),
        ),
        (
            "connection-string",
            "x.yml",
            "url: mongodb+srv://svc:Fk9Qw2Lp7@cluster0.internal/db".to_string(),
            "Fk9Qw2Lp7".to_string(),
            "url: postgres://user:password@localhost/db".to_string(),
        ),
        (
            "url-credentials",
            ".git-credentials",
            "https://bob:FakeT0ken9@git.internal".to_string(),
            "FakeT0ken9".to_string(),
            "https://user:<token>@git.internal".to_string(),
        ),
        (
            "basic-auth-header",
            "x.txt",
            format!("Authorization: Basic {}", b64(b"admin:FakePass9")),
            b64(b"admin:FakePass9"),
            "Authorization: Basic xxxxxxxxxxxxxxxx".to_string(),
        ),
        (
            "bearer-token",
            "x.txt",
            "-H 'Authorization: Bearer FakeBearer9a8b7c6d5e4f'".to_string(),
            "FakeBearer9a8b7c6d5e4f".to_string(),
            "-H 'Authorization: Bearer <YOUR_TOKEN_HERE_PLEASE>'".to_string(),
        ),
        (
            "mysql-cli-password",
            ".bash_history",
            "mysql -u root -pFk9Qw2Lp db".to_string(),
            "Fk9Qw2Lp".to_string(),
            "mysql -u root -p$MYSQL_PWD db".to_string(),
        ),
        (
            "sshpass",
            ".bash_history",
            "sshpass -p 'Fk9 Qw2Lp' ssh h".to_string(),
            "Fk9 Qw2Lp".to_string(),
            "sshpass -p ${PASS} ssh h".to_string(),
        ),
        (
            "curl-basic-auth",
            ".zsh_history",
            "curl -u admin:Fk9Qw2Lp http://h".to_string(),
            "Fk9Qw2Lp".to_string(),
            "curl -u admin:$PASS http://h".to_string(),
        ),
        (
            "smb-user-password",
            ".bash_history",
            "smbclient //h/c -U bob%Fk9Qw2Lp".to_string(),
            "Fk9Qw2Lp".to_string(),
            "smbclient //h/c -U bob%$SMBPASS".to_string(),
        ),
        (
            "sudo-stdin-password",
            ".bash_history",
            "echo 'Fk9Qw2Lp!' | sudo -S apt update".to_string(),
            "Fk9Qw2Lp!".to_string(),
            "echo $PW | sudo -S apt update".to_string(),
        ),
        (
            "sql-identified-by",
            ".mysql_history",
            "CREATE USER 'app'@'%' IDENTIFIED BY 'Fk9Qw2Lp';".to_string(),
            "Fk9Qw2Lp".to_string(),
            "CREATE USER 'app'@'%' IDENTIFIED BY 'changeme';".to_string(),
        ),
        (
            "sql-password-literal",
            ".psql_history",
            "ALTER ROLE app WITH PASSWORD 'Fk9Qw2Lp';".to_string(),
            "Fk9Qw2Lp".to_string(),
            "ALTER ROLE app WITH PASSWORD 'xxxxxxxx';".to_string(),
        ),
        (
            "cli-password-flag",
            ".bash_history",
            "mongosh --host h --password Fk9Qw2Lp".to_string(),
            "Fk9Qw2Lp".to_string(),
            "mongosh --host h --password <password>".to_string(),
        ),
        (
            "docker-auth",
            "config.json",
            format!("\"auth\": \"{}\"", b64(b"bob:FakeDockerPw9")),
            b64(b"bob:FakeDockerPw9"),
            "\"auth\": \"AAAAAAAAAAAAAAAA\"".to_string(),
        ),
        (
            "netrc-password",
            ".netrc",
            "machine h login bob password Fk9Qw2Lp".to_string(),
            "Fk9Qw2Lp".to_string(),
            "machine h login bob password changeme".to_string(),
        ),
        (
            "pgpass-entry",
            ".pgpass",
            "db.internal:5432:app:app:Fk9Qw2Lp".to_string(),
            "Fk9Qw2Lp".to_string(),
            "# host:port:db:user:pw".to_string(),
        ),
        (
            "unix-password-hash",
            "shadow",
            "bob:$6$FakeSalt$FakeHashAbCdEfGhIjKlMnOp:19000:0:99999:7:::".to_string(),
            "$6$FakeSalt$FakeHashAbCdEfGhIjKlMnOp".to_string(),
            "bob:!:19000:0:99999:7:::".to_string(),
        ),
        (
            "php-define-secret",
            "wp-config.php",
            "define( 'DB_PASSWORD', 'Fk9Qw2Lp!x' );".to_string(),
            "Fk9Qw2Lp!x".to_string(),
            "define( 'AUTH_KEY', 'put your unique phrase here' );".to_string(),
        ),
        (
            "xml-secret",
            "app.xml",
            "<password>Fk9Qw2Lp!x</password>".to_string(),
            "Fk9Qw2Lp!x".to_string(),
            "<password>${DB_PASS}</password>".to_string(),
        ),
        (
            "cloudflare-api-token",
            ".env",
            format!("CLOUDFLARE_API_TOKEN={}", fake_cloudflare_token()),
            fake_cloudflare_token(),
            "CLOUDFLARE_API_TOKEN=${CLOUDFLARE_API_TOKEN}".to_string(),
        ),
        (
            "cloudflare-global-key",
            ".env",
            format!("CLOUDFLARE_API_KEY={}", fake_cloudflare_global_key()),
            fake_cloudflare_global_key(),
            format!("CLOUDFLARE_API_KEY={}", "X".repeat(37)),
        ),
        (
            "digitalocean-token",
            ".env",
            format!("DIGITALOCEAN_TOKEN={}", fake_digitalocean_token()),
            fake_digitalocean_token(),
            format!("DIGITALOCEAN_TOKEN=dop_v1_{}", "0".repeat(64)),
        ),
        (
            "twilio-api-key",
            ".env",
            format!("TWILIO_API_KEY={}", fake_twilio_api_key()),
            fake_twilio_api_key(),
            format!("TWILIO_API_KEY=SK{}", "x".repeat(32)),
        ),
        (
            "twilio-auth-token",
            ".env",
            format!("TWILIO_AUTH_TOKEN={}", fake_twilio_auth_token()),
            fake_twilio_auth_token(),
            "TWILIO_AUTH_TOKEN=${TWILIO_AUTH_TOKEN}".to_string(),
        ),
        (
            "mailgun-key",
            ".env",
            format!("MAILGUN_API_KEY={}", fake_mailgun_key()),
            fake_mailgun_key(),
            format!("MAILGUN_API_KEY=key-{}", "x".repeat(32)),
        ),
        (
            "heroku-api-key",
            ".env",
            format!("HEROKU_API_KEY={}", fake_heroku_api_key()),
            fake_heroku_api_key(),
            "HEROKU_API_KEY=00000000-0000-4000-8000-000000000000".to_string(),
        ),
        (
            "hashicorp-vault-token",
            ".env",
            format!("VAULT_TOKEN={}", fake_vault_token()),
            fake_vault_token(),
            "VAULT_TOKEN=hvs.${VAULT_TOKEN}".to_string(),
        ),
        (
            "vault-legacy-token",
            "config.hcl",
            format!("VAULT_TOKEN={}", fake_vault_legacy_token()),
            fake_vault_legacy_token(),
            "VAULT_TOKEN=s.${VAULT_TOKEN}".to_string(),
        ),
        (
            "pypi-token",
            ".pypirc",
            format!("password = {}", fake_pypi_token()),
            fake_pypi_token(),
            format!("password = pypi-{}", "x".repeat(60)),
        ),
        (
            "datadog-api-key",
            ".env",
            format!("DD_API_KEY={}", fake_datadog_api_key()),
            fake_datadog_api_key(),
            "DD_API_KEY=${DD_API_KEY}".to_string(),
        ),
        (
            "datadog-app-key",
            ".env",
            format!("DD_APP_KEY={}", fake_datadog_app_key()),
            fake_datadog_app_key(),
            "DD_APP_KEY=${DD_APP_KEY}".to_string(),
        ),
        (
            "linear-api-key",
            ".env",
            format!("LINEAR_API_KEY={}", fake_linear_api_key()),
            fake_linear_api_key(),
            "LINEAR_API_KEY=lin_api_${LINEAR_API_KEY}".to_string(),
        ),
        (
            "shopify-token",
            ".env",
            format!("SHOPIFY_ACCESS_TOKEN={}", fake_shopify_token()),
            fake_shopify_token(),
            "SHOPIFY_ACCESS_TOKEN=shpat_${SHOPIFY_TOKEN}".to_string(),
        ),
        (
            "telegram-bot-token",
            ".env",
            format!("BOT_TOKEN={}", fake_telegram_bot_token()),
            fake_telegram_bot_token(),
            "BOT_TOKEN=1234567890:short".to_string(),
        ),
        (
            "kubeconfig-client-key-data",
            "kubeconfig",
            format!("client-key-data: {}", fake_kubeconfig_client_key_data()),
            fake_kubeconfig_client_key_data(),
            "client-key-data: LS0t${CLIENT_KEY_DATA}".to_string(),
        ),
        (
            "generic-secret",
            ".env",
            "DB_PASSWORD=Fk9#qL2vX7pZ".to_string(),
            "Fk9#qL2vX7pZ".to_string(),
            "DB_PASSWORD=changeme".to_string(),
        ),
    ]
}

#[test]
fn test_rule_true_positive() {
    for (rule_id, fname, positive, secret, _neg) in rule_cases() {
        let found: Vec<(String, String)> = scan(&positive, fname)
            .into_iter()
            .map(|f| (f.rule_id, f.secret))
            .collect();
        assert!(
            found.contains(&(rule_id.to_string(), secret.clone())),
            "rule {} should match {:?}, got {:?}",
            rule_id,
            positive,
            found
        );
    }
}

#[test]
fn test_rule_placeholder_not_matched() {
    for (rule_id, fname, _pos, _secret, negative) in rule_cases() {
        let got = ids(&negative, fname);
        assert!(
            !got.contains(&rule_id.to_string()),
            "rule {} must not match placeholder {:?}, got {:?}",
            rule_id,
            negative,
            got
        );
    }
}

#[test]
fn test_every_rule_has_a_case() {
    let tested: HashSet<&str> = rule_cases().iter().map(|c| c.0).collect();
    for r in RULES.iter() {
        if r.kind == RuleKind::Secret {
            assert!(tested.contains(r.id), "rule {} has no test case", r.id);
        }
    }
}

// ---------------------------------------------------------------------------
// Generic rule behaviour
// ---------------------------------------------------------------------------

#[test]
fn test_generic_placeholders_are_ignored() {
    let lines = [
        "password=changeme",
        "API_KEY=your_api_key",
        "token: ${GITHUB_TOKEN}",
        "secret = '<secret>'",
        "password: '********'",
        "PASSWORD=example123",
        "password: xxxxxxxx",
        "token_ttl: 360000000",
        "password: /run/secrets/db",
        "api_key: !vault |",
        "\"input_token\": \"NextToken\"",
        "\"output_token\": \"Distribution.NextMarker\"",
        "\"secret\": \"arn:aws:secretsmanager:us-west-2:123456789012:secret:MyTestSecret-a1b2c3\"",
        "\"pattern\": \"^[a-zA-Z0-9-]{1,64}$\" token: \"^[A-Z]+$\"",
        "\"nextToken\": \"A dynamic token returned by a previous call to this operation.\"",
        "spwd = getspnam(name);",
        "--password=%s",
        "[--password PASSWORD]",
    ];
    for line in lines {
        assert_eq!(ids(line, "app.yml"), Vec::<String>::new(), "line: {}", line);
    }
}

#[test]
fn test_generic_real_looking_values_are_kept() {
    let cases = [
        ("password=MyPassword123", "MyPassword123"),
        (
            "passphrase: \"correct horse battery staple\"",
            "correct horse battery staple",
        ),
        (
            "ADMIN_TOKEN=8c1f6b2e-4d3a-4f8e-9b7c-2a1d0e9f8b7c",
            "8c1f6b2e-4d3a-4f8e-9b7c-2a1d0e9f8b7c",
        ),
    ];
    for (line, value) in cases {
        assert_eq!(
            values(line, "app.yml"),
            vec![value.to_string()],
            "line: {}",
            line
        );
    }
}

#[test]
fn test_generic_low_entropy_is_low_severity() {
    let found = scan("SMTP_PASSWORD=summer2024", ".env");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Low);
    let found = scan("SMTP_PASSWORD=Fk9#qL2vX7pZ", ".env");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Med);
}

#[test]
fn test_entropy_threshold_is_tunable() {
    let found = scan_text("SMTP_PASSWORD=Fk9#qL2vX7pZ", ".env", 5.0);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].severity, Severity::Low);
}

#[test]
fn test_unquoted_values_in_code_are_ignored() {
    let code =
        "password = request.form['password']\ntoken = get_token()\nkey: Optional[str] = None\n";
    assert_eq!(ids(code, "app.py"), Vec::<String>::new());
    assert_eq!(
        ids("password = \"Fk9#qL2vX7pZ\"", "app.py"),
        vec!["generic-secret".to_string()]
    );
}

#[test]
fn test_specific_rule_wins_over_generic() {
    assert_eq!(
        ids(&format!("GITHUB_TOKEN={}", GH_TOKEN), ".env"),
        vec!["github-token".to_string()]
    );
    assert_eq!(
        ids(&format!("AWS_SECRET_ACCESS_KEY={}", AWS_SECRET), ".env"),
        vec!["aws-secret-key".to_string()]
    );
}

#[test]
fn test_shannon_entropy() {
    assert_eq!(shannon_entropy(""), 0.0);
    assert_eq!(shannon_entropy("aaaa"), 0.0);
    assert!((shannon_entropy("abcd") - 2.0).abs() < 1e-9);
}

// ---------------------------------------------------------------------------
// Private keys
// ---------------------------------------------------------------------------

fn ssh_str(b: &[u8]) -> Vec<u8> {
    let mut out = (b.len() as u32).to_be_bytes().to_vec();
    out.extend_from_slice(b);
    out
}

fn fake_openssh(ktype: &[u8], cipher: &[u8]) -> (String, String) {
    let mut pubk = ssh_str(ktype);
    pubk.extend_from_slice(&ssh_str(&[1u8; 32]));
    let mut blob: Vec<u8> = Vec::new();
    blob.extend_from_slice(b"openssh-key-v1\x00");
    blob.extend_from_slice(&ssh_str(cipher));
    blob.extend_from_slice(&ssh_str(b"none"));
    blob.extend_from_slice(&ssh_str(b""));
    blob.extend_from_slice(&(1u32).to_be_bytes());
    blob.extend_from_slice(&ssh_str(&pubk));
    blob.extend_from_slice(&ssh_str(b"FAKE-PRIVATE-SECTION-BODY"));
    let body = b64(&blob);
    let lines: Vec<String> = body
        .as_bytes()
        .chunks(70)
        .map(|c| String::from_utf8(c.to_vec()).unwrap())
        .collect();
    (
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
            lines.join("\n")
        ),
        body,
    )
}

#[test]
fn test_private_key_rsa_fixture() {
    let cfg = Config::default();
    let res = scan_file(
        fixtures().join("home/alice/.ssh/id_rsa").to_str().unwrap(),
        &cfg,
    );
    assert_eq!(res.findings.len(), 1);
    let f = &res.findings[0];
    assert_eq!(f.rule_id, "private-key");
    assert_eq!(finding_view(f, false).value, "PRIVATE KEY (RSA, 2048-bit)");
}

#[test]
fn test_private_key_openssh_ed25519_and_encrypted() {
    let (pem, _body) = fake_openssh(b"ssh-ed25519", b"none");
    let found = scan(&pem, "id_ed25519");
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert_eq!(
        f.label.as_deref(),
        Some("PRIVATE KEY (OPENSSH Ed25519, 256-bit)")
    );
    assert_eq!(f.severity, Severity::High);

    let (pem, _body) = fake_openssh(b"ssh-ed25519", b"aes256-ctr");
    let found = scan(&pem, "id_ed25519");
    assert_eq!(found.len(), 1);
    let f = &found[0];
    assert!(f.label.as_deref().unwrap().contains("encrypted"));
    assert_eq!(f.severity, Severity::Med);
}

#[test]
fn test_private_key_body_never_printed_even_raw() {
    let (pem, body) = fake_openssh(b"ssh-ed25519", b"none");
    let findings = scan(&pem, "id_ed25519");
    assert!(!findings.is_empty());
    for raw in [false, true] {
        let mut dumped = String::new();
        for f in &findings {
            let v = finding_view(f, raw);
            dumped.push_str(&v.value);
            dumped.push_str(&v.context);
            dumped.push_str(&v.path);
        }
        let head = &body[..40];
        let tail = &body[body.len() - 40..];
        assert!(!dumped.contains(head));
        assert!(!dumped.contains(tail));
    }
}

#[test]
fn test_private_key_inline_json() {
    let (pem, body) = fake_openssh(b"ssh-ed25519", b"none");
    let escaped = pem.replace('\n', "\\n");
    let line = format!("{{\"private_key\": \"{}\"}}", escaped);
    let findings = scan(&line, "sa.json");
    assert_eq!(
        findings
            .iter()
            .map(|f| f.rule_id.as_str())
            .collect::<Vec<_>>(),
        vec!["private-key"]
    );
    let view = finding_view(&findings[0], true);
    let dumped = format!("{}|{}", view.value, view.context);
    assert!(!dumped.contains(&body[10..50]));
}

#[test]
fn test_garbage_key_does_not_crash() {
    let found = scan(
        "-----BEGIN RSA PRIVATE KEY-----\n!!!notbase64\n-----END RSA PRIVATE KEY-----",
        "id_rsa",
    );
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].label.as_deref(), Some("PRIVATE KEY (RSA, ?-bit)"));
}

#[test]
fn test_putty_key() {
    let ppk = "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: fake\n";
    let found = scan(ppk, "k.ppk");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].label.as_deref(), Some("PUTTY KEY (ssh-ed25519)"));
}

// ---------------------------------------------------------------------------
// Masking
// ---------------------------------------------------------------------------

#[test]
fn test_mask() {
    assert_eq!(mask(GH_TOKEN), format!("ghp_{}qr", "*".repeat(32)));
    assert_eq!(mask("Fk9Qw2Lp!x"), "Fk9Q****!x");
    assert_eq!(mask("abcdefgh"), "[8 chars]");
    assert_eq!(mask(""), "[0 chars]");
}

#[test]
fn test_context_masks_every_secret_on_the_line() {
    let line = format!(
        "key={} secret=aws_secret_access_key={}",
        AWS_KEY, AWS_SECRET
    );
    let findings = scan(&line, "x.env");
    assert!(findings.len() >= 2);
    for f in &findings {
        let v = finding_view(f, false);
        let dumped = format!("{}|{}|{}", v.value, v.context, v.path);
        assert!(!dumped.contains(AWS_KEY));
        assert!(!dumped.contains(AWS_SECRET));
    }
}

#[test]
fn test_raw_view_shows_value() {
    let found = scan(&format!("token {}", GH_TOKEN), "x.txt");
    assert_eq!(found.len(), 1);
    assert_eq!(finding_view(&found[0], true).value, GH_TOKEN);
    assert_ne!(finding_view(&found[0], false).value, GH_TOKEN);
}

#[test]
fn test_sanitize_strips_terminal_escapes() {
    let found = scan(&format!("\x1b[2J token {}", GH_TOKEN), "x.txt");
    assert!(!found.is_empty());
    let v = finding_view(&found[0], false);
    assert!(!v.context.contains('\x1b'));
    assert!(!v.value.contains('\x1b'));
}

// ---------------------------------------------------------------------------
// File handling helpers
// ---------------------------------------------------------------------------

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> TempDir {
        let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "credsweep-test-{}-{}-{}",
            tag,
            std::process::id(),
            n
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).unwrap();
        TempDir { path }
    }
    fn path(&self) -> &Path {
        &self.path
    }
    fn join(&self, rel: &str) -> PathBuf {
        self.path.join(rel)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn write_file(path: &Path, content: &[u8]) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn euid() -> u32 {
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

// ---------------------------------------------------------------------------
// File handling
// ---------------------------------------------------------------------------

#[test]
fn test_binary_file_skipped() {
    let cfg = Config::default();
    let res = scan_file(
        fixtures().join("opt/app/binary.bin.dat").to_str().unwrap(),
        &cfg,
    );
    assert_eq!(res.status, "binary");
    assert!(res.findings.is_empty());
}

#[test]
fn test_size_limit() {
    let tmp = TempDir::new("size");
    let p = tmp.join("big.env");
    write_file(
        &p,
        format!("DB_PASSWORD=Fk9#qL2vX7pZ\n{}", "#".repeat(2048)).as_bytes(),
    );
    let cfg = Config {
        max_bytes: 1024,
        ..Config::default()
    };
    assert_eq!(scan_file(p.to_str().unwrap(), &cfg).status, "size");
}

#[test]
fn test_kdbx_flagged_by_existence() {
    let cfg = Config::default();
    let res = scan_file(
        fixtures()
            .join("home/alice/passwords.kdbx")
            .to_str()
            .unwrap(),
        &cfg,
    );
    assert_eq!(res.findings.len(), 1);
    let f = &res.findings[0];
    assert_eq!(f.rule_id, "keepass-db");
    assert_eq!(f.line, 0);
}

#[test]
fn test_vim_swap_is_scanned() {
    let tmp = TempDir::new("vimswap");
    let p = tmp.join(".env.swp");
    write_file(&p, b"b0VIM 9.0\x00\x00\x00DB_PASSWORD=Fk9#qL2vX7pZ\x00\x00");
    let res = scan_file(p.to_str().unwrap(), &Config::default());
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(ids, vec!["generic-secret"]);
}

#[test]
fn test_utf16_file() {
    let tmp = TempDir::new("utf16");
    let p = tmp.join("web.config");
    let text = "<add key=\"x\" value=\"y\"/>\n<password>Fk9Qw2Lp!x</password>\n";
    let mut bytes = vec![0xff, 0xfe];
    for u in text.encode_utf16() {
        bytes.extend_from_slice(&u.to_le_bytes());
    }
    write_file(&p, &bytes);
    let res = scan_file(p.to_str().unwrap(), &Config::default());
    let ids: Vec<&str> = res.findings.iter().map(|f| f.rule_id.as_str()).collect();
    assert_eq!(ids, vec!["xml-secret"]);
}

#[test]
fn test_fifo_is_not_opened() {
    let tmp = TempDir::new("fifo");
    let fifo = tmp.join("pipe.env");
    let status = Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .expect("mkfifo must be available");
    assert!(status.success());
    assert_eq!(
        scan_file(fifo.to_str().unwrap(), &Config::default()).status,
        "special"
    );
}

#[test]
fn test_unreadable_file_counted() {
    if euid() == 0 {
        return; // root can read anything
    }
    let tmp = TempDir::new("perm");
    let p = tmp.join("secret.env");
    write_file(&p, b"DB_PASSWORD=Fk9#qL2vX7pZ\n");
    fs::set_permissions(&p, fs::Permissions::from_mode(0o000)).unwrap();
    let res = scan_file(p.to_str().unwrap(), &Config::default());
    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o644));
    assert_eq!(res.status, "perm");
}

#[test]
fn test_walker_skips_noise_and_symlinks() {
    let tmp = TempDir::new("walk");
    write_file(
        &tmp.join("node_modules/.env"),
        b"DB_PASSWORD=Fk9#qL2vX7pZ\n",
    );
    write_file(&tmp.join("repo/.git/objects/ab"), b"x");
    write_file(&tmp.join("repo/.git/config"), b"x");
    write_file(&tmp.join("real.env"), b"x");
    symlink(tmp.path(), tmp.join("loop")).unwrap();
    symlink(tmp.join("real.env"), tmp.join("link.env")).unwrap();

    let roots = vec![tmp.path().to_str().unwrap().to_string()];
    let cfg = Config::default();
    let stats = Stats::default();
    let mut files: Vec<String> = iter_files(&roots, &cfg, &stats)
        .map(|p| {
            let p = Path::new(&p);
            p.strip_prefix(tmp.path())
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    assert_eq!(
        files,
        vec!["real.env".to_string(), "repo/.git/config".to_string()]
    );

    let cfg_follow = Config {
        follow_symlinks: true,
        ..Config::default()
    };
    let stats = Stats::default();
    let followed: Vec<String> = iter_files(&roots, &cfg_follow, &stats).collect();
    let uniq: HashSet<&String> = followed.iter().collect();
    assert_eq!(followed.len(), uniq.len()); // no infinite loop
}

#[test]
fn test_no_hidden_keeps_high_value_dotfiles() {
    let tmp = TempDir::new("hidden");
    write_file(&tmp.join(".bash_history"), b"x");
    write_file(&tmp.join(".random"), b"x");
    write_file(&tmp.join(".aws/credentials"), b"x");
    write_file(&tmp.join(".hiddendir/a.env"), b"x");
    let cfg = Config {
        include_hidden: false,
        ..Config::default()
    };
    let roots = vec![tmp.path().to_str().unwrap().to_string()];
    let stats = Stats::default();
    let mut files: Vec<String> = iter_files(&roots, &cfg, &stats)
        .map(|p| {
            let p = Path::new(&p);
            p.strip_prefix(tmp.path())
                .unwrap_or(p)
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    files.sort();
    assert_eq!(
        files,
        vec![".aws/credentials".to_string(), ".bash_history".to_string()]
    );
}

#[test]
fn test_exclude_glob() {
    let tmp = TempDir::new("exclude");
    write_file(&tmp.join("a.env"), b"x");
    write_file(&tmp.join("b.log"), b"x");
    let cfg = Config {
        excludes: vec!["*.log".to_string()],
        ..Config::default()
    };
    let roots = vec![tmp.path().to_str().unwrap().to_string()];
    let stats = Stats::default();
    let files: Vec<String> = iter_files(&roots, &cfg, &stats)
        .map(|p| {
            Path::new(&p)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(files, vec!["a.env".to_string()]);
}

// ---------------------------------------------------------------------------
// Banner
// ---------------------------------------------------------------------------

#[test]
fn test_banner_is_ascii_and_fits() {
    for width in [40usize, 60, 120] {
        let banner = render_banner(false, width, false);
        assert!(banner.is_ascii(), "banner must be ASCII at width {}", width);
        assert!(!banner.contains("\x1b["), "no escapes without color");
        for line in banner.lines() {
            assert!(
                line.chars().count() <= width,
                "line too wide at {}: {:?}",
                width,
                line
            );
        }
        assert!(banner.contains(VERSION), "version missing in banner");
    }
}

#[test]
fn test_banner_warns_in_raw_mode() {
    assert!(render_banner(false, 120, true).contains("NOT masked"));
}
