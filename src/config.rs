use std::path::PathBuf;
use std::time::Duration;

use crate::error::Error;

pub const DEFAULT_DOHS: &[&str] = &[
    "https://cf.dns-ai.ru/dns-query",
    "https://dns.dns-ai.ru/dns-query",
    "https://dns.magicdns.ru/dns-query",
    "https://eu.geohide.ru/dns-query",
    "https://us.geohide.ru/dns-query",
    "https://dns.comss.one/dns-query",
    "https://xbox-dns.ru/dns-query",
    "https://dns.malw.link/dns-query",
    "https://5u35p8m9i7.cloudflare-gateway.com/dns-query",
    "https://ys39tfku2v.cloudflare-gateway.com/dns-query",
    "https://dns.astracat.ru/dns-query",
];
pub const DEFAULT_HOSTS_FILE: &str = "/tmp/hosts.minay";
pub const DEFAULT_TIMEOUT_MS: u64 = 2500;
pub const DEFAULT_DOMAINS: &[&str] = &[
    "cloudcode-pa.googleapis.com",
    "daily-cloudcode-pa.googleapis.com",
    "generativelanguage.googleapis.com",
    "aisandbox-pa.googleapis.com",
    "gemini.google.com",
    "proactivebackend-pa.googleapis.com",
    "robinfrontend-pa.googleapis.com",
];

#[derive(Debug, PartialEq, Eq)]
pub struct Config {
    pub doh_urls: Vec<String>,
    pub domains: Vec<String>,
    pub hosts_file: PathBuf,
    pub reload_cmd: Option<String>,
    pub timeout: Duration,
    pub allow_direct: bool,
    pub dry_run: bool,
}

impl Config {
    pub fn from_env() -> Result<Option<Self>, Error> {
        Self::parse_args(std::env::args().skip(1))
    }

    pub fn parse_args<I>(mut args: I) -> Result<Option<Self>, Error>
    where
        I: Iterator<Item = String>,
    {
        let mut doh_urls = Vec::new();
        let mut domains = Vec::new();
        let mut hosts_file = PathBuf::from(DEFAULT_HOSTS_FILE);
        let mut reload_cmd = None;
        let mut timeout_ms = DEFAULT_TIMEOUT_MS;
        let mut allow_direct = false;
        let mut dry_run = false;

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "-h" | "--help" => {
                    print_help();
                    return Ok(None);
                }
                "--allow-direct" => allow_direct = true,
                "--dry-run" => dry_run = true,
                "--doh" => doh_urls.push(next_val(&mut args, "--doh")?),
                "--domain" => domains.push(next_val(&mut args, "--domain")?),
                "--hosts-file" => hosts_file = PathBuf::from(next_val(&mut args, "--hosts-file")?),
                "--reload-cmd" => reload_cmd = Some(next_val(&mut args, "--reload-cmd")?),
                "--timeout-ms" => {
                    let raw = next_val(&mut args, "--timeout-ms")?;
                    timeout_ms = raw
                        .parse::<u64>()
                        .map_err(|_| Error::Config(format!("invalid --timeout-ms: {raw}")))?;
                }
                other => return Err(Error::Config(format!("unknown argument: {other}"))),
            }
        }

        if doh_urls.is_empty() {
            doh_urls.extend(DEFAULT_DOHS.iter().map(|&u| u.to_owned()));
        }
        if domains.is_empty() {
            domains.extend(DEFAULT_DOMAINS.iter().map(|&d| d.to_owned()));
        }

        Ok(Some(Self {
            doh_urls,
            domains,
            hosts_file,
            reload_cmd,
            timeout: Duration::from_millis(timeout_ms),
            allow_direct,
            dry_run,
        }))
    }
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, Error> {
    args.next()
        .ok_or_else(|| Error::Config(format!("missing value for {flag}")))
}

fn print_help() {
    let default_doh = DEFAULT_DOHS[0];
    println!(
        "minay — DoH & TLS-probed hosts updater for OpenWrt\n\n\
         USAGE:\n  \
           minay [OPTIONS]\n\n\
         OPTIONS:\n  \
           --doh <URL>            DoH endpoint (repeatable, default: {} built-in Smart DNS endpoints starting with {default_doh})\n  \
           --domain <HOST>        Target domain (repeatable, built-in Antigravity/Gemini defaults)\n  \
           --hosts-file <PATH>    Hosts file to update (default: {DEFAULT_HOSTS_FILE})\n  \
           --reload-cmd <CMD>     Shell command to run when hosts file changes (e.g. 'killall -HUP dnsmasq')\n  \
           --timeout-ms <MS>      Network timeout in milliseconds (default: {DEFAULT_TIMEOUT_MS})\n  \
           --allow-direct         Accept direct Google IPs instead of requiring proxy frontends\n  \
           --dry-run              Resolve and probe without writing or reloading\n  \
           -h, --help             Show this help",
        DEFAULT_DOHS.len()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_defaults_and_overrides() {
        let cfg = Config::parse_args(
            [
                "--doh",
                "https://dns.example/dns-query",
                "--domain",
                "example.com",
                "--hosts-file",
                "/etc/hosts",
                "--reload-cmd",
                "killall -HUP dnsmasq",
                "--timeout-ms",
                "1500",
                "--dry-run",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap()
        .unwrap();

        assert_eq!(cfg.doh_urls, vec!["https://dns.example/dns-query"]);
        assert_eq!(cfg.domains, vec!["example.com"]);
        assert_eq!(cfg.hosts_file, PathBuf::from("/etc/hosts"));
        assert_eq!(cfg.reload_cmd.as_deref(), Some("killall -HUP dnsmasq"));
        assert_eq!(cfg.timeout, Duration::from_millis(1500));
        assert!(cfg.dry_run);
    }
}
