mod config;
mod dns;
mod doh;
mod error;
mod hosts;
mod probe;
mod tls;

use std::net::Ipv4Addr;
use std::process::{Command, ExitCode};
use std::sync::Arc;
use std::time::Duration;

use rustls::ClientConfig;

use crate::config::Config;
use crate::error::Error;

fn resolve_best_ip(
    domain: &str,
    doh_urls: &[String],
    tx_id: u16,
    tls_config: &Arc<ClientConfig>,
    timeout: Duration,
    allow_direct: bool,
) -> Result<(Ipv4Addr, Duration), Error> {
    for url in doh_urls {
        match doh::resolve_a(url, domain, tx_id, tls_config, timeout) {
            Ok(ips) if !ips.is_empty() => {
                if let Some(best) =
                    probe::pick_fastest_ip(domain, &ips, tls_config, timeout, allow_direct)
                {
                    return Ok(best);
                }
                eprintln!(
                    "warn: {domain} candidates from {url} rejected (direct Google IP or unreachable): {ips:?}"
                );
            }
            Ok(_) => eprintln!("warn: {domain} returned no A records from {url}"),
            Err(err) => eprintln!("warn: DoH {url} failed for {domain}: {err}"),
        }
    }
    Err(Error::NoWorkingIp(domain.to_owned()))
}

fn run() -> Result<(), Error> {
    let Some(cfg) = Config::from_env()? else {
        return Ok(());
    };

    let tls_config = tls::build_client_config()?;
    let mut resolved = Vec::with_capacity(cfg.domains.len());

    for (idx, domain) in cfg.domains.iter().enumerate() {
        let tx_id = u16::try_from(idx + 1).unwrap_or(1);
        let (ip, rtt) = resolve_best_ip(
            domain,
            &cfg.doh_urls,
            tx_id,
            &tls_config,
            cfg.timeout,
            cfg.allow_direct,
        )?;
        eprintln!("ok: {domain} -> {ip} ({}ms)", rtt.as_millis());
        resolved.push((domain.clone(), ip));
    }

    if cfg.dry_run {
        print!("{}", hosts::render_block(&resolved));
        return Ok(());
    }

    let changed = hosts::write_if_changed(&cfg.hosts_file, &resolved)?;
    if !changed {
        eprintln!("unchanged: {}", cfg.hosts_file.display());
        return Ok(());
    }

    eprintln!("updated: {}", cfg.hosts_file.display());
    if let Some(cmd) = &cfg.reload_cmd {
        let status = Command::new("sh").arg("-c").arg(cmd).status()?;
        if !status.success() {
            return Err(Error::Config(format!(
                "reload command failed with status {status}"
            )));
        }
    }

    Ok(())
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("error: {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
