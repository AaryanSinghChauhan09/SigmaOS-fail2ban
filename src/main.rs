// SPDX-License-Identifier: GPL-3.0-or-later
//! SigmaOS-fail2ban CLI

use sigmaos_fail2ban::{Fail2Ban, Jail};
use std::env;
use std::process::exit;

fn usage() -> ! {
    eprintln!("sigmaos-fail2ban — SigmaOS intrusion prevention system");
    eprintln!();
    eprintln!("Usage:");
    eprintln!("  sigmaos-fail2ban status");
    eprintln!("  sigmaos-fail2ban scan");
    eprintln!("  sigmaos-fail2ban ban <ip> <jail>");
    eprintln!("  sigmaos-fail2ban unban <ip>");
    eprintln!("  sigmaos-fail2ban list-bans");
    eprintln!("  sigmaos-fail2ban check-expired");
    eprintln!();
    eprintln!("Commands:");
    eprintln!("  status        Show current status");
    eprintln!("  scan          Scan all enabled jails");
    eprintln!("  ban           Manually ban an IP");
    eprintln!("  unban         Unban an IP");
    eprintln!("  list-bans     List all active bans");
    eprintln!("  check-expired  Unban expired bans");
    exit(2);
}

fn main() {
    env_logger::init();

    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        usage();
    }

    let mut f2b = Fail2Ban::new();

    // Add default SSH jail
    f2b.add_jail(Jail {
        name: "ssh".into(),
        enabled: true,
        max_retries: 5,
        find_time: 600,
        ban_time: 3600,
        log_path: "/var/log/auth.log".into(),
        regex_pattern: r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)".into(),
    });

    let cmd = args[0].as_str();
    let rest = &args[1..];

    let result: Result<(), String> = (|| match cmd {
        "status" => {
            println!("{}", f2b.status_line());
            Ok(())
        }
        "scan" => {
            f2b.scan_logs()?;
            println!("Scan complete");
            Ok(())
        }
        "ban" => {
            if rest.len() < 2 {
                return Err("Usage: ban <ip> <jail>".into());
            }
            let ip = &rest[0];
            let jail_name = &rest[1];
            let jail = f2b.jails.iter().find(|j| j.name == *jail_name).cloned();
            if let Some(j) = jail {
                f2b.ban_ip(ip, &j, 1, chrono::Utc::now());
                println!("Banned {} from jail {}", ip, jail_name);
                Ok(())
            } else {
                Err(format!("Jail {} not found", jail_name))
            }
        }
        "unban" => {
            if rest.is_empty() {
                return Err("Usage: unban <ip>".into());
            }
            f2b.unban_ip(&rest[0])?;
            println!("Unbanned {}", rest[0]);
            Ok(())
        }
        "list-bans" => {
            println!("Active bans:");
            for (ip, expires) in &f2b.banned_ips {
                println!("  {} (expires: {})", ip, expires);
            }
            Ok(())
        }
        "check-expired" => {
            let count = f2b.check_expired_bans();
            println!("Unbanned {} expired IPs", count);
            Ok(())
        }
        _ => usage(),
    })();

    if let Err(e) = result {
        eprintln!("sigmaos-fail2ban: {}", e);
        exit(1);
    }
}
