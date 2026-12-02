// SPDX-License-Identifier: GPL-3.0-or-later
#![forbid(unsafe_code)]
//! SigmaOS-fail2ban — Intrusion prevention system inspired by fail2ban.
//!
//! Monitors log files for repeated failed authentication attempts,
//! blocks offending IPs via firewall rules, and automatically unblocks
//! after a configurable time period.

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    Block,
    Unblock,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jail {
    pub name: String,
    pub enabled: bool,
    pub max_retries: u32,
    pub find_time: u64, // seconds
    pub ban_time: u64,  // seconds
    pub log_path: String,
    pub regex_pattern: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanRecord {
    pub ip: String,
    pub jail: String,
    pub banned_at: DateTime<Utc>,
    pub attempts: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Fail2Ban {
    pub jails: Vec<Jail>,
    pub bans: Vec<BanRecord>,
    pub banned_ips: HashMap<String, DateTime<Utc>>,
}

impl Fail2Ban {
    pub fn new() -> Self {
        Self {
            jails: Vec::new(),
            bans: Vec::new(),
            banned_ips: HashMap::new(),
        }
    }

    pub fn add_jail(&mut self, jail: Jail) {
        self.jails.push(jail);
    }

    pub fn scan_logs(&mut self) -> Result<(), String> {
        let enabled_jails: Vec<_> = self.jails.iter().filter(|j| j.enabled).cloned().collect();
        for jail in enabled_jails {
            if let Err(e) = self.scan_jail(&jail) {
                log::warn!("Failed to scan jail {}: {}", jail.name, e);
            }
        }
        Ok(())
    }

    fn scan_jail(&mut self, jail: &Jail) -> Result<(), String> {
        let path = Path::new(&jail.log_path);
        if !path.exists() {
            return Err(format!("Log file not found: {}", jail.log_path));
        }

        let regex = Regex::new(&jail.regex_pattern).map_err(|e| format!("Invalid regex: {}", e))?;

        let file = File::open(path).map_err(|e| format!("Cannot open log: {}", e))?;
        let reader = BufReader::new(file);

        let now = Utc::now();
        let mut ip_attempts: HashMap<String, u32> = HashMap::new();

        for line in reader.lines() {
            let line = line.map_err(|e| format!("Read error: {}", e))?;
            if let Some(caps) = regex.captures(&line) {
                if let Some(ip) = caps.name("ip") {
                    let ip_str = ip.as_str().to_string();
                    *ip_attempts.entry(ip_str).or_insert(0) += 1;
                }
            }
        }

        for (ip, attempts) in ip_attempts {
            if attempts >= jail.max_retries {
                self.ban_ip(&ip, jail, attempts, now);
            }
        }

        Ok(())
    }

    pub fn ban_ip(&mut self, ip: &str, jail: &Jail, attempts: u32, when: DateTime<Utc>) {
        if self.banned_ips.contains_key(ip) {
            return; // Already banned
        }

        log::info!(
            "Banning {} from jail {} ({} attempts)",
            ip,
            jail.name,
            attempts
        );

        self.banned_ips.insert(
            ip.to_string(),
            when + chrono::Duration::seconds(jail.ban_time as i64),
        );
        self.bans.push(BanRecord {
            ip: ip.to_string(),
            jail: jail.name.clone(),
            banned_at: when,
            attempts,
        });
    }

    pub fn unban_ip(&mut self, ip: &str) -> Result<(), String> {
        if !self.banned_ips.contains_key(ip) {
            return Err(format!("IP {} is not banned", ip));
        }

        log::info!("Unbanning {}", ip);
        self.banned_ips.remove(ip);
        self.bans.retain(|b| b.ip != ip);
        Ok(())
    }

    pub fn check_expired_bans(&mut self) -> usize {
        let now = Utc::now();
        let mut expired = Vec::new();

        for (ip, expires_at) in &self.banned_ips {
            if now > *expires_at {
                expired.push(ip.clone());
            }
        }

        let count = expired.len();
        for ip in expired {
            if let Err(e) = self.unban_ip(&ip) {
                log::warn!("Failed to unban {}: {}", ip, e);
            }
        }

        count
    }

    pub fn is_banned(&self, ip: &str) -> bool {
        self.banned_ips.contains_key(ip)
    }

    pub fn status_line(&self) -> String {
        format!(
            "fail2ban: {} jails, {} active bans",
            self.jails.len(),
            self.banned_ips.len()
        )
    }
}

impl Default for Fail2Ban {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_new_fail2ban() {
        let f2b = Fail2Ban::new();
        assert_eq!(f2b.jails.len(), 0);
        assert_eq!(f2b.banned_ips.len(), 0);
    }

    #[test]
    fn test_add_jail() {
        let mut f2b = Fail2Ban::new();
        let jail = Jail {
            name: "ssh".into(),
            enabled: true,
            max_retries: 3,
            find_time: 600,
            ban_time: 3600,
            log_path: "/var/log/auth.log".into(),
            regex_pattern: r"Failed password for .* from (?P<ip>\d+\.\d+\.\d+\.\d+)".into(),
        };
        f2b.add_jail(jail);
        assert_eq!(f2b.jails.len(), 1);
    }

    #[test]
    fn test_ban_unban() {
        let mut f2b = Fail2Ban::new();
        let jail = Jail {
            name: "test".into(),
            enabled: true,
            max_retries: 3,
            find_time: 600,
            ban_time: 3600,
            log_path: "/tmp/test.log".into(),
            regex_pattern: r"test".into(),
        };

        let now = Utc::now();
        f2b.ban_ip("192.168.1.1", &jail, 5, now);
        assert!(f2b.is_banned("192.168.1.1"));

        f2b.unban_ip("192.168.1.1").unwrap();
        assert!(!f2b.is_banned("192.168.1.1"));
    }

    #[test]
    fn test_double_ban() {
        let mut f2b = Fail2Ban::new();
        let jail = Jail {
            name: "test".into(),
            enabled: true,
            max_retries: 3,
            find_time: 600,
            ban_time: 3600,
            log_path: "/tmp/test.log".into(),
            regex_pattern: r"test".into(),
        };

        let now = Utc::now();
        f2b.ban_ip("192.168.1.1", &jail, 5, now);
        f2b.ban_ip("192.168.1.1", &jail, 5, now);
        assert_eq!(f2b.banned_ips.len(), 1);
    }

    #[test]
    fn test_status_line() {
        let f2b = Fail2Ban::new();
        let line = f2b.status_line();
        assert!(line.contains("fail2ban"));
        assert!(line.contains("0 jails"));
    }
}
