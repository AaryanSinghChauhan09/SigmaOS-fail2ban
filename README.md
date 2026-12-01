# SigmaOS-fail2ban

SigmaOS intrusion prevention system inspired by fail2ban.

## Overview

Monitors log files for repeated failed authentication attempts, blocks offending IPs via firewall rules, and automatically unblocks after a configurable time period.

## Features

- Log file monitoring with regex pattern matching
- Configurable jails with retry limits and ban times
- Automatic IP blocking and unblocking
- Per-jail configuration (max retries, find time, ban time)
- Status reporting and ban listing

## Usage

```bash
sigmaos-fail2ban status          # Show current status
sigmaos-fail2ban scan            # Scan all enabled jails
sigmaos-fail2ban ban <ip> <jail> # Manually ban an IP
sigmaos-fail2ban unban <ip>      # Unban an IP
sigmaos-fail2ban list-bans       # List all active bans
sigmaos-fail2ban check-expired   # Unban expired bans
```

## Build & Test

```sh
cargo build
cargo test
```

## See Also

- [SigmaOS-pf-firewall](https://github.com/AaryanSinghChauhan09/SigmaOS-pf-firewall) — Firewall management
- [SigmaOS-security-hardening](https://github.com/AaryanSinghChauhan09/SigmaOS-security-hardening) — Security hardening profiles
- [SigmaOS-audit-log](https://github.com/AaryanSinghChauhan09/SigmaOS-audit-log) — Audit logging
