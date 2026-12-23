# SigmaOS-fail2ban

Intrusion prevention for SigmaOS — scans log files for repeated failed
authentication attempts and tracks bans with automatic expiry.

- **Category:** Security
- **Language:** Rust

> **Scope note:** bans are recorded in `Fail2Ban` state
> (`banned_ips` map + `BanRecord` history); no firewall backend is
> invoked yet — `ban_ip` logs and records the ban but does not program
> nftables/iptables. Wiring the ban set into `SigmaOS-firewall` is the
> next integration step.

## How it works

Each `Jail` has `log_path`, a regex with a named `(?P<ip>...)` capture,
`max_retries`, `find_time`, `ban_time`, and `enabled`. `scan` reads the
log once, counts per-IP regex matches, and bans IPs at/over the retry
threshold. `check-expired` unbans records past `ban_time`.

The CLI seeds a default `sshd` jail against `/var/log/auth.log` with
the pattern `Failed password for .* from (?P<ip>...)`.

## CLI

```
sigmaos-fail2ban status          # jails, bans, banned IPs
sigmaos-fail2ban scan            # scan all enabled jails
sigmaos-fail2ban ban <ip> <jail> # manual ban
sigmaos-fail2ban unban <ip>      # manual unban
sigmaos-fail2ban list-bans       # active ban records
sigmaos-fail2ban check-expired   # expire stale bans
```

## Build & Test

```sh
cargo build
cargo test
cargo clippy -- -D warnings
cargo fmt --check
```

Part of the SigmaOS multi-repository component ecosystem.

## What's next

- Harden edge cases, extend differential tests against the reference behavior, and wire the component into the ISO image / dependent suites.
- Agent entry points: `AGENTS.md` (rules), `STATUS.md` (current state + fleet connections), `COMPONENT.toml` (contract), `wiki/` (full docs).

## See Also

- [SigmaOS-firewall](https://github.com/AaryanSinghChauhan09/SigmaOS-firewall) — nftables/ufw/firewalld rules (ban enforcement target) — ufw/nftables rule validator and safe-default policy generator for SigmaOS
- [SigmaOS-security-hardening](https://github.com/AaryanSinghChauhan09/SigmaOS-security-hardening) — security hardening profiles
- [SigmaOS-audit-log](https://github.com/AaryanSinghChauhan09/SigmaOS-audit-log) — audit logging
