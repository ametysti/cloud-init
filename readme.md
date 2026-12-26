# cloud-init

Client-side `cloud-init.yaml` generator for Debian 12/13/14 and Ubuntu 22.04/24.04/26.04 LTS. Hardening defaults follow [server-audit](https://github.com/ametysti/server-audit), which you can run after provisioning to verify the server.

## Interactive generator

Open **https://ametysti.github.io/cloud-init/** (source in [`docs/`](./docs/)) to build a `cloud-init.yaml` in your browser, then paste it into your host's user-data field. To add standalone modules (alerts, backups, databases, `server-audit`, `node_exporter`, AIDE, fail2ban, or auditd) to an already-running server without overwriting firewall, SSH, or proxy configs, switch the output panel to **Existing server (`.sh`)** and download `setup-modules.sh`. Nothing leaves the page; the app only loads same-origin `./versions.json` and local logos (with offline fallbacks over `file://`).

[`.github/workflows/update-versions.yml`](./.github/workflows/update-versions.yml) runs [`scripts/update-versions.mjs`](./scripts/update-versions.mjs) weekly to refresh [`docs/versions.json`](./docs/versions.json) for HAProxy, Nginx, Caddy, Vinyl Cache 9 (+ SHA-256), PostgreSQL, MariaDB, ClickHouse, `node_exporter`, and restic. See [`AGENTS.md`](./AGENTS.md) for supply-chain rules and testing guidelines.

To enable GitHub Pages: **Settings > Pages > Build and deployment > Deploy from a branch > `main` / `/docs`**.

## What it configures

- **IPv6-only and dual-stack:** Optional DNS64/NAT64 boot resolvers when no global IPv4 address is present, ICMPv6 NDP/PMTU/MLD firewall rules, and dual-stack `node_exporter` (`:9100`).
- **Post-quantum crypto:**
  - OpenSSH enables `mlkem768x25519-sha256` and `sntrup761x25519-sha512` when supported, checks `ssh -Q key` (or `sshd -T -f /dev/null`) for OpenSSH 10.6+ hybrid keys (`ssh-mldsa44-ed25519`), and keeps existing RSA (>= 2048-bit) or ECDSA `authorized_keys` working on first boot.
  - HAProxy and Nginx enforce TLS 1.3 and enable `X25519MLKEM768` on OpenSSL 3.5+ with automatic fallback to `X25519`.
  - Caddy uses Go 1.24+ native `X25519MLKEM768` on all supported distros and adds a `(tls_pq)` snippet.
  - PostgreSQL 18+ sets `ssl_groups` with `X25519MLKEM768` when OpenSSL 3.5+ supports it (PostgreSQL 15-17 uses `X25519` via `ssl_ecdh_curve`). MariaDB probes `X25519MLKEM768:X25519` with fallback; ClickHouse disables TLS 1.2 and older.
- **Hardening baseline:**
  - `sysctl` rules (`/etc/sysctl.d/99-hardening.conf`), `/dev/shm` (`nodev,nosuid,noexec`), `/tmp` and `/var/tmp` (`nodev,nosuid` when separate mounts) plus sticky bits, 200 MB persistent `systemd-journald`, `logrotate`, NTP sync (`systemd-timesyncd` or `chrony`), `libcap2-bin`, `libpam-pwquality` (`minlen = 12`), `/etc/security/faillock.conf` (without `even_deny_root`), `PASS_MAX_DAYS 365` and `PASS_MIN_LEN 12` in `/etc/login.defs`, and tightened `.ssh` and host-key permissions.
  - Minimal packages: omits unused `wget`, `cron`, `gnupg`, and `acl`, stores APT keys as native armored `.asc` files with `signed-by=`, and purges temporary build/helper packages (`software-properties-common`, `bzip2`, Vinyl Cache build deps) with `apt-get autoremove --purge` and `apt-get clean`.
  - Default-drop `nftables` (`inet firewall`, `ct state invalid drop`, optional `tailscale0` restriction to SSH, `node_exporter`, tailnet DB ports, and rate-limited ICMP). Purges pre-installed `ufw` to avoid firewall conflicts.
  - Atomic CDN allowlist sync (Cloudflare, Bunny, Fastly, AWS CloudFront, Gcore, and custom CIDRs) on a schedule (default every 6 hours), with `80/TCP`, `443/TCP`, optional `443/UDP`, extra TCP ports, and proxy real-IP sync for HAProxy, Nginx, or Caddy.
  - Optional `fail2ban` (systemd backend, `nftables-multiport`), `auditd` (architecture-safe rules, non-halting `SYSLOG`/`ROTATE` actions), `AIDE` (focused daily timer), swap (`zram` default, `/swapfile`, or none), unattended-upgrades with scheduled auto-reboots, and `TS_SSH_DISABLE_FORWARDING=1` for Tailscale SSH.
- **Web stack:**
  - HAProxy (`haproxy.debian.net` with Debian 12 fallback to `3.2` LTS, or `ppa:vbernat` on Ubuntu with fallback if unavailable), Nginx (Mainline or Stable from `nginx.org`, distro fallback), or Caddy (SHA-512 verified GitHub release `.deb`, `admin localhost:2019`).
  - Optional Vinyl Cache 9 (apt package when available, or SHA-256 verified source build on `127.0.0.1:6081` plus a HAProxy Unix socket).
- **Databases:** PostgreSQL (distro or supported PGDG major), MariaDB (distro or supported `deb.mariadb.org` LTS branch), and ClickHouse (supported LTS or Stable branch pinned from `packages.clickhouse.com`, with a random SHA-256 hashed default password saved root-only in `/etc/clickhouse-client/config.xml`). Loopback-only by default with optional Tailscale or custom CIDR access and TLS 1.3.
- **Tailscale & metrics:** Tailscale on `UDP 41641`, and optional SHA-256 verified `node_exporter` (`:9100`, sandboxed with `DynamicUser`).
- **Optional scheduled `server-audit`:** Installs SHA-256 verified `audit.sh` from [`ametysti/server-audit`](https://github.com/ametysti/server-audit) with a daily `--changes-only` timer and optional weekly CVE/upstream scan. Saves reports root-only under `/var/log/server-audit`, notifies enabled alert channels on changes, and never runs `--fix`.
- **Encrypted backups (restic):** S3, B2, GCS, Azure, SFTP, or REST with secret fields masked in the UI, quick path chips, raw env overrides, systemd timer, retention pruning, integrity checks, optional isolated restore tests, optional failure alerts, automatic DB dumps, and `/var/lib/restic/backup-evidence.json` (`0600`) for `server-audit --backup-evidence`. Upstream restic binaries are SHA-256 verified with distro fallback.
- **Alerts:** Multi-provider dispatcher (`/usr/local/bin/server-notify.sh`) supporting Bark (optional AES-256-CBC encryption), ntfy, Discord, Telegram, Gotify, Pushover, and generic HTTPS webhooks. Includes a systemd health timer (disk, inode, RAM, load, failed units, OOM kills, reboots, and SSH logins) plus `OnFailure=notify-onfailure@%n.service` hooks for backup, CDN, AIDE, reboot, and `server-audit` units.

## Supported distros

- Debian 14 (Forky)
- Debian 13 (Trixie)
- Debian 12 (Bookworm)
- Ubuntu 26.04 / 24.04 / 22.04 LTS
