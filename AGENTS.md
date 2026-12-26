# Agent guidelines

Guidelines for using, maintaining, and contributing to this repository.

## Repository layout

- Interactive GitHub Pages generator: `docs/index.html` (markup), `docs/style.css` (minimal styling), `docs/assets/` (local vendor avatars and logos), `docs/js/` (`validators.js`, `generator.js`, `app.js` vanilla JS, zero build step), and `docs/versions.json` (supported upstream version metadata).
- Automated version metadata sync: `scripts/update-versions.mjs` and `.github/workflows/update-versions.yml`.

## Supply chain and network rules

Keep outbound network connections minimal, HTTPS-only, and timed out explicitly (`--max-time` in curl, `AbortSignal.timeout` in Node.js). Only fetch from these trusted upstream origins:

- Official Debian and Ubuntu apt repositories
- `https://haproxy.debian.net` and `ppa:vbernat/haproxy-*` (HAProxy packages)
- `https://nginx.org` (`packages/`, `keys/nginx_signing.key`, and `en/download.html`)
- `https://github.com/caddyserver/caddy` and `https://api.github.com/repos/caddyserver/caddy/releases/latest` (Caddy `.deb`, verified with `sha512sum` against `checksums.txt`)
- `https://github.com/restic/restic` and `https://api.github.com/repos/restic/restic/releases/latest` (restic `.bz2`, verified with `sha256sum` against upstream `SHA256SUMS`, falling back to the distro `restic` package)
- `https://tailscale.com/install.sh` (Tailscale installer)
- `https://github.com/prometheus/node_exporter` and `https://api.github.com/repos/prometheus/node_exporter/releases/latest` (`node_exporter`, verified with `sha256sums.txt`)
- `https://github.com/ametysti/server-audit` and `https://api.github.com/repos/ametysti/server-audit/releases/latest` (optional scheduled `audit.sh`, verified with `sha256sum` against `SHA256SUMS`)
- `https://www.postgresql.org/media/keys/ACCC4CF8.asc` and `https://apt.postgresql.org/pub/repos/apt` (signed PGDG PostgreSQL repository)
- `https://www.postgresql.org/versions.json` (used only by `scripts/update-versions.mjs` in CI)
- `https://mariadb.org/mariadb_release_signing_key.pgp` and `https://deb.mariadb.org` (signed MariaDB repository)
- `https://downloads.mariadb.org/rest-api/mariadb/` (used only by `scripts/update-versions.mjs` in CI)
- `https://packages.clickhouse.com` (signed ClickHouse deb repository and signing key)
- `https://raw.githubusercontent.com/ClickHouse/ClickHouse/master/SECURITY.md` (used only by `scripts/update-versions.mjs` in CI)
- `https://vinyl-cache.org` (Vinyl Cache source tarballs and release checksums, verified with SHA-256; fails closed if checksum is missing)
- `https://www.cloudflare.com/ips-v4` and `https://www.cloudflare.com/ips-v6`
- `https://api.bunny.net/system/edgeserverlist/plain` and `https://api.bunny.net/system/edgeserverlist/ipv6/plain`
- `https://api.fastly.com/public-ip-list`
- `https://ip-ranges.amazonaws.com/ip-ranges.json` (filtered to `CLOUDFRONT` service ranges)
- `https://api.gcore.com/cdn/public-ip-list`
- `https://api.day.app/push` (or a user-supplied Bark endpoint)
- `https://ntfy.sh` (or a user-supplied ntfy endpoint)
- `https://discord.com/api/webhooks` (user-supplied Discord webhook)
- `https://api.telegram.org` (Telegram Bot API)
- `https://api.pushover.net` (Pushover API)
- User-supplied HTTPS Gotify or generic webhook endpoints
- `https://www.haproxy.org/` (used only by `scripts/update-versions.mjs` in CI)

Strict prohibitions:

- Do not add unofficial mirrors, random PPAs, unverified binary downloads, or curl-pipe-bash installers from third-party domains.
- Do not add third-party GitHub Actions. Use official `actions/*` actions only, pinned by full commit SHA (currently `actions/checkout` v7.0.1).
- Do not add npm dependencies, build tools, telemetry, analytics, or external JS, CSS, or font CDNs to `docs/`.
- `docs/index.html`, `docs/style.css`, `docs/assets/`, and `docs/js/` must make zero third-party network requests from the browser. Only same-origin `./versions.json` and local `./assets/*` files are allowed, with offline fallback defaults when opened over `file://`.
- Verify checksums for every downloaded binary, `.deb`, or source tarball (SHA-512 for Caddy releases, SHA-256 for `node_exporter`, restic, and Vinyl Cache).

## Privacy rules

This is a public repository. Never commit hostnames, private domains, Tailscale tailnet IDs or IPs, real auth keys, API keys, AES keys, or personal service names.

## Testing requirements

Before merging changes to generated configs or scripts:

1. Syntax checks:
   - `node --check docs/js/validators.js`, `node --check docs/js/generator.js`, `node --check docs/js/app.js`, and `node --check scripts/update-versions.mjs`
   - `yaml.safe_load` on `.github/workflows/update-versions.yml` and generated configs
2. Combinatorial generator checks:
   - Validate generated `cloud-init.yaml` outputs across toggle combinations (HAProxy, Nginx mainline/stable, Caddy, none, Vinyl Cache 9, zram/swapfile, fail2ban, auditd, AIDE, `node_exporter`, UDP 443, custom TCP ports, Cloudflare/Bunny/Fastly/CloudFront/Gcore CDN real-IP sync, Bark encryption, restic to all backends and schedules with/without restore tests, PostgreSQL/MariaDB/ClickHouse across supported major versions and distro defaults with loopback/tailnet/custom CIDRs, TLS on/off) and malformed/adversarial inputs.
   - Check YAML structure (every `runcmd` entry must parse as a string), `bash -n` on every embedded `.sh` file, `nft -c -f` on every generated `nftables.conf`, `systemd-analyze calendar` on every `OnCalendar=`, XML well-formedness on ClickHouse `config.d`/`users.d`/`clickhouse-client` files, and AES-256-CBC round-trips for Bark encryption and restic failure alerts.
3. Live distro testing:
   - Run provisioning end-to-end inside disposable systemd containers or VMs on all supported distributions: Debian 12 (`bookworm`), Debian 13 (`trixie`), Debian 14 (`forky`), and Ubuntu 22.04/24.04/26.04 LTS (`jammy`/`noble`/`resolute`).
   - Include edge-case combinations (minimal all-off, standalone Vinyl Cache without a proxy, Nginx on OpenSSL 3.0 vs 3.5+, Caddy on Debian 12 / Ubuntu 24.04, public SSH without Tailscale + fail2ban, custom CIDRs only, encrypted Bark, restic with placeholder credentials and with real S3/GCS repos, PostgreSQL/MariaDB/ClickHouse with TLS on OpenSSL 3.0 vs 3.5+, and DB dumps flowing into restic backups).

## Conventions and pitfalls

- Use pure LF (`\n`) line endings and UTF-8 without BOM on all files.
- Keep `docs/` barebones centered HTML and plain vanilla JS. Do not add CSS frameworks or build steps.
- Keep prose and comments plain and technical. Avoid em-dashes and `# --- ... ---` banner comments.
- Keep `defer: true` on `/etc/nftables.conf`, `/etc/nftables.d/cdn-sets.nft`, `/etc/fail2ban/jail.d/99-sshd.conf`, `/etc/audit/rules.d/99-hardening.rules`, `/etc/aide/aide.conf.d/99-cloud-init`, `/etc/security/pwquality.conf.d/99-hardening.conf`, `/etc/security/faillock.conf`, and `/etc/systemd/zram-generator.conf` so `dpkg` does not prompt on conffiles during package installation.
- Store upstream APT signing keys as native ASCII-armored `.asc` files under `/etc/apt/keyrings/` (`chmod 0644`, `signed-by=...`) rather than installing `gnupg` just to dearmor keys.
- Write ClickHouse drop-ins to `/etc/clickhouse-server/config.d/` and `/etc/clickhouse-server/users.d/` (not `conf.d/`).
- Write `/etc/default/tailscaled` only after `tailscale` is installed to avoid `dpkg` conffile prompts.
- Ensure `mkdir -p /run/sshd` runs before `sshd -t` and reload SSH safely on socket-activated hosts (Ubuntu 24.04).
- Always single-quote `runcmd` lines containing `: ` in YAML (such as `echo "WARNING: ..."`) so PyYAML parses them as strings instead of mappings.
- Keep `sysctl --system` non-fatal when restricted container kernels reject individual keys.
- Use `sha512sum` for Caddy release checksums (not `sha256sum`), comment out conflicting distro `nginx.conf` directives before writing `/etc/nginx/conf.d/00-hardening.conf`, and prefix optional `ReadWritePaths=` directories with `-`.
- Omit `-e 2` and `arch=b32` rules from `auditd` configs so rules load cleanly on both `amd64` and `arm64`.
