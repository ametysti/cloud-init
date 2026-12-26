(() => {
  "use strict";

  const CI =
    typeof module !== "undefined" && module.exports && typeof require === "function"
      ? require("./validators.js")
      : globalThis.CloudInit;

  const {
    DEFAULT_CADDY_VERSION,
    DEFAULT_VINYL_VERSION,
    DEFAULT_VINYL_SHA256,
    DEFAULT_RESTIC_VERSION,
    DEFAULT_SERVER_AUDIT_VERSION,
    yamlBlock,
    sanitizeTimezone,
    sanitizeTime,
    sanitizeDays,
    isValidIpv4Cidr,
    isValidIpv6Cidr,
    isValidAptPackage,
    isValidSshUser,
    isValidTcpPort,
    filterTokens,
    clampInt,
    clampFloat,
    shellSingleQuote,
    sanitizeHaproxyVersion,
    sanitizeSemver,
    sanitizeSha256,
    sanitizeWebServer,
    sanitizeNginxBranch,
    sanitizeSwapMode,
    sanitizeResticBackend,
    sanitizeResticSchedule,
    sanitizeDbBind,
    sanitizePgVersion,
    sanitizeMariadbVersion,
    sanitizeClickhouseVersion,
    sanitizeClickhouseTrack,
    sanitizeHttpsUrl,
    sanitizeAlertToken,
    isValidBackupPath,
    isValidExcludePattern,
    isValidResticRepo,
    isValidResticPassword,
    sanitizeExtraEnv,
  } = CI;

  function normalizeContext(opts) {
    const tz = sanitizeTimezone(opts.timezone);
    const webServer = sanitizeWebServer(opts.webServer);
    const installHaproxy = webServer === "haproxy";
    const installNginx = webServer === "nginx";
    const installCaddy = webServer === "caddy";
    const hapVer = sanitizeHaproxyVersion(opts.haproxyVersion);
    const nginxBranch = sanitizeNginxBranch(opts.nginxBranch);
    const caddyFallback = sanitizeSemver(opts.caddyFallbackVersion, DEFAULT_CADDY_VERSION);
    const vinylFallback = sanitizeSemver(opts.vinylFallbackVersion, DEFAULT_VINYL_VERSION);
    const vinylFallbackSha = sanitizeSha256(opts.vinylFallbackSha256, DEFAULT_VINYL_SHA256);
    const vinylCacheMb = clampInt(opts.vinylCacheMb, 64, 65536, 256);
    const swapMode = sanitizeSwapMode(opts.swapMode);
    const swapSizeMb = clampInt(opts.swapSizeMb, 256, 16384, 1024);

    const customV4 = filterTokens(opts.customV4, isValidIpv4Cidr).valid;
    const customV6 = filterTokens(opts.customV6, isValidIpv6Cidr).valid;
    const allowUsers = filterTokens(opts.sshAllowUsers, isValidSshUser).valid;
    const extraPkgs = filterTokens(opts.extraPackages, isValidAptPackage, (s) => s.toLowerCase()).valid;
    const customTcpPorts = filterTokens(opts.customTcpPorts, isValidTcpPort, (s) => String(parseInt(s, 10))).valid;

    const tcpPortSet = new Set();
    if (opts.port80) tcpPortSet.add(80);
    if (opts.port443) tcpPortSet.add(443);
    for (const p of customTcpPorts) tcpPortSet.add(Number(p));
    const tcpPublicPorts = [...tcpPortSet].sort((a, b) => a - b).map(String);
    const udp443 = Boolean(opts.port443Udp);
    const hasPublicPorts = tcpPublicPorts.length > 0 || udp443;
    const hasPlainCdn = Boolean(opts.cdnCloudflare || opts.cdnBunny);
    const hasJsonCdn = Boolean(opts.cdnFastly || opts.cdnCloudfront || opts.cdnGcore);
    const hasDynamicCdn = hasPlainCdn || hasJsonCdn;
    const hasAnyWhitelist = hasDynamicCdn || customV4.length > 0 || customV6.length > 0;
    const installPostgres = Boolean(opts.installPostgres);
    const installMariadb = Boolean(opts.installMariadb);
    const installClickhouse = Boolean(opts.installClickhouse);
    const anyDb = installPostgres || installMariadb || installClickhouse;
    const rawPgVer = opts.pgVersion !== undefined
      ? opts.pgVersion
      : opts.dbUpstreamRepos === false
        ? "distro"
        : undefined;
    const pgVersion = sanitizePgVersion(rawPgVer);
    const mariadbVersion = sanitizeMariadbVersion(opts.mariadbVersion);
    const clickhouseVersion = sanitizeClickhouseVersion(opts.clickhouseVersion);
    const clickhouseTrack = sanitizeClickhouseTrack(opts.clickhouseTrack);
    const dbBindRequested = sanitizeDbBind(opts.dbBind);
    const needDbCustomFirewall = Boolean(
      anyDb && opts.enableNftables && dbBindRequested === "custom" && (customV4.length > 0 || customV6.length > 0)
    );
    const dbBind = dbBindRequested === "tailnet" && opts.installTailscale
      ? "tailnet"
      : needDbCustomFirewall
        ? "custom"
        : "loopback";
    const dbTcpPorts = [];
    if (installPostgres) dbTcpPorts.push(5432);
    if (installMariadb) dbTcpPorts.push(3306);
    if (installClickhouse) dbTcpPorts.push(8123, 8443, 9000);
    const needDbTailnetFirewall = Boolean(
      anyDb && opts.installTailscale && dbBind === "tailnet" && opts.tsStrictFirewall
    );

    const needNftCdn = Boolean(opts.enableNftables && (hasPublicPorts || needDbCustomFirewall) && hasAnyWhitelist);
    const needRealIpSync = Boolean(opts.syncCdnRealIp && webServer !== "none" && hasAnyWhitelist);
    const needCdnScript = needNftCdn || needRealIpSync;
    const cdnSchedule = opts.cdnSchedule || "every_n_hours";

    const enableRestic = Boolean(opts.enableRestic);
    const resticFallback = sanitizeSemver(opts.resticFallbackVersion, DEFAULT_RESTIC_VERSION);
    const resticBackend = sanitizeResticBackend(opts.resticBackend);
    const resticRepo = isValidResticRepo(opts.resticRepo) ? String(opts.resticRepo).trim() : "YOUR_RESTIC_REPOSITORY";
    const resticPassword = isValidResticPassword(opts.resticPassword) ? String(opts.resticPassword) : "YOUR_RESTIC_REPO_PASSWORD";
    const resticSources = filterTokens(opts.resticSources, isValidBackupPath).valid;
    if (resticSources.length === 0) {
      resticSources.push("/etc", "/root", "/home");
      if (anyDb) resticSources.push("/var/backups/cloud-init-db");
    }
    const resticExcludes = filterTokens(opts.resticExclude, isValidExcludePattern).valid;
    const resticExtraEnv = sanitizeExtraEnv(opts.resticExtraEnv);
    const resticSchedule = sanitizeResticSchedule(opts.resticSchedule);
    const resticTime = sanitizeTime(opts.resticTime, "03:30");
    const resticDays = sanitizeDays(opts.resticDays);
    const resticKeepDaily = clampInt(opts.resticKeepDaily, 0, 365, 7);
    const resticKeepWeekly = clampInt(opts.resticKeepWeekly, 0, 52, 4);
    const resticKeepMonthly = clampInt(opts.resticKeepMonthly, 0, 120, 6);
    const resticKeepYearly = clampInt(opts.resticKeepYearly, 0, 10, 1);
    const resticUpstream = Boolean(opts.resticUpstream);
    const resticCheck = Boolean(opts.resticCheck);
    const resticRestoreTest = opts.resticRestoreTest !== undefined ? Boolean(opts.resticRestoreTest) : true;
    const enableAide = Boolean(opts.enableAide);
    const enableServerAudit = Boolean(opts.enableServerAudit);
    const serverAuditWeekly = opts.serverAuditWeekly !== undefined ? Boolean(opts.serverAuditWeekly) : true;
    const serverAuditFallback = sanitizeSemver(opts.serverAuditFallbackVersion, DEFAULT_SERVER_AUDIT_VERSION);

    const enableAlerts = Boolean(opts.enableAlerts || opts.enableBark);
    const notifyBark = opts.notifyBark !== undefined ? Boolean(opts.notifyBark) : Boolean(opts.enableBark);
    const notifyNtfy = Boolean(opts.notifyNtfy);
    const notifyDiscord = Boolean(opts.notifyDiscord);
    const notifyTelegram = Boolean(opts.notifyTelegram);
    const notifyGotify = Boolean(opts.notifyGotify);
    const notifyPushover = Boolean(opts.notifyPushover);
    const notifyWebhook = Boolean(opts.notifyWebhook);
    const hasAnyAlertChannel = enableAlerts && (
      notifyBark || notifyNtfy || notifyDiscord || notifyTelegram || notifyGotify || notifyPushover || notifyWebhook
    );

    const pkgs = ["curl", "ca-certificates", "libcap2-bin", "libpam-pwquality", "logrotate"];
    if (opts.enableNftables) pkgs.push("nftables");
    if (opts.unattendedUpgrades) pkgs.push("unattended-upgrades");
    if (opts.enableFail2ban) {
      pkgs.push("fail2ban", "python3-systemd");
    }
    if (opts.enableAuditd) {
      pkgs.push("auditd");
    }
    if (enableAide) {
      pkgs.push("aide", "aide-common");
    }
    if (enableServerAudit) {
      pkgs.push("python3");
    }
    if (swapMode === "zram") {
      pkgs.push("systemd-zram-generator");
    }
    if ((needCdnScript && hasJsonCdn) || hasAnyAlertChannel) {
      pkgs.push("jq");
    }
    if ((hasAnyAlertChannel && notifyBark && opts.barkEncrypt) || anyDb || installHaproxy || installNginx) {
      pkgs.push("openssl");
    }
    if (enableRestic && !resticUpstream) {
      pkgs.push("restic");
    }
    for (const p of extraPkgs) {
      if (!pkgs.includes(p)) pkgs.push(p);
    }

    return {
      tz,
      installPostgres,
      installMariadb,
      installClickhouse,
      anyDb,
      pgVersion,
      mariadbVersion,
      clickhouseVersion,
      clickhouseTrack,
      dbBind,
      dbBindRequested,
      dbTls: Boolean(opts.dbTls),
      dbTcpPorts,
      needDbCustomFirewall,
      needDbTailnetFirewall,
      enableAide,
      enableServerAudit,
      serverAuditWeekly,
      serverAuditFallback,
      enableAlerts,
      notifyBark,
      notifyNtfy,
      notifyDiscord,
      notifyTelegram,
      notifyGotify,
      notifyPushover,
      notifyWebhook,
      hasAnyAlertChannel,
      enableRestic,
      resticFallback,
      resticBackend,
      resticRepo,
      resticPassword,
      resticSources,
      resticExcludes,
      resticExtraEnv,
      resticSchedule,
      resticTime,
      resticDays,
      resticKeepDaily,
      resticKeepWeekly,
      resticKeepMonthly,
      resticKeepYearly,
      resticUpstream,
      resticCheck,
      resticRestoreTest,
      webServer,
      installHaproxy,
      installNginx,
      installCaddy,
      hapVer,
      nginxBranch,
      caddyFallback,
      vinylFallback,
      vinylFallbackSha,
      vinylCacheMb,
      swapMode,
      swapSizeMb,
      customV4,
      customV6,
      allowUsers,
      extraPkgs,
      customTcpPorts,
      tcpPublicPorts,
      udp443,
      hasPublicPorts,
      hasPlainCdn,
      hasJsonCdn,
      hasDynamicCdn,
      hasAnyWhitelist,
      needNftCdn,
      needRealIpSync,
      needCdnScript,
      cdnSchedule,
      pkgs,
    };
  }

  function buildSystemFiles(opts, ctx) {
    const files = [];

    // sysctl hardening (parity with server-audit baseline)
    files.push({
      path: "/etc/sysctl.d/99-hardening.conf",
      permissions: "0644",
      content: [
        "kernel.kptr_restrict = 2",
        "kernel.dmesg_restrict = 1",
        "kernel.randomize_va_space = 2",
        "kernel.unprivileged_bpf_disabled = 1",
        "fs.suid_dumpable = 0",
        "fs.protected_hardlinks = 1",
        "fs.protected_symlinks = 1",
        "fs.protected_fifos = 1",
        "fs.protected_regular = 1",
        "kernel.yama.ptrace_scope = 1",
        "net.core.bpf_jit_harden = 2",
        "",
        "net.ipv4.tcp_syncookies = 1",
        "net.ipv4.conf.all.rp_filter = 1",
        "net.ipv4.conf.default.rp_filter = 1",
        "net.ipv4.conf.all.accept_source_route = 0",
        "net.ipv4.conf.default.accept_source_route = 0",
        "net.ipv4.conf.all.accept_redirects = 0",
        "net.ipv4.conf.default.accept_redirects = 0",
        "net.ipv4.conf.all.send_redirects = 0",
        "net.ipv4.conf.default.send_redirects = 0",
        "net.ipv4.ip_forward = 0",
        "net.ipv4.conf.all.log_martians = 1",
        "net.ipv4.conf.default.log_martians = 1",
        "net.ipv4.tcp_rfc1337 = 1",
        "net.ipv4.icmp_echo_ignore_broadcasts = 1",
        "net.ipv4.icmp_ignore_bogus_error_responses = 1",
        "",
        "net.ipv6.conf.all.accept_redirects = 0",
        "net.ipv6.conf.default.accept_redirects = 0",
        "net.ipv6.conf.all.accept_source_route = 0",
        "net.ipv6.conf.default.accept_source_route = 0",
        "net.ipv6.conf.all.forwarding = 0",
        "net.ipv6.conf.default.forwarding = 0",
        "",
        "vm.swappiness = 10",
        "vm.vfs_cache_pressure = 50",
      ].join("\n"),
    });

    // Persistent systemd-journald storage with bounded disk usage
    files.push({
      path: "/etc/systemd/journald.conf.d/99-persistent.conf",
      permissions: "0644",
      content: [
        "[Journal]",
        "Storage=persistent",
        "SystemMaxUse=200M",
      ].join("\n"),
    });

    // PAM password quality baseline
    files.push({
      path: "/etc/security/pwquality.conf.d/99-hardening.conf",
      permissions: "0644",
      defer: true,
      content: "minlen = 12",
    });

    // PAM faillock baseline (excludes even_deny_root to preserve break-glass access)
    files.push({
      path: "/etc/security/faillock.conf",
      permissions: "0644",
      defer: true,
      content: [
        "deny = 5",
        "fail_interval = 900",
        "unlock_time = 600",
      ].join("\n"),
    });

    if (ctx.swapMode === "zram") {
      files.push({
        path: "/etc/systemd/zram-generator.conf",
        permissions: "0644",
        defer: true,
        content: [
          "[zram0]",
          "zram-size = min(ram / 2, 4096)",
          "compression-algorithm = zstd",
        ].join("\n"),
      });
    }

    if (opts.enableFail2ban) {
      const f2bLines = [
        "[sshd]",
        "enabled = true",
        "backend = systemd",
        "maxretry = 3",
        "findtime = 10m",
        "bantime = 1h",
      ];
      if (opts.enableNftables) {
        f2bLines.push("banaction = nftables-multiport");
      }
      files.push({
        path: "/etc/fail2ban/jail.d/99-sshd.conf",
        permissions: "0644",
        defer: true,
        content: f2bLines.join("\n"),
      });
    }

    if (opts.enableAuditd) {
      const auditRules = [
        "-D",
        "-b 8192",
        "-f 1",
        "-w /etc/passwd -p wa -k identity",
        "-w /etc/group -p wa -k identity",
        "-w /etc/shadow -p wa -k identity",
        "-w /etc/gshadow -p wa -k identity",
        "-w /etc/sudoers -p wa -k priv-esc",
        "-w /etc/sudoers.d/ -p wa -k priv-esc",
        "-w /etc/ssh/sshd_config -p wa -k sshd",
        "-w /etc/ssh/sshd_config.d/ -p wa -k sshd",
        "-w /etc/pam.d/ -p wa -k pam",
        "-w /etc/crontab -p wa -k cron",
        "-w /etc/cron.d/ -p wa -k cron",
        "-w /var/spool/cron/ -p wa -k cron",
        "-w /etc/ld.so.preload -p wa -k preload",
        "-w /etc/nftables.conf -p wa -k firewall",
        "-w /etc/systemd/system/ -p wa -k systemd",
        "-w /etc/sysctl.d/ -p wa -k sysctl",
        "-w /usr/local/bin/ -p wa -k custom-bins",
        "-w /usr/local/sbin/ -p wa -k custom-bins",
        "-w /etc/audit/ -p wa -k audit-cfg",
      ];
      if (ctx.installHaproxy) {
        auditRules.push("-w /etc/haproxy/ -p wa -k proxy");
      }
      if (ctx.installNginx) {
        auditRules.push("-w /etc/nginx/ -p wa -k proxy");
      }
      if (ctx.installCaddy) {
        auditRules.push("-w /etc/caddy/ -p wa -k proxy");
      }
      if (opts.installTailscale) {
        auditRules.push("-w /etc/default/tailscaled -p wa -k vpn");
      }
      if (ctx.enableRestic) {
        auditRules.push("-w /etc/restic-backup.env -p wa -k backup-cfg");
      }
      if (ctx.enableAide) {
        auditRules.push("-w /etc/aide/ -p wa -k audit-cfg");
      }
      if (ctx.enableServerAudit) {
        auditRules.push("-w /usr/local/sbin/audit.sh -p wa -k audit-cfg");
      }
      auditRules.push(
        "-a always,exit -F arch=b64 -S init_module -S delete_module -S finit_module -k kernel-modules",
        "-a always,exit -F arch=b64 -S execve -C uid!=euid -F euid=0 -F auid>=1000 -F auid!=4294967295 -k priv-exec"
      );
      files.push({
        path: "/etc/audit/rules.d/99-hardening.rules",
        permissions: "0644",
        defer: true,
        content: auditRules.join("\n"),
      });
    }

    if (ctx.enableAide) {
      const aideLines = [
        "CloudInitWatch = p+i+n+u+g+s+m+c+sha256",
        "/etc/passwd CloudInitWatch",
        "/etc/shadow CloudInitWatch",
        "/etc/group CloudInitWatch",
        "/etc/sudoers CloudInitWatch",
        "/etc/sudoers.d CloudInitWatch",
        "/etc/ssh CloudInitWatch",
        "/etc/systemd/system CloudInitWatch",
        "/etc/cron.d CloudInitWatch",
        "/etc/nftables.conf CloudInitWatch",
        "/usr/local/bin CloudInitWatch",
        "/usr/local/sbin CloudInitWatch",
        "/etc/audit CloudInitWatch",
        "/etc/aide CloudInitWatch",
      ];
      if (ctx.installHaproxy) aideLines.push("/etc/haproxy CloudInitWatch");
      if (ctx.installNginx) aideLines.push("/etc/nginx CloudInitWatch");
      if (ctx.installCaddy) aideLines.push("/etc/caddy CloudInitWatch");
      if (ctx.enableServerAudit) aideLines.push("/usr/local/sbin/audit.sh CloudInitWatch");
      files.push(
        {
          path: "/etc/aide/aide.conf.d/99-cloud-init",
          permissions: "0644",
          defer: true,
          content: aideLines.join("\n"),
        },
        {
          path: "/etc/systemd/system/aide-check.service",
          permissions: "0644",
          content: [
            "[Unit]",
            "Description=AIDE file integrity check",
            ...(ctx.hasAnyAlertChannel ? ["OnFailure=notify-onfailure@%n.service"] : []),
            "",
            "[Service]",
            "Type=oneshot",
            "ExecStart=/bin/bash -c 'CFG=/var/lib/aide/aide.conf.autogenerated; [[ -f \"$CFG\" ]] || CFG=/etc/aide/aide.conf; exec aide --config=\"$CFG\" --check'",
            "NoNewPrivileges=true",
            "ProtectHome=true",
            "PrivateTmp=true",
          ].join("\n"),
        },
        {
          path: "/etc/systemd/system/aide-check.timer",
          permissions: "0644",
          content: [
            "[Unit]",
            "Description=Daily AIDE file integrity check",
            "",
            "[Timer]",
            "OnCalendar=*-*-* 05:15:00",
            "Persistent=true",
            "RandomizedDelaySec=10min",
            "",
            "[Install]",
            "WantedBy=timers.target",
          ].join("\n"),
        }
      );
    }

    if (opts.unattendedUpgrades) {
      files.push({
        path: "/etc/apt/apt.conf.d/20auto-upgrades",
        permissions: "0644",
        content: [
          'APT::Periodic::Update-Package-Lists "1";',
          'APT::Periodic::Unattended-Upgrade "1";',
        ].join("\n"),
      });

      const origins = [
        '    "origin=Debian,codename=${distro_codename},label=Debian";',
        '    "origin=Debian,codename=${distro_codename}-updates,label=Debian";',
        '    "origin=Debian,codename=${distro_codename},label=Debian-Security";',
        '    "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";',
        '    "origin=Ubuntu,archive=${distro_codename}-security,label=Ubuntu";',
        '    "origin=Ubuntu,archive=${distro_codename}-updates,label=Ubuntu";',
      ];
      if (opts.installTailscale) {
        origins.push('    "origin=Tailscale,codename=${distro_codename},label=Tailscale";');
      }
      if (ctx.installHaproxy) {
        origins.push(`    "origin=PPA-haproxy,label=HAProxy ${ctx.hapVer}";`);
        origins.push(`    "origin=LP-PPA-vbernat-haproxy-${ctx.hapVer},codename=\${distro_codename}";`);
      }
      if (ctx.installNginx) {
        origins.push('    "origin=nginx,codename=${distro_codename},label=nginx";');
      }
      if (ctx.installPostgres && ctx.pgVersion !== "distro") {
        origins.push('    "origin=apt.postgresql.org,codename=${distro_codename}-pgdg";');
      }
      if (ctx.installMariadb && ctx.mariadbVersion !== "distro") {
        origins.push('    "origin=MariaDB,codename=${distro_codename},label=MariaDB";');
      }
      if (ctx.installClickhouse) {
        origins.push('    "origin=ClickHouse,label=ClickHouse";');
      }

      const rebootTime = sanitizeTime(opts.rebootTime, "04:00");
      const rebootSchedule = opts.rebootSchedule === "days" ? "days" : "daily";
      const rebootDays = sanitizeDays(opts.rebootDays);
      const uuLines = [
        "Unattended-Upgrade::Origins-Pattern {",
        ...origins,
        "};",
        'Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";',
        'Unattended-Upgrade::Remove-New-Unused-Dependencies "true";',
        'Unattended-Upgrade::Remove-Unused-Dependencies "true";',
      ];
      if (opts.autoReboot && rebootSchedule === "daily") {
        uuLines.push(
          'Unattended-Upgrade::Automatic-Reboot "true";',
          'Unattended-Upgrade::Automatic-Reboot-WithUsers "true";',
          `Unattended-Upgrade::Automatic-Reboot-Time "${rebootTime}";`
        );
      } else {
        uuLines.push('Unattended-Upgrade::Automatic-Reboot "false";');
      }
      files.push({
        path: "/etc/apt/apt.conf.d/52unattended-upgrades-custom",
        permissions: "0644",
        content: uuLines.join("\n"),
      });

      if (opts.autoReboot && rebootSchedule === "days") {
        const dayExpr = rebootDays.join(",");
        files.push(
          {
            path: "/etc/systemd/system/unattended-reboot.service",
            permissions: "0644",
            content: [
              "[Unit]",
              "Description=Scheduled reboot when /var/run/reboot-required exists",
              "ConditionPathExists=/var/run/reboot-required",
              ...(ctx.hasAnyAlertChannel ? ["OnFailure=notify-onfailure@%n.service"] : []),
              "",
              "[Service]",
              "Type=oneshot",
              "ExecStart=/sbin/shutdown -r now",
            ].join("\n"),
          },
          {
            path: "/etc/systemd/system/unattended-reboot.timer",
            permissions: "0644",
            content: [
              "[Unit]",
              `Description=Check for pending reboot on ${dayExpr} at ${rebootTime} (${ctx.tz})`,
              "",
              "[Timer]",
              `OnCalendar=${dayExpr} *-*-* ${rebootTime}:00`,
              "Persistent=false",
              "",
              "[Install]",
              "WantedBy=timers.target",
            ].join("\n"),
          }
        );
      }
    }

    return files;
  }

  function buildFirewallFiles(opts, ctx) {
    const files = [];

    if (opts.enableNftables) {
      const setDefs = [];
      if (ctx.hasPublicPorts && opts.cdnCloudflare) {
        setDefs.push(
          "    set cf_v4 {",
          "        type ipv4_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          "",
          "    set cf_v6 {",
          "        type ipv6_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }
      if (ctx.hasPublicPorts && opts.cdnBunny) {
        setDefs.push(
          "    set bunny_v4 {",
          "        type ipv4_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          "",
          "    set bunny_v6 {",
          "        type ipv6_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }
      if (ctx.hasPublicPorts && opts.cdnFastly) {
        setDefs.push(
          "    set fastly_v4 {",
          "        type ipv4_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          "",
          "    set fastly_v6 {",
          "        type ipv6_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }
      if (ctx.hasPublicPorts && opts.cdnCloudfront) {
        setDefs.push(
          "    set cloudfront_v4 {",
          "        type ipv4_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          "",
          "    set cloudfront_v6 {",
          "        type ipv6_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }
      if (ctx.hasPublicPorts && opts.cdnGcore) {
        setDefs.push(
          "    set gcore_v4 {",
          "        type ipv4_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          "",
          "    set gcore_v6 {",
          "        type ipv6_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }
      if ((ctx.hasPublicPorts || ctx.needDbCustomFirewall) && ctx.customV4.length > 0) {
        setDefs.push(
          "    set custom_v4 {",
          "        type ipv4_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }
      if ((ctx.hasPublicPorts || ctx.needDbCustomFirewall) && ctx.customV6.length > 0) {
        setDefs.push(
          "    set custom_v6 {",
          "        type ipv6_addr",
          "        flags interval",
          "        auto-merge",
          "    }",
          ""
        );
      }

      const rules = [
        '        iif "lo" accept',
        "        ct state established,related accept",
        "        ct state invalid drop",
      ];

      if (opts.allowPublicSsh) {
        rules.push(
          "",
          "        # Public SSH access",
          "        tcp dport 22 accept"
        );
      }

      if (opts.installTailscale) {
        rules.push("");
        if (opts.tsStrictFirewall) {
          const tsPorts = ["22"];
          if (opts.installNodeExporter) tsPorts.push("9100");
          if (ctx.needDbTailnetFirewall) {
            for (const p of ctx.dbTcpPorts) tsPorts.push(String(p));
          }
          rules.push(
            "        # Tailscale interface",
            tsPorts.length === 1
              ? `        iifname "tailscale0" tcp dport ${tsPorts[0]} accept`
              : `        iifname "tailscale0" tcp dport { ${tsPorts.join(", ")} } accept`,
            '        iifname "tailscale0" icmp type { echo-request, echo-reply, destination-unreachable, time-exceeded } limit rate 10/second burst 20 packets accept',
            '        iifname "tailscale0" icmpv6 type { echo-request, echo-reply, destination-unreachable, packet-too-big, time-exceeded, parameter-problem } limit rate 10/second burst 20 packets accept'
          );
        } else {
          rules.push('        iifname "tailscale0" accept');
        }
        rules.push(
          "",
          "        # Tailscale WireGuard UDP (IPv4 & IPv6)",
          "        udp dport 41641 accept"
        );
      }

      rules.push(
        "",
        "        # Essential IPv6 NDP/PMTU/MLD and rate-limited echo",
        "        icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-router-solicit, nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, mld-listener-query, mld-listener-report, mld-listener-done } accept",
        "        icmpv6 type { echo-request, echo-reply } limit rate 10/second burst 20 packets accept",
        "",
        "        # Essential IPv4 ICMP errors and rate-limited echo",
        "        icmp type { destination-unreachable, time-exceeded, parameter-problem } accept",
        "        icmp type { echo-request, echo-reply } limit rate 10/second burst 20 packets accept"
      );

      if (ctx.hasPublicPorts && ctx.hasAnyWhitelist) {
        rules.push("", "        # Allowed HTTP/HTTPS ingress");
        const activeSets = [];
        if (opts.cdnCloudflare) {
          activeSets.push(["ip", "cf_v4"], ["ip6", "cf_v6"]);
        }
        if (opts.cdnBunny) {
          activeSets.push(["ip", "bunny_v4"], ["ip6", "bunny_v6"]);
        }
        if (opts.cdnFastly) {
          activeSets.push(["ip", "fastly_v4"], ["ip6", "fastly_v6"]);
        }
        if (opts.cdnCloudfront) {
          activeSets.push(["ip", "cloudfront_v4"], ["ip6", "cloudfront_v6"]);
        }
        if (opts.cdnGcore) {
          activeSets.push(["ip", "gcore_v4"], ["ip6", "gcore_v6"]);
        }
        if (ctx.customV4.length > 0) {
          activeSets.push(["ip", "custom_v4"]);
        }
        if (ctx.customV6.length > 0) {
          activeSets.push(["ip6", "custom_v6"]);
        }

        if (ctx.tcpPublicPorts.length > 0) {
          const tcpExpr = ctx.tcpPublicPorts.length === 1 ? ctx.tcpPublicPorts[0] : `{ ${ctx.tcpPublicPorts.join(", ")} }`;
          for (const [fam, setName] of activeSets) {
            rules.push(`        ${fam} saddr @${setName} tcp dport ${tcpExpr} accept`);
          }
        }
        if (ctx.udp443) {
          for (const [fam, setName] of activeSets) {
            rules.push(`        ${fam} saddr @${setName} udp dport 443 accept`);
          }
        }
      }

      if (ctx.needDbCustomFirewall) {
        const dbPortExpr = ctx.dbTcpPorts.length === 1
          ? String(ctx.dbTcpPorts[0])
          : `{ ${ctx.dbTcpPorts.join(", ")} }`;
        rules.push("", "        # Database ingress from custom CIDRs");
        if (ctx.customV4.length > 0) {
          rules.push(`        ip saddr @custom_v4 tcp dport ${dbPortExpr} accept`);
        }
        if (ctx.customV6.length > 0) {
          rules.push(`        ip6 saddr @custom_v6 tcp dport ${dbPortExpr} accept`);
        }
      }

      const nftLines = [
        "#!/usr/sbin/nft -f",
        "flush ruleset",
        "",
        "table inet firewall {",
        ...setDefs,
        "    chain input {",
        "        type filter hook input priority filter; policy drop;",
        "",
        ...rules,
        "    }",
        "",
        "    chain forward {",
        "        type filter hook forward priority filter; policy drop;",
        "    }",
        "}",
      ];
      if (ctx.needNftCdn) {
        nftLines.push("", 'include "/etc/nftables.d/*.nft"');
        files.push({
          path: "/etc/nftables.d/cdn-sets.nft",
          permissions: "0644",
          defer: true,
          content: "# Populated atomically by /usr/local/bin/cdn-whitelist.sh",
        });
      }

      files.push({
        path: "/etc/nftables.conf",
        permissions: "0644",
        defer: true,
        content: nftLines.join("\n"),
      });
    }

    if (ctx.needCdnScript) {
      const cdnLines = [
        "#!/bin/bash",
        "set -euo pipefail",
        "",
        'log() { echo "[cdn-whitelist] $1"; }',
        "",
        'TMP_DIR="$(mktemp -d)"',
        "trap 'rm -rf \"$TMP_DIR\"' EXIT",
        "",
      ];

      if (ctx.hasPlainCdn) {
        cdnLines.push(
          "fetch_and_clean() {",
          '    local url="$1" regex="$2" out="$3" min_count="$4"',
          '    curl -fsSL --retry 3 --max-time 15 "$url" -o "${out}.raw"',
          "    sed -i 's/\\r$//' \"${out}.raw\"",
          '    grep -E "$regex" "${out}.raw" > "$out"',
          "    local count",
          '    count="$(wc -l < "$out")"',
          '    if [[ "$count" -lt "$min_count" ]]; then',
          '        log "ERROR: dataset from $url too short ($count lines)" >&2',
          "        exit 1",
          "    fi",
          "}",
          ""
        );
      }

      if (ctx.hasJsonCdn) {
        cdnLines.push(
          "fetch_json_cidrs() {",
          '    local url="$1" jq_v4="$2" jq_v6="$3" out_v4="$4" out_v6="$5" min_v4="$6" min_v6="$7"',
          '    local raw="${out_v4}.json"',
          '    curl -fsSL --retry 3 --max-time 20 "$url" -o "$raw"',
          '    jq -r "$jq_v4" "$raw" | tr -d \'\\r\' | grep -E "$IPV4_RE" > "$out_v4" || true',
          '    jq -r "$jq_v6" "$raw" | tr -d \'\\r\' | grep -E "$IPV6_RE" > "$out_v6" || true',
          "    local c4 c6",
          '    c4="$(wc -l < "$out_v4")"',
          '    c6="$(wc -l < "$out_v6")"',
          '    if [[ "$c4" -lt "$min_v4" || "$c6" -lt "$min_v6" ]]; then',
          '        log "ERROR: dataset from $url too short (v4=$c4, v6=$c6)" >&2',
          "        exit 1",
          "    fi",
          "}",
          ""
        );
      }

      if (ctx.hasDynamicCdn) {
        cdnLines.push(
          "IPV4_RE='^[0-9]{1,3}(\\.[0-9]{1,3}){3}(/[0-9]{1,2})?$'",
          "IPV6_RE='^[0-9a-fA-F:]+(/[0-9]{1,3})?$'",
          ""
        );
      }

      if (ctx.needNftCdn) {
        cdnLines.push(
          'SETS_FILE="/etc/nftables.d/cdn-sets.nft"',
          'NFT_CONF="/etc/nftables.conf"',
          'OUT_FILE="$TMP_DIR/cdn-sets.nft"',
          'echo "# Generated atomically by /usr/local/bin/cdn-whitelist.sh" > "$OUT_FILE"'
        );
      }
      cdnLines.push(': > "$TMP_DIR/all_cidrs"');

      if (opts.cdnCloudflare) {
        cdnLines.push(
          'fetch_and_clean "https://www.cloudflare.com/ips-v4" "$IPV4_RE" "$TMP_DIR/cf_v4" 5',
          'fetch_and_clean "https://www.cloudflare.com/ips-v6" "$IPV6_RE" "$TMP_DIR/cf_v6" 5',
          'cat "$TMP_DIR/cf_v4" "$TMP_DIR/cf_v6" >> "$TMP_DIR/all_cidrs"'
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            'echo "add element inet firewall cf_v4 { $(paste -sd, "$TMP_DIR/cf_v4") }" >> "$OUT_FILE"',
            'echo "add element inet firewall cf_v6 { $(paste -sd, "$TMP_DIR/cf_v6") }" >> "$OUT_FILE"'
          );
        }
      }
      if (opts.cdnBunny) {
        cdnLines.push(
          'fetch_and_clean "https://api.bunny.net/system/edgeserverlist/plain" "$IPV4_RE" "$TMP_DIR/bunny_v4" 5',
          'fetch_and_clean "https://api.bunny.net/system/edgeserverlist/ipv6/plain" "$IPV6_RE" "$TMP_DIR/bunny_v6" 5',
          'cat "$TMP_DIR/bunny_v4" "$TMP_DIR/bunny_v6" >> "$TMP_DIR/all_cidrs"'
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            'echo "add element inet firewall bunny_v4 { $(paste -sd, "$TMP_DIR/bunny_v4") }" >> "$OUT_FILE"',
            'echo "add element inet firewall bunny_v6 { $(paste -sd, "$TMP_DIR/bunny_v6") }" >> "$OUT_FILE"'
          );
        }
      }
      if (opts.cdnFastly) {
        cdnLines.push(
          'fetch_json_cidrs "https://api.fastly.com/public-ip-list" \'.addresses[]\' \'.ipv6_addresses[]\' "$TMP_DIR/fastly_v4" "$TMP_DIR/fastly_v6" 5 1',
          'cat "$TMP_DIR/fastly_v4" "$TMP_DIR/fastly_v6" >> "$TMP_DIR/all_cidrs"'
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            'echo "add element inet firewall fastly_v4 { $(paste -sd, "$TMP_DIR/fastly_v4") }" >> "$OUT_FILE"',
            'echo "add element inet firewall fastly_v6 { $(paste -sd, "$TMP_DIR/fastly_v6") }" >> "$OUT_FILE"'
          );
        }
      }
      if (opts.cdnCloudfront) {
        cdnLines.push(
          'fetch_json_cidrs "https://ip-ranges.amazonaws.com/ip-ranges.json" \'.prefixes[] | select(.service == "CLOUDFRONT") | .ip_prefix\' \'.ipv6_prefixes[] | select(.service == "CLOUDFRONT") | .ipv6_prefix\' "$TMP_DIR/cloudfront_v4" "$TMP_DIR/cloudfront_v6" 5 5',
          'cat "$TMP_DIR/cloudfront_v4" "$TMP_DIR/cloudfront_v6" >> "$TMP_DIR/all_cidrs"'
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            'echo "add element inet firewall cloudfront_v4 { $(paste -sd, "$TMP_DIR/cloudfront_v4") }" >> "$OUT_FILE"',
            'echo "add element inet firewall cloudfront_v6 { $(paste -sd, "$TMP_DIR/cloudfront_v6") }" >> "$OUT_FILE"'
          );
        }
      }
      if (opts.cdnGcore) {
        cdnLines.push(
          'fetch_json_cidrs "https://api.gcore.com/cdn/public-ip-list" \'.addresses[]\' \'.addresses_v6[]\' "$TMP_DIR/gcore_v4" "$TMP_DIR/gcore_v6" 5 5',
          'cat "$TMP_DIR/gcore_v4" "$TMP_DIR/gcore_v6" >> "$TMP_DIR/all_cidrs"'
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            'echo "add element inet firewall gcore_v4 { $(paste -sd, "$TMP_DIR/gcore_v4") }" >> "$OUT_FILE"',
            'echo "add element inet firewall gcore_v6 { $(paste -sd, "$TMP_DIR/gcore_v6") }" >> "$OUT_FILE"'
          );
        }
      }
      if (ctx.customV4.length > 0) {
        cdnLines.push(
          `printf '%s\\n' ${ctx.customV4.map((c) => shellSingleQuote(c)).join(" ")} >> "$TMP_DIR/all_cidrs"`
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            `echo 'add element inet firewall custom_v4 { ${ctx.customV4.join(", ")} }' >> "$OUT_FILE"`
          );
        }
      }
      if (ctx.customV6.length > 0) {
        cdnLines.push(
          `printf '%s\\n' ${ctx.customV6.map((c) => shellSingleQuote(c)).join(" ")} >> "$TMP_DIR/all_cidrs"`
        );
        if (ctx.needNftCdn) {
          cdnLines.push(
            `echo 'add element inet firewall custom_v6 { ${ctx.customV6.join(", ")} }' >> "$OUT_FILE"`
          );
        }
      }

      if (ctx.needNftCdn) {
        cdnLines.push(
          "",
          'mkdir -p "$(dirname "$SETS_FILE")"',
          'BACKUP_FILE=""',
          'if [[ -f "$SETS_FILE" ]]; then',
          '    BACKUP_FILE="$TMP_DIR/cdn-sets.nft.prev"',
          '    cp -a "$SETS_FILE" "$BACKUP_FILE"',
          "fi",
          'install -m 0644 "$OUT_FILE" "$SETS_FILE"',
          'if ! nft -f "$NFT_CONF"; then',
          '    log "ERROR: nftables reload failed, restoring previous sets file" >&2',
          '    if [[ -n "$BACKUP_FILE" ]]; then',
          '        install -m 0644 "$BACKUP_FILE" "$SETS_FILE"',
          '        nft -f "$NFT_CONF" || true',
          "    fi",
          "    exit 1",
          "fi",
          'log "CDN IP sets updated atomically"'
        );
      }

      if (ctx.needRealIpSync) {
        cdnLines.push(
          "",
          'sort -u "$TMP_DIR/all_cidrs" | grep -E \'.\' > "$TMP_DIR/all_cidrs_unique" || true'
        );
        if (ctx.installHaproxy) {
          cdnLines.push(
            'if [[ -d /etc/haproxy ]]; then',
            '    HAP_LIST="/etc/haproxy/cdn-ips.lst"',
            '    HAP_BAK=""',
            '    [[ -f "$HAP_LIST" ]] && HAP_BAK="$TMP_DIR/cdn-ips.lst.prev" && cp -a "$HAP_LIST" "$HAP_BAK"',
            '    install -m 0644 "$TMP_DIR/all_cidrs_unique" "$HAP_LIST"',
            '    if command -v haproxy >/dev/null 2>&1 && [[ -f /etc/haproxy/haproxy.cfg ]]; then',
            '        if ! haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1; then',
            '            log "ERROR: haproxy config check failed after updating $HAP_LIST, restoring backup" >&2',
            '            [[ -n "$HAP_BAK" ]] && install -m 0644 "$HAP_BAK" "$HAP_LIST" || rm -f "$HAP_LIST"',
            "            exit 1",
            "        fi",
            "        systemctl is-active --quiet haproxy 2>/dev/null && systemctl reload haproxy || true",
            "    fi",
            '    log "Updated HAProxy CDN IP list ($HAP_LIST)"',
            "fi"
          );
        } else if (ctx.installNginx) {
          const noCustom = ctx.customV4.length === 0 && ctx.customV6.length === 0;
          const onlyCloudflare = opts.cdnCloudflare && !opts.cdnBunny && !opts.cdnFastly && !opts.cdnCloudfront && !opts.cdnGcore && noCustom;
          const onlyFastly = opts.cdnFastly && !opts.cdnCloudflare && !opts.cdnBunny && !opts.cdnCloudfront && !opts.cdnGcore && noCustom;
          const realIpHeader = onlyCloudflare
            ? "CF-Connecting-IP"
            : onlyFastly
              ? "Fastly-Client-IP"
              : "X-Forwarded-For";
          cdnLines.push(
            'if [[ -d /etc/nginx/conf.d ]]; then',
            '    NG_FILE="/etc/nginx/conf.d/99-cdn-realip.conf"',
            '    NG_OUT="$TMP_DIR/99-cdn-realip.conf"',
            '    echo "# Generated atomically by /usr/local/bin/cdn-whitelist.sh" > "$NG_OUT"',
            '    while IFS= read -r cidr; do',
            '        [[ -n "$cidr" ]] && echo "set_real_ip_from ${cidr};" >> "$NG_OUT"',
            '    done < "$TMP_DIR/all_cidrs_unique"',
            '    echo "real_ip_recursive on;" >> "$NG_OUT"',
            `    echo "real_ip_header ${realIpHeader};" >> "$NG_OUT"`,
            '    NG_BAK=""',
            '    [[ -f "$NG_FILE" ]] && NG_BAK="$TMP_DIR/99-cdn-realip.conf.prev" && cp -a "$NG_FILE" "$NG_BAK"',
            '    install -m 0644 "$NG_OUT" "$NG_FILE"',
            '    if command -v nginx >/dev/null 2>&1; then',
            '        if ! nginx -t >/dev/null 2>&1; then',
            '            log "ERROR: nginx -t failed after updating $NG_FILE, restoring backup" >&2',
            '            [[ -n "$NG_BAK" ]] && install -m 0644 "$NG_BAK" "$NG_FILE" || rm -f "$NG_FILE"',
            "            exit 1",
            "        fi",
            "        systemctl is-active --quiet nginx 2>/dev/null && systemctl reload nginx || true",
            "    fi",
            '    log "Updated Nginx CDN real-IP config ($NG_FILE)"',
            "fi"
          );
        } else if (ctx.installCaddy) {
          cdnLines.push(
            'if [[ -d /etc/caddy ]]; then',
            '    CD_FILE="/etc/caddy/cdn-trusted-proxies.caddy"',
            '    CD_OUT="$TMP_DIR/cdn-trusted-proxies.caddy"',
            '    CADDY_IPS="$(paste -sd\' \' "$TMP_DIR/all_cidrs_unique")"',
            '    if [[ -n "$CADDY_IPS" ]]; then',
            '        echo "trusted_proxies static ${CADDY_IPS}" > "$CD_OUT"',
            "    else",
            '        echo "# No CDN ranges configured" > "$CD_OUT"',
            "    fi",
            '    CD_BAK=""',
            '    [[ -f "$CD_FILE" ]] && CD_BAK="$TMP_DIR/cdn-trusted-proxies.caddy.prev" && cp -a "$CD_FILE" "$CD_BAK"',
            '    install -m 0644 "$CD_OUT" "$CD_FILE"',
            '    if command -v caddy >/dev/null 2>&1 && [[ -f /etc/caddy/Caddyfile ]]; then',
            '        if ! caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile >/dev/null 2>&1; then',
            '            log "ERROR: caddy validate failed after updating $CD_FILE, restoring backup" >&2',
            '            [[ -n "$CD_BAK" ]] && install -m 0644 "$CD_BAK" "$CD_FILE" || rm -f "$CD_FILE"',
            "            exit 1",
            "        fi",
            "        systemctl is-active --quiet caddy 2>/dev/null && systemctl reload caddy || true",
            "    fi",
            '    log "Updated Caddy trusted_proxies snippet ($CD_FILE)"',
            "fi"
          );
        }
      }

      files.push({
        path: "/usr/local/bin/cdn-whitelist.sh",
        permissions: "0700",
        content: cdnLines.join("\n"),
      });

      if (ctx.hasDynamicCdn && ctx.cdnSchedule !== "boot_only") {
        let onCal = "hourly";
        let desc = "Run CDN whitelist updater hourly";
        if (ctx.cdnSchedule === "every_n_hours") {
          const n = clampInt(opts.cdnEveryHours, 2, 12, 6);
          onCal = `*-*-* 00/${n}:00:00`;
          desc = `Run CDN whitelist updater every ${n} hours`;
        } else if (ctx.cdnSchedule === "daily") {
          const ct = sanitizeTime(opts.cdnTime, "03:00");
          onCal = `*-*-* ${ct}:00`;
          desc = `Run CDN whitelist updater daily at ${ct} (${ctx.tz})`;
        } else if (ctx.cdnSchedule === "weekly") {
          const ct = sanitizeTime(opts.cdnTime, "03:00");
          const cDays = sanitizeDays(opts.cdnDays);
          const dayExpr = cDays.join(",");
          onCal = `${dayExpr} *-*-* ${ct}:00`;
          desc = `Run CDN whitelist updater on ${dayExpr} at ${ct} (${ctx.tz})`;
        }
        const afterDeps = opts.enableNftables
          ? "After=network-online.target nftables.service"
          : "After=network-online.target";
        files.push(
          {
            path: "/etc/systemd/system/cdn-whitelist.service",
            permissions: "0644",
            content: [
              "[Unit]",
              "Description=Update CDN IP sets and proxy real-IP configuration",
              afterDeps,
              "Wants=network-online.target",
              ...(ctx.hasAnyAlertChannel ? ["OnFailure=notify-onfailure@%n.service"] : []),
              "",
              "[Service]",
              "Type=oneshot",
              "ExecStart=/usr/local/bin/cdn-whitelist.sh",
              "NoNewPrivileges=true",
              "ProtectHome=true",
              "PrivateTmp=true",
            ].join("\n"),
          },
          {
            path: "/etc/systemd/system/cdn-whitelist.timer",
            permissions: "0644",
            content: [
              "[Unit]",
              `Description=${desc}`,
              "",
              "[Timer]",
              `OnCalendar=${onCal}`,
              "RandomizedDelaySec=120",
              "Persistent=true",
              "",
              "[Install]",
              "WantedBy=timers.target",
            ].join("\n"),
          }
        );
      }
    }

    return files;
  }

  function buildWebHardeningFiles(ctx) {
    if (ctx.installHaproxy) {
      return [
        {
          path: "/etc/systemd/system/haproxy.service.d/hardening.conf",
          permissions: "0644",
          content: [
            "[Service]",
            "NoNewPrivileges=true",
            "ProtectHome=true",
            "ProtectSystem=strict",
            "ReadWritePaths=/run -/var/lib/haproxy",
            "ProtectKernelTunables=true",
            "ProtectKernelModules=true",
            "ProtectKernelLogs=true",
            "ProtectControlGroups=true",
            "ProtectClock=true",
            "ProtectHostname=true",
            "PrivateTmp=true",
            "RestrictNamespaces=true",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_SYS_CHROOT CAP_KILL CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER",
          ].join("\n"),
        },
      ];
    }
    if (ctx.installNginx) {
      return [
        {
          path: "/etc/systemd/system/nginx.service.d/hardening.conf",
          permissions: "0644",
          content: [
            "[Service]",
            "NoNewPrivileges=true",
            "ProtectHome=true",
            "ProtectSystem=strict",
            "ReadWritePaths=/run /var/log/nginx -/var/cache/nginx -/var/lib/nginx",
            "ProtectKernelTunables=true",
            "ProtectKernelModules=true",
            "ProtectKernelLogs=true",
            "ProtectControlGroups=true",
            "ProtectClock=true",
            "ProtectHostname=true",
            "PrivateTmp=true",
            "RestrictNamespaces=true",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
            "CapabilityBoundingSet=CAP_NET_BIND_SERVICE CAP_SETUID CAP_SETGID CAP_DAC_OVERRIDE CAP_CHOWN",
          ].join("\n"),
        },
      ];
    }
    if (ctx.installCaddy) {
      return [
        {
          path: "/etc/systemd/system/caddy.service.d/hardening.conf",
          permissions: "0644",
          content: [
            "[Service]",
            "NoNewPrivileges=true",
            "ProtectHome=true",
            "ProtectSystem=strict",
            "ReadWritePaths=/var/lib/caddy /etc/caddy /run",
            "ProtectKernelTunables=true",
            "ProtectKernelModules=true",
            "ProtectKernelLogs=true",
            "ProtectControlGroups=true",
            "ProtectClock=true",
            "ProtectHostname=true",
            "PrivateTmp=true",
            "RestrictNamespaces=true",
            "RestrictSUIDSGID=true",
            "LockPersonality=true",
          ].join("\n"),
        },
      ];
    }
    return [];
  }

  function appendBaseInit(initLines, opts, ctx) {
    initLines.push(
      "#!/bin/bash",
      "set -euo pipefail",
      "export DEBIAN_FRONTEND=noninteractive",
      'TMP_DIR=""',
      'CADDY_TMP=""',
      'VINYL_TMP=""',
      'RESTIC_TMP=""',
      'AUDIT_TMP=""',
      "TEMP_PKGS=()",
      "trap 'rm -rf \"${TMP_DIR:-}\" \"${CADDY_TMP:-}\" \"${VINYL_TMP:-}\" \"${RESTIC_TMP:-}\" \"${AUDIT_TMP:-}\"' EXIT",
      "",
      "install_temp_pkgs() {",
      "    local missing=()",
      '    for p in "$@"; do',
      '        dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p")',
      "    done",
      '    if [[ "${#missing[@]}" -gt 0 ]]; then',
      '        apt-get install -y --no-install-recommends "${missing[@]}"',
      '        TEMP_PKGS+=("${missing[@]}")',
      "    fi",
      "}",
      "",
      "if [[ -f /etc/os-release ]]; then",
      "    # shellcheck disable=SC1091",
      "    . /etc/os-release",
      '    ID="${ID:-debian}"',
      '    VERSION_CODENAME="${VERSION_CODENAME:-$(lsb_release -cs 2>/dev/null || true)}"',
      "else",
      '    echo "Cannot detect OS. /etc/os-release missing." >&2',
      "    exit 1",
      "fi",
      "",
      "# Persistent journald",
      "mkdir -p /var/log/journal",
      "systemctl restart systemd-journald 2>/dev/null || true",
      "",
      "# Default password aging and length policy (harmless for SSH-key-only or locked accounts)",
      "if [[ -f /etc/login.defs ]]; then",
      "    sed -i -E 's/^[[:space:]]*PASS_MAX_DAYS[[:space:]]+99999([[:space:]]|$)/PASS_MAX_DAYS\\t365\\1/' /etc/login.defs",
      "    sed -i -E 's/^[[:space:]]*PASS_MIN_LEN[[:space:]]+([0-9]|1[01])([[:space:]]|$)/PASS_MIN_LEN\\t12\\2/' /etc/login.defs",
      "fi",
      "",
      "# Temp and shared memory mount hardening",
      "if [[ -r /proc/mounts ]]; then",
      '    SHM_OPTS="$(awk \'$2 == "/dev/shm" {print $4; exit}\' /proc/mounts || true)"',
      '    if [[ -n "$SHM_OPTS" ]]; then',
      '        if ! grep -qE \'(^|,)nodev(,|$)\' <<< "$SHM_OPTS" || ! grep -qE \'(^|,)nosuid(,|$)\' <<< "$SHM_OPTS" || ! grep -qE \'(^|,)noexec(,|$)\' <<< "$SHM_OPTS"; then',
      '            if [[ -w /etc/fstab ]] && ! awk \'$1 !~ /^#/ && $2 == "/dev/shm" {found=1} END{exit !found}\' /etc/fstab; then',
      '                echo "tmpfs /dev/shm tmpfs defaults,nodev,nosuid,noexec 0 0" >> /etc/fstab',
      "            fi",
      "            mount -o remount,nodev,nosuid,noexec /dev/shm 2>/dev/null || true",
      "        fi",
      "    fi",
      "    for tmp_mp in /tmp /var/tmp; do",
      '        TMP_OPTS="$(awk -v mp="$tmp_mp" \'$2 == mp {print $4; exit}\' /proc/mounts || true)"',
      '        if [[ -n "$TMP_OPTS" ]]; then',
      '            if ! grep -qE \'(^|,)nodev(,|$)\' <<< "$TMP_OPTS" || ! grep -qE \'(^|,)nosuid(,|$)\' <<< "$TMP_OPTS"; then',
      '                mount -o remount,nodev,nosuid "$tmp_mp" 2>/dev/null || true',
      "            fi",
      "        fi",
      "    done",
      "fi",
      "chmod 1777 /tmp /var/tmp /dev/shm 2>/dev/null || true",
      "",
      "# Tighten existing SSH directory, authorized_keys, and host private key permissions",
      "for ssh_dir in /root/.ssh /home/*/.ssh; do",
      '    [[ -d "$ssh_dir" ]] || continue',
      '    chmod 0700 "$ssh_dir" 2>/dev/null || true',
      '    [[ -f "${ssh_dir}/authorized_keys" ]] && chmod go-w "${ssh_dir}/authorized_keys" 2>/dev/null || true',
      "done",
      "for host_key in /etc/ssh/ssh_host_*_key; do",
      '    [[ -f "$host_key" ]] && chmod 0600 "$host_key" 2>/dev/null || true',
      "done"
    );

    if (opts.enableNftables) {
      initLines.push(
        "",
        "# Remove pre-installed ufw when managing the firewall with nftables",
        "if dpkg -s ufw >/dev/null 2>&1; then",
        "    systemctl disable --now ufw 2>/dev/null || true",
        "    apt-get purge -y ufw >/dev/null 2>&1 || true",
        "fi"
      );
    }

    initLines.push(
      "",
      "# NTP time synchronization",
      'NTP_OK="false"',
      "if command -v timedatectl >/dev/null 2>&1; then",
      '    if [[ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" == "yes" ]]; then',
      '        NTP_OK="true"',
      "    fi",
      "fi",
      'if [[ "$NTP_OK" == "false" ]] && command -v systemctl >/dev/null 2>&1; then',
      "    for ntp_svc in chronyd chrony systemd-timesyncd ntpd; do",
      '        if systemctl is-active --quiet "$ntp_svc" 2>/dev/null; then',
      '            NTP_OK="true"',
      "            break",
      "        fi",
      "    done",
      "fi",
      'if [[ "$NTP_OK" == "false" ]]; then',
      "    if systemctl list-unit-files systemd-timesyncd.service >/dev/null 2>&1 && systemctl list-unit-files systemd-timesyncd.service | grep -q systemd-timesyncd; then",
      "        systemctl enable --now systemd-timesyncd 2>/dev/null || true",
      "    elif systemctl list-unit-files chrony.service >/dev/null 2>&1 && systemctl list-unit-files chrony.service | grep -q chrony; then",
      "        systemctl enable --now chrony 2>/dev/null || true",
      "    else",
      "        apt-get update || true",
      "        if apt-get install -y --no-install-recommends systemd-timesyncd 2>/dev/null; then",
      "            systemctl enable --now systemd-timesyncd 2>/dev/null || true",
      "        elif apt-get install -y --no-install-recommends chrony 2>/dev/null; then",
      "            systemctl enable --now chrony 2>/dev/null || true",
      "        else",
      '            echo "WARNING: could not install or start an NTP daemon in this environment"',
      "        fi",
      "    fi",
      "fi"
    );

    if (ctx.swapMode === "swapfile") {
      initLines.push(
        "",
        "# Swapfile",
        `SWAP_MB="${ctx.swapSizeMb}"`,
        'if [[ ! -f /swapfile ]] && ! awk \'$1 == "/swapfile" {found=1} END{exit !found}\' /proc/swaps 2>/dev/null; then',
        '    if fallocate -l "${SWAP_MB}M" /swapfile 2>/dev/null || dd if=/dev/zero of=/swapfile bs=1M count="$SWAP_MB" status=none; then',
        "        chmod 0600 /swapfile",
        "        if mkswap /swapfile >/dev/null 2>&1 && swapon /swapfile 2>/dev/null; then",
        '            if [[ -w /etc/fstab ]] && ! awk \'$1 !~ /^#/ && $1 == "/swapfile" {found=1} END{exit !found}\' /etc/fstab; then',
        '                echo "/swapfile none swap sw 0 0" >> /etc/fstab',
        "            fi",
        "        else",
        '            echo "WARNING: swapon rejected by kernel/container; removing /swapfile"',
        "            rm -f /swapfile",
        "        fi",
        "    else",
        '        echo "WARNING: could not allocate /swapfile"',
        "    fi",
        "fi"
      );
    } else if (ctx.swapMode === "zram") {
      initLines.push(
        "",
        "# zram",
        "systemctl daemon-reload",
        'systemctl start systemd-zram-setup@zram0.service 2>/dev/null || echo "WARNING: zram setup unavailable in this kernel/container"'
      );
    }
  }

  function appendOpenSshInit(initLines, ctx) {
    const allowLine = ctx.allowUsers.length > 0 ? `AllowUsers ${ctx.allowUsers.join(" ")}` : null;
    initLines.push(
      "",
      "# OpenSSH",
      "if command -v sshd >/dev/null 2>&1; then",
      "    mkdir -p /etc/ssh/sshd_config.d /run/sshd",
      "    if [[ ! -f /etc/ssh/ssh_host_ed25519_key ]]; then",
      "        ssh-keygen -A",
      "    fi",
      '    SUPPORTED_KEX="$(ssh -Q kex 2>/dev/null || true)"',
      '    if [[ -z "$SUPPORTED_KEX" ]]; then',
      '        SUPPORTED_KEX="$(sshd -T -f /dev/null 2>/dev/null | awk \'tolower($1) == "kexalgorithms" { gsub(",", "\\n", $2); print $2; exit }\' || true)"',
      "    fi",
      "    PQ_KEX=()",
      "    for alg in mlkem768x25519-sha256 sntrup761x25519-sha512 sntrup761x25519-sha512@openssh.com; do",
      '        if echo "$SUPPORTED_KEX" | grep -qx "$alg"; then',
      '            PQ_KEX+=("$alg")',
      "        fi",
      "    done",
      '    if [[ "${#PQ_KEX[@]}" -eq 0 ]]; then',
      '        PQ_KEX=("curve25519-sha256")',
      "    fi",
      '    KEX_LIST="$(IFS=,; echo "${PQ_KEX[*]}")"',
      '    SUPPORTED_KEYS="$(ssh -Q key 2>/dev/null || true)"',
      '    if [[ -z "$SUPPORTED_KEYS" ]]; then',
      '        SUPPORTED_KEYS="$(sshd -T -f /dev/null 2>/dev/null | awk \'tolower($1) == "hostkeyalgorithms" { gsub(",", "\\n", $2); print $2; exit }\' || true)"',
      "    fi",
      '    HOST_KEY_LINES=("HostKey /etc/ssh/ssh_host_ed25519_key")',
      '    HOST_KEY_ALGS="ssh-ed25519,ssh-ed25519-cert-v01@openssh.com"',
      '    PUBKEY_ALGS="ssh-ed25519,ssh-ed25519-cert-v01@openssh.com,sk-ssh-ed25519@openssh.com,sk-ssh-ed25519-cert-v01@openssh.com"',
      '    if echo "$SUPPORTED_KEYS" | grep -qxE "ssh-mldsa44-ed25519|mldsa44-ed25519"; then',
      "        if [[ ! -f /etc/ssh/ssh_host_mldsa44_ed25519_key ]]; then",
      '            ssh-keygen -t ssh-mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N "" >/dev/null 2>&1 || ssh-keygen -t mldsa44-ed25519 -f /etc/ssh/ssh_host_mldsa44_ed25519_key -N "" >/dev/null 2>&1 || true',
      "        fi",
      "        if [[ -f /etc/ssh/ssh_host_mldsa44_ed25519_key ]]; then",
      '            HOST_KEY_LINES=("HostKey /etc/ssh/ssh_host_mldsa44_ed25519_key" "${HOST_KEY_LINES[@]}")',
      "        fi",
      '        PQ_KEY_ALGS=()',
      "        for kalg in ssh-mldsa44-ed25519 ssh-mldsa44-ed25519-cert mldsa44-ed25519 mldsa44-ed25519-cert-v01@openssh.com; do",
      '            if echo "$SUPPORTED_KEYS" | grep -qx "$kalg"; then',
      '                PQ_KEY_ALGS+=("$kalg")',
      "            fi",
      "        done",
      '        if [[ "${#PQ_KEY_ALGS[@]}" -gt 0 ]]; then',
      '            PQ_KEY_PREFIX="$(IFS=,; echo "${PQ_KEY_ALGS[*]}")"',
      '            HOST_KEY_ALGS="${PQ_KEY_PREFIX},${HOST_KEY_ALGS}"',
      '            PUBKEY_ALGS="${PQ_KEY_PREFIX},${PUBKEY_ALGS}"',
      "        fi",
      "    fi",
      "    if command -v ssh-keygen >/dev/null 2>&1; then",
      '        KEEP_RSA="false"',
      '        KEEP_ECDSA="false"',
      "        for ak in /root/.ssh/authorized_keys /home/*/.ssh/authorized_keys; do",
      '            [[ -f "$ak" && -r "$ak" ]] || continue',
      '            AK_FP="$(ssh-keygen -lf "$ak" 2>/dev/null || true)"',
      "            while IFS= read -r kline; do",
      '                [[ -z "$kline" ]] && continue',
      "                kbits=\"$(awk '{print $1}' <<< \"$kline\")\"",
      "                ktype=\"$(grep -oE '\\([A-Za-z0-9@._-]+\\)$' <<< \"$kline\" | tr -d '()' || true)\"",
      '                case "$ktype" in',
      "                    RSA)",
      '                        if [[ "$kbits" =~ ^[0-9]+$ && "$kbits" -ge 2048 ]]; then',
      '                            KEEP_RSA="true"',
      "                        fi",
      "                        ;;",
      "                    ECDSA|ECDSA-SK)",
      '                        KEEP_ECDSA="true"',
      "                        ;;",
      "                esac",
      '            done <<< "$AK_FP"',
      "        done",
      '        if [[ "$KEEP_RSA" == "true" ]]; then',
      '            PUBKEY_ALGS="${PUBKEY_ALGS},rsa-sha2-512,rsa-sha2-256"',
      '            echo "WARNING: kept rsa-sha2-512/256 in PubkeyAcceptedAlgorithms for existing RSA authorized_keys; migrate to Ed25519 or ML-DSA."',
      "        fi",
      '        if [[ "$KEEP_ECDSA" == "true" ]]; then',
      '            PUBKEY_ALGS="${PUBKEY_ALGS},ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,sk-ecdsa-sha2-nistp256@openssh.com"',
      '            echo "WARNING: kept ECDSA algorithms in PubkeyAcceptedAlgorithms for existing ECDSA authorized_keys; migrate to Ed25519 or ML-DSA."',
      "        fi",
      "    fi",
      '    HOST_KEY_BLOCK="$(printf \'%s\\n\' "${HOST_KEY_LINES[@]}")"',
      "    cat <<EOF > /etc/ssh/sshd_config.d/99-hardening.conf",
      "PermitRootLogin prohibit-password",
      "PermitEmptyPasswords no",
      "PasswordAuthentication no",
      "KbdInteractiveAuthentication no",
      "AuthenticationMethods publickey",
      ...(allowLine ? [allowLine] : []),
      "MaxAuthTries 3",
      "MaxSessions 4",
      "LoginGraceTime 20",
      "ClientAliveInterval 120",
      "ClientAliveCountMax 2",
      "LogLevel VERBOSE",
      "X11Forwarding no",
      "AllowTcpForwarding no",
      "AllowAgentForwarding no",
      "AllowStreamLocalForwarding no",
      "PermitTunnel no",
      "${HOST_KEY_BLOCK}",
      "HostKeyAlgorithms ${HOST_KEY_ALGS}",
      "PubkeyAcceptedAlgorithms ${PUBKEY_ALGS}",
      "KexAlgorithms ${KEX_LIST}",
      "Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
      "MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com,umac-128-etm@openssh.com",
      "EOF",
      "    chmod 0644 /etc/ssh/sshd_config.d/99-hardening.conf",
      "    if sshd -t; then",
      "        systemctl reload ssh 2>/dev/null || systemctl reload sshd 2>/dev/null || systemctl restart ssh.socket 2>/dev/null || true",
      "    else",
      '        echo "ERROR: sshd config validation failed, removing 99-hardening.conf" >&2',
      "        rm -f /etc/ssh/sshd_config.d/99-hardening.conf",
      "        exit 1",
      "    fi",
      "else",
      '    echo "WARNING: sshd not installed; skipping OpenSSH hardening"',
      "fi"
    );
  }

  function appendSecurityServicesInit(initLines, opts) {
    if (opts.enableFail2ban) {
      initLines.push(
        "",
        "# fail2ban",
        'systemctl enable --now fail2ban 2>/dev/null || echo "WARNING: fail2ban could not start in this environment"'
      );
    }

    if (opts.enableAuditd) {
      initLines.push(
        "",
        "# auditd",
        "if [[ -f /etc/audit/auditd.conf ]]; then",
        "    sed -i -E 's/^[[:space:]]*max_log_file_action[[:space:]]*=.*/max_log_file_action = ROTATE/' /etc/audit/auditd.conf",
        "    sed -i -E 's/^[[:space:]]*space_left_action[[:space:]]*=.*/space_left_action = SYSLOG/' /etc/audit/auditd.conf",
        "    sed -i -E 's/^[[:space:]]*disk_full_action[[:space:]]*=.*/disk_full_action = SYSLOG/' /etc/audit/auditd.conf",
        "    sed -i -E 's/^[[:space:]]*disk_error_action[[:space:]]*=.*/disk_error_action = SYSLOG/' /etc/audit/auditd.conf",
        "fi",
        "if command -v augenrules >/dev/null 2>&1; then",
        "    augenrules --load 2>/dev/null || true",
        "fi",
        'systemctl enable --now auditd 2>/dev/null || echo "WARNING: auditd could not start in this environment"'
      );
    }

    if (opts.enableAide) {
      initLines.push(
        "",
        "# AIDE file integrity monitoring",
        "if command -v aide >/dev/null 2>&1; then",
        "    if command -v update-aide.conf >/dev/null 2>&1; then",
        "        update-aide.conf 2>/dev/null || true",
        "    fi",
        "    if [[ ! -f /var/lib/aide/aide.db ]]; then",
        "        if command -v aideinit >/dev/null 2>&1; then",
        '            aideinit -y -f 2>/dev/null || echo "WARNING: AIDE baseline initialization failed"',
        "        else",
        '            AIDE_CFG="/var/lib/aide/aide.conf.autogenerated"',
        '            [[ -f "$AIDE_CFG" ]] || AIDE_CFG="/etc/aide/aide.conf"',
        '            if aide --config="$AIDE_CFG" --init 2>/dev/null && [[ -f /var/lib/aide/aide.db.new ]]; then',
        "                mv -f /var/lib/aide/aide.db.new /var/lib/aide/aide.db",
        "            else",
        '                echo "WARNING: AIDE baseline initialization failed"',
        "            fi",
        "        fi",
        "    fi",
        "    if systemctl list-unit-files dailyaidecheck.timer >/dev/null 2>&1; then",
        "        systemctl disable --now dailyaidecheck.timer 2>/dev/null || true",
        "        systemctl mask dailyaidecheck.timer 2>/dev/null || true",
        "    fi",
        "fi"
      );
    }
  }

  function appendTailscaleInit(initLines, opts) {
    if (!opts.installTailscale) return;
    const tsKey = (opts.tsAuthKey || "").trim();
    const tsFlags = opts.tsSsh ? " --ssh" : "";
    initLines.push(
      "",
      "# Tailscale",
      `TS_AUTH_KEY=${shellSingleQuote(tsKey)}`,
      "if ! command -v tailscale >/dev/null 2>&1; then",
      "    curl -fsSL --max-time 60 https://tailscale.com/install.sh | sh",
      "fi",
      'TAILSCALED_DEFAULT="/etc/default/tailscaled"',
      'TAILSCALED_CHANGED="false"',
      opts.tsDisableForwarding
        ? "DESIRED_TAILSCALED=$'PORT=\"41641\"\\nFLAGS=\"\"\\nTS_SSH_DISABLE_FORWARDING=1\\n'"
        : "DESIRED_TAILSCALED=$'PORT=\"41641\"\\nFLAGS=\"\"\\n'",
      'if [[ ! -f "$TAILSCALED_DEFAULT" ]] || [[ "$(cat "$TAILSCALED_DEFAULT")" != "${DESIRED_TAILSCALED%$\'\\n\'}" ]]; then',
      '    printf "%s" "$DESIRED_TAILSCALED" > "$TAILSCALED_DEFAULT"',
      '    chmod 0644 "$TAILSCALED_DEFAULT"',
      '    TAILSCALED_CHANGED="true"',
      "fi",
      "systemctl enable --now tailscaled 2>/dev/null || true",
      'if [[ "$TAILSCALED_CHANGED" == "true" ]]; then',
      "    systemctl restart tailscaled 2>/dev/null || true",
      "fi",
      "if tailscale ip >/dev/null 2>&1; then",
      '    echo "Tailscale already connected."',
      'elif [[ "$TS_AUTH_KEY" == tskey-* ]]; then',
      `    tailscale up --authkey="\${TS_AUTH_KEY}"${tsFlags}`,
      "else",
      `    echo "TS_AUTH_KEY not provided; run 'tailscale up${tsFlags}' manually."`,
      "fi"
    );
  }

  function appendNodeExporterInit(initLines, opts) {
    if (!opts.installNodeExporter) return;
    initLines.push(
      "",
      "# Prometheus node_exporter",
      "VER=\"$(curl -fsSL --max-time 15 https://api.github.com/repos/prometheus/node_exporter/releases/latest | grep '\"tag_name\"' | cut -d '\"' -f4 | sed 's/^v//')\"",
      'case "$(uname -m)" in',
      '    x86_64) ARCH="amd64" ;;',
      '    aarch64|arm64) ARCH="arm64" ;;',
      '    *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;',
      "esac",
      'TMP_DIR="$(mktemp -d)"',
      'TARBALL="node_exporter-${VER}.linux-${ARCH}.tar.gz"',
      'BASE_URL="https://github.com/prometheus/node_exporter/releases/download/v${VER}"',
      'curl -fsSL --max-time 60 "${BASE_URL}/${TARBALL}" -o "${TMP_DIR}/${TARBALL}"',
      'curl -fsSL --max-time 15 "${BASE_URL}/sha256sums.txt" -o "${TMP_DIR}/sha256sums.txt"',
      '(cd "$TMP_DIR" && sha256sum --ignore-missing -c sha256sums.txt)',
      'tar -xzf "${TMP_DIR}/${TARBALL}" -C "$TMP_DIR"',
      'install -m 0755 "${TMP_DIR}/node_exporter-${VER}.linux-${ARCH}/node_exporter" /usr/local/bin/node_exporter',
      'rm -rf "$TMP_DIR"',
      'TMP_DIR=""',
      "cat <<'EOF' > /etc/systemd/system/node_exporter.service",
      "[Unit]",
      "Description=Prometheus Node Exporter",
      "After=network-online.target",
      "Wants=network-online.target",
      "",
      "[Service]",
      "DynamicUser=true",
      "ExecStart=/usr/local/bin/node_exporter --web.listen-address=:9100",
      "Restart=on-failure",
      "RestartSec=5",
      "NoNewPrivileges=true",
      "ProtectSystem=strict",
      "ProtectHome=true",
      "PrivateTmp=true",
      "RestrictNamespaces=true",
      "LockPersonality=true",
      "",
      "[Install]",
      "WantedBy=multi-user.target",
      "EOF"
    );
  }

  function appendWebStackInit(initLines, opts, ctx) {
    if (ctx.webServer === "none" && !opts.installVinyl) return;
    initLines.push("", "# Web stack");

    if (ctx.installHaproxy) {
      initLines.push(
        'HAPROXY_PKG="haproxy"',
        'if [[ "$ID" == "debian" ]]; then',
        '    HAPROXY_SEL=""',
        `    if curl -fsI --max-time 10 "https://haproxy.debian.net/dists/\${VERSION_CODENAME}-backports-${ctx.hapVer}/Release" >/dev/null 2>&1; then`,
        `        HAPROXY_SEL="${ctx.hapVer}"`,
        `    elif [[ "${ctx.hapVer}" != "3.2" ]] && curl -fsI --max-time 10 "https://haproxy.debian.net/dists/\${VERSION_CODENAME}-backports-3.2/Release" >/dev/null 2>&1; then`,
        `        echo "No \${VERSION_CODENAME}-backports-${ctx.hapVer}; falling back to HAProxy 3.2 LTS."`,
        '        HAPROXY_SEL="3.2"',
        "    fi",
        '    if [[ -n "$HAPROXY_SEL" ]]; then',
        "        mkdir -p /etc/apt/keyrings",
        "        curl -fsSL --max-time 15 https://haproxy.debian.net/haproxy-archive-keyring.gpg -o /etc/apt/keyrings/haproxy-archive-keyring.gpg",
        '        echo "deb [signed-by=/etc/apt/keyrings/haproxy-archive-keyring.gpg] https://haproxy.debian.net ${VERSION_CODENAME}-backports-${HAPROXY_SEL} main" > /etc/apt/sources.list.d/haproxy.list',
        "        if [[ -f /etc/apt/apt.conf.d/52unattended-upgrades-custom ]]; then",
        '            sed -i "s|label=HAProxy [0-9.]*|label=HAProxy ${HAPROXY_SEL}|" /etc/apt/apt.conf.d/52unattended-upgrades-custom',
        "        fi",
        '        HAPROXY_PKG="haproxy=${HAPROXY_SEL}.*"',
        "    else",
        '        echo "No haproxy.debian.net backports for ${VERSION_CODENAME}; using distro haproxy package."',
        "    fi",
        'elif [[ "$ID" == "ubuntu" ]]; then',
        '    HAPROXY_PPA=""',
        `    if curl -fsI --max-time 10 "https://ppa.launchpadcontent.net/vbernat/haproxy-${ctx.hapVer}/ubuntu/dists/\${VERSION_CODENAME}/Release" >/dev/null 2>&1; then`,
        `        HAPROXY_PPA="${ctx.hapVer}"`,
        `    elif [[ "${ctx.hapVer}" != "3.2" ]] && curl -fsI --max-time 10 "https://ppa.launchpadcontent.net/vbernat/haproxy-3.2/ubuntu/dists/\${VERSION_CODENAME}/Release" >/dev/null 2>&1; then`,
        `        echo "No PPA vbernat/haproxy-${ctx.hapVer} for \${VERSION_CODENAME}; falling back to HAProxy 3.2 LTS."`,
        '        HAPROXY_PPA="3.2"',
        "    fi",
        '    if [[ -n "$HAPROXY_PPA" ]]; then',
        "        apt-get update",
        "        install_temp_pkgs software-properties-common",
        '        if add-apt-repository -y "ppa:vbernat/haproxy-${HAPROXY_PPA}" 2>/dev/null; then',
        "            apt-get update",
        '            if apt-cache madison haproxy 2>/dev/null | grep -q "${HAPROXY_PPA}\\."; then',
        '                HAPROXY_PKG="haproxy=${HAPROXY_PPA}.*"',
        "            fi",
        "            if [[ -f /etc/apt/apt.conf.d/52unattended-upgrades-custom ]]; then",
        '                sed -i "s|LP-PPA-vbernat-haproxy-[0-9.]*|LP-PPA-vbernat-haproxy-${HAPROXY_PPA}|" /etc/apt/apt.conf.d/52unattended-upgrades-custom',
        "            fi",
        "        else",
        '            echo "PPA vbernat/haproxy-${HAPROXY_PPA} failed to add; using distro haproxy package."',
        "        fi",
        "    else",
        '        echo "No PPA vbernat/haproxy for ${VERSION_CODENAME}; using distro haproxy package."',
        "    fi",
        "fi",
        "apt-get update",
        'apt-get install -y --no-install-recommends "$HAPROXY_PKG"',
        'HAPROXY_PQ="false"',
        'if openssl list -tls-groups 2>/dev/null | grep -qi "X25519MLKEM768" || openssl list -kem-algorithms 2>/dev/null | grep -qiE "X25519MLKEM768|ML-KEM-768"; then',
        '    HAPROXY_CURVES="X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:P-256:P-384"',
        '    HAPROXY_PQ="true"',
        "else",
        '    HAPROXY_CURVES="X25519:P-256:P-384"',
        "fi",
        "if ! grep -qE '^\\s*(frontend|listen)\\s+' /etc/haproxy/haproxy.cfg 2>/dev/null; then",
        "    [[ -f /etc/haproxy/haproxy.cfg ]] && cp -a /etc/haproxy/haproxy.cfg /etc/haproxy/haproxy.cfg.orig",
        "    cat <<EOF > /etc/haproxy/haproxy.cfg",
        "global",
        "    log /dev/log local0",
        "    log /dev/log local1 notice",
        "    chroot /var/lib/haproxy",
        "    stats socket /run/haproxy/admin.sock mode 660 level admin",
        "    stats timeout 30s",
        "    user haproxy",
        "    group haproxy",
        "    daemon",
        "    maxconn 1024",
        "    hard-stop-after 30s",
        "",
        "    ca-base /etc/ssl/certs",
        "    crt-base /etc/ssl/private",
        "",
        "    ssl-default-bind-curves ${HAPROXY_CURVES}",
        "    ssl-default-server-curves ${HAPROXY_CURVES}",
        "    ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
        "    ssl-default-bind-options ssl-min-ver TLSv1.3 no-tls-tickets",
        "",
        "defaults",
        "    log     global",
        "    mode    http",
        "    option  httplog",
        "    option  dontlognull",
        "    timeout connect 5000ms",
        "    timeout client  50000ms",
        "    timeout server  50000ms",
        "EOF",
        "    if ! haproxy -c -f /etc/haproxy/haproxy.cfg >/dev/null 2>&1; then",
        '        if [[ "$HAPROXY_PQ" == "true" ]]; then',
        '            echo "WARNING: haproxy rejected X25519MLKEM768 (linked OpenSSL < 3.5); falling back to X25519:P-256:P-384"',
        "            sed -i -E 's/^(    ssl-default-(bind|server)-curves ).*/\\1X25519:P-256:P-384/' /etc/haproxy/haproxy.cfg",
        "        fi",
        "        haproxy -c -f /etc/haproxy/haproxy.cfg",
        "    fi",
        "fi"
      );
    } else if (ctx.installNginx) {
      const repoBase = ctx.nginxBranch === "stable"
        ? "https://nginx.org/packages/${ID}"
        : "https://nginx.org/packages/mainline/${ID}";
      initLines.push(
        `NGINX_REPO="${repoBase}"`,
        'if [[ "$ID" == "debian" || "$ID" == "ubuntu" ]] && curl -fsI --max-time 10 "${NGINX_REPO}/dists/${VERSION_CODENAME}/Release" >/dev/null 2>&1; then',
        "    mkdir -p /etc/apt/keyrings /etc/apt/preferences.d",
        "    curl -fsSL --max-time 15 https://nginx.org/keys/nginx_signing.key -o /etc/apt/keyrings/nginx.asc",
        "    chmod 0644 /etc/apt/keyrings/nginx.asc",
        '    echo "deb [signed-by=/etc/apt/keyrings/nginx.asc] ${NGINX_REPO} ${VERSION_CODENAME} nginx" > /etc/apt/sources.list.d/nginx.list',
        "    cat <<'EOF' > /etc/apt/preferences.d/99nginx",
        "Package: *",
        "Pin: origin nginx.org",
        "Pin: release o=nginx",
        "Pin-Priority: 900",
        "EOF",
        "else",
        '    echo "No official nginx.org repo for ${ID} ${VERSION_CODENAME}; using distro nginx package."',
        "fi",
        "apt-get update",
        "apt-get install -y --no-install-recommends nginx",
        "mkdir -p /etc/nginx/conf.d",
        "if [[ -f /etc/nginx/nginx.conf ]]; then",
        "    [[ ! -f /etc/nginx/nginx.conf.orig ]] && cp -a /etc/nginx/nginx.conf /etc/nginx/nginx.conf.orig",
        "    sed -i -E 's/^([[:space:]]*)(ssl_protocols|ssl_prefer_server_ciphers|ssl_ecdh_curve|ssl_session_tickets|server_tokens|autoindex)[[:space:]]/# \\1\\2 /' /etc/nginx/nginx.conf",
        "fi",
        'NGINX_CURVE="X25519:secp256r1:secp384r1"',
        'NGINX_PQ="false"',
        'if openssl list -tls-groups 2>/dev/null | grep -qi "X25519MLKEM768" || openssl list -kem-algorithms 2>/dev/null | grep -qiE "X25519MLKEM768|ML-KEM-768"; then',
        '    NGINX_CURVE="X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1:secp384r1"',
        '    NGINX_PQ="true"',
        "fi",
        "cat <<EOF > /etc/nginx/conf.d/00-hardening.conf",
        "server_tokens off;",
        "autoindex off;",
        "ssl_protocols TLSv1.3;",
        "ssl_session_tickets off;",
        "ssl_ecdh_curve ${NGINX_CURVE};",
        "EOF",
        "if ! nginx -t >/dev/null 2>&1; then",
        '    if [[ "$NGINX_PQ" == "true" ]]; then',
        '        echo "WARNING: nginx rejected X25519MLKEM768 (linked OpenSSL < 3.5); falling back to X25519:secp256r1:secp384r1"',
        "        sed -i 's/ssl_ecdh_curve .*/ssl_ecdh_curve X25519:secp256r1:secp384r1;/' /etc/nginx/conf.d/00-hardening.conf",
        "    fi",
        "    nginx -t",
        "fi"
      );
    } else if (ctx.installCaddy) {
      initLines.push(
        `CADDY_VER="$(curl -fsSL --max-time 15 https://api.github.com/repos/caddyserver/caddy/releases/latest | grep '"tag_name"' | cut -d '"' -f4 | sed 's/^v//' || true)"`,
        `CADDY_VER="\${CADDY_VER:-${ctx.caddyFallback}}"`,
        'case "$(uname -m)" in',
        '    x86_64) CADDY_ARCH="amd64" ;;',
        '    aarch64|arm64) CADDY_ARCH="arm64" ;;',
        '    *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;',
        "esac",
        'CADDY_TMP="$(mktemp -d)"',
        'CADDY_DEB="caddy_${CADDY_VER}_linux_${CADDY_ARCH}.deb"',
        'CADDY_BASE="https://github.com/caddyserver/caddy/releases/download/v${CADDY_VER}"',
        'curl -fsSL --max-time 60 "${CADDY_BASE}/${CADDY_DEB}" -o "${CADDY_TMP}/${CADDY_DEB}"',
        'curl -fsSL --max-time 15 "${CADDY_BASE}/caddy_${CADDY_VER}_checksums.txt" -o "${CADDY_TMP}/caddy_${CADDY_VER}_checksums.txt"',
        '(cd "$CADDY_TMP" && sha512sum --ignore-missing -c "caddy_${CADDY_VER}_checksums.txt")',
        "apt-get update",
        'apt-get install -y --no-install-recommends "${CADDY_TMP}/${CADDY_DEB}"',
        'rm -rf "$CADDY_TMP"',
        'CADDY_TMP=""',
        "mkdir -p /etc/caddy",
        "[[ -f /etc/caddy/Caddyfile && ! -f /etc/caddy/Caddyfile.orig ]] && cp -a /etc/caddy/Caddyfile /etc/caddy/Caddyfile.orig",
        ...(ctx.needRealIpSync
          ? [
              "if [[ ! -f /etc/caddy/cdn-trusted-proxies.caddy ]]; then",
              '    echo "# Populated by /usr/local/bin/cdn-whitelist.sh" > /etc/caddy/cdn-trusted-proxies.caddy',
              "    chmod 0644 /etc/caddy/cdn-trusted-proxies.caddy",
              "fi",
              "cat <<'EOF' > /etc/caddy/Caddyfile",
              "{",
              "    admin localhost:2019",
              "    servers {",
              "        import /etc/caddy/cdn-trusted-proxies.caddy",
              "    }",
              "}",
              "",
              "(tls_pq) {",
              "    tls {",
              "        protocols tls1.3",
              "        curves x25519mlkem768 x25519 secp256r1 secp384r1",
              "    }",
              "}",
              "",
              ":80 {",
              '    respond "OK" 200',
              "}",
              "EOF",
            ]
          : [
              "cat <<'EOF' > /etc/caddy/Caddyfile",
              "{",
              "    admin localhost:2019",
              "}",
              "",
              "(tls_pq) {",
              "    tls {",
              "        protocols tls1.3",
              "        curves x25519mlkem768 x25519 secp256r1 secp384r1",
              "    }",
              "}",
              "",
              ":80 {",
              '    respond "OK" 200',
              "}",
              "EOF",
            ]),
        "caddy validate --config /etc/caddy/Caddyfile --adapter caddyfile"
      );
    }

    if (opts.installVinyl) {
      initLines.push(
        "# Vinyl Cache 9",
        "if apt-cache show vinyl-cache >/dev/null 2>&1; then",
        "    apt-get install -y --no-install-recommends vinyl-cache",
        "else",
        "    apt-get install -y --no-install-recommends gcc libc6-dev",
        '    VINYL_BUILD_DEPS=(make g++ dpkg-dev pkg-config cpio libedit-dev libncurses-dev libpcre2-dev python3-docutils python3-sphinx)',
        '    JEMALLOC_FLAG=""',
        '    case "$(uname -m)" in',
        '        aarch64|arm64) JEMALLOC_FLAG="--without-jemalloc" ;;',
        '        *) VINYL_BUILD_DEPS+=(libjemalloc-dev) ;;',
        "    esac",
        '    install_temp_pkgs "${VINYL_BUILD_DEPS[@]}"',
        '    VINYL_VER="$(curl -fsSL --max-time 15 "https://vinyl-cache.org/releases/index.html" | grep -oE \'vinyl-cache-9\\.[0-9]+\\.[0-9]+\\.tgz\' | sed -E \'s/^vinyl-cache-|\\.tgz$//g\' | sort -V | tail -n 1 || true)"',
        `    VINYL_VER="\${VINYL_VER:-${ctx.vinylFallback}}"`,
        '    echo "Building Vinyl Cache ${VINYL_VER} from verified source tarball..."',
        '    VINYL_TMP="$(mktemp -d)"',
        '    curl -fsSL --max-time 60 "https://vinyl-cache.org/downloads/vinyl-cache-${VINYL_VER}.tgz" -o "${VINYL_TMP}/vinyl-cache-${VINYL_VER}.tgz"',
        '    VINYL_SHA="$(curl -fsSL --max-time 15 "https://vinyl-cache.org/releases/rel${VINYL_VER}.html" | grep -oE \'SHA256=[0-9a-fA-F]{64}\' | head -n 1 | cut -d= -f2 || true)"',
        `    if [[ -z "$VINYL_SHA" && "$VINYL_VER" == "${ctx.vinylFallback}" ]]; then`,
        `        VINYL_SHA="${ctx.vinylFallbackSha}"`,
        "    fi",
        '    if [[ -z "$VINYL_SHA" ]]; then',
        '        echo "ERROR: could not verify SHA256 checksum for Vinyl Cache ${VINYL_VER}; aborting." >&2',
        "        exit 1",
        "    fi",
        '    echo "${VINYL_SHA}  ${VINYL_TMP}/vinyl-cache-${VINYL_VER}.tgz" | sha256sum -c -',
        '    tar -xzf "${VINYL_TMP}/vinyl-cache-${VINYL_VER}.tgz" -C "$VINYL_TMP"',
        "    (",
        '        cd "${VINYL_TMP}/vinyl-cache-${VINYL_VER}"',
        '        ./configure --prefix=/usr --sysconfdir=/etc --localstatedir=/var ${JEMALLOC_FLAG}',
        '        make -j"$(nproc)"',
        "        make install",
        "    )",
        "    ldconfig",
        "    if command -v ldd >/dev/null 2>&1 && [[ -x /usr/sbin/vinyld ]]; then",
        "        VINYL_RT_PKGS=()",
        "        while IFS= read -r lib_path; do",
        '            [[ -n "$lib_path" ]] || continue',
        '            pkg="$(dpkg -S "$lib_path" 2>/dev/null | head -n 1 | cut -d: -f1 || true)"',
        '            if [[ -z "$pkg" && "$lib_path" == /usr/* ]]; then',
        '                pkg="$(dpkg -S "${lib_path#/usr}" 2>/dev/null | head -n 1 | cut -d: -f1 || true)"',
        '            elif [[ -z "$pkg" ]]; then',
        '                pkg="$(dpkg -S "/usr${lib_path}" 2>/dev/null | head -n 1 | cut -d: -f1 || true)"',
        "            fi",
        '            [[ -n "$pkg" ]] && VINYL_RT_PKGS+=("$pkg")',
        "        done < <(ldd /usr/sbin/vinyld 2>/dev/null | awk '/=> \\// {print $3}' | sort -u)",
        '        if [[ "${#VINYL_RT_PKGS[@]}" -gt 0 ]]; then',
        '            apt-mark manual gcc libc6-dev "${VINYL_RT_PKGS[@]}" >/dev/null 2>&1 || true',
        "        fi",
        "    fi",
        "    getent group vinyl >/dev/null 2>&1 || groupadd --system vinyl",
        "    id -u vinyl >/dev/null 2>&1 || useradd --system --gid vinyl --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vinyl",
        "    id -u vcache >/dev/null 2>&1 || useradd --system --gid vinyl --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vcache",
        "    id -u vinyllog >/dev/null 2>&1 || useradd --system --gid vinyl --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin vinyllog",
        "    mkdir -p /etc/vinyl-cache /var/lib/vinyl-cache /var/log/vinyl-cache",
        "    chown vinyl:vinyl /var/lib/vinyl-cache",
        "    chown vinyllog:vinyl /var/log/vinyl-cache",
        "    chmod 750 /var/log/vinyl-cache",
        "    if [[ ! -f /etc/vinyl-cache/default.vcl ]]; then",
        '        install -m 0644 "${VINYL_TMP}/vinyl-cache-${VINYL_VER}/etc/example.vcl" /etc/vinyl-cache/default.vcl',
        "    fi",
        "    cat <<'EOF' > /etc/systemd/system/vinyl-cache.service",
        "[Unit]",
        "Description=Vinyl Cache, a high-performance HTTP accelerator",
        "After=network-online.target nss-lookup.target",
        "",
        "[Service]",
        "Type=forking",
        "KillMode=mixed",
        "LimitNOFILE=131072",
        "LimitMEMLOCK=100M",
        "TasksMax=infinity",
        "LimitCORE=infinity",
        "RuntimeDirectory=%N",
        "PIDFile=%t/%N/vinyld.pid",
        "ExecStart=/usr/sbin/vinyld \\",
        "  -a 127.0.0.1:6081 \\",
        "  -f /etc/vinyl-cache/default.vcl \\",
        "  -P %t/%N/vinyld.pid \\",
        "  -p feature=+http2 \\",
        `  -s malloc,${ctx.vinylCacheMb}m`,
        "",
        "[Install]",
        "WantedBy=multi-user.target",
        "EOF",
        '    rm -rf "$VINYL_TMP"',
        '    VINYL_TMP=""',
        "fi"
      );

      if (ctx.installHaproxy) {
        initLines.push(
          "mkdir -p /var/lib/haproxy",
          "chown vinyl:haproxy /var/lib/haproxy",
          "chmod 750 /var/lib/haproxy"
        );
      }

      const vinylReadWrite = ctx.installHaproxy
        ? "ReadWritePaths=-/var/lib/vinyl-cache -/var/lib/vinyl -/var/log/vinyl-cache /run -/var/lib/haproxy"
        : "ReadWritePaths=-/var/lib/vinyl-cache -/var/lib/vinyl -/var/log/vinyl-cache /run";

      initLines.push(
        "mkdir -p /etc/systemd/system/vinyl-cache.service.d",
        "cat <<'EOF' > /etc/systemd/system/vinyl-cache.service.d/override.conf",
        "[Service]",
        "ExecStart=",
        "ExecStart=/usr/sbin/vinyld \\",
        "  -a 127.0.0.1:6081 \\",
        ...(ctx.installHaproxy
          ? ["  -a /var/lib/haproxy/vinyl.sock,PROXY,user=vinyl,group=haproxy,mode=660 \\"]
          : []),
        "  -f /etc/vinyl-cache/default.vcl \\",
        "  -P %t/%N/vinyld.pid \\",
        "  -p feature=+http2 \\",
        `  -s malloc,${ctx.vinylCacheMb}m`,
        "LimitNOFILE=131072",
        "LimitMEMLOCK=100M",
        "NoNewPrivileges=true",
        "ProtectHome=true",
        "ProtectSystem=strict",
        vinylReadWrite,
        "ProtectKernelTunables=true",
        "ProtectKernelModules=true",
        "ProtectKernelLogs=true",
        "ProtectControlGroups=true",
        "ProtectClock=true",
        "ProtectHostname=true",
        "PrivateTmp=true",
        "RestrictNamespaces=true",
        "LockPersonality=true",
        "EOF"
      );
    }

    if (ctx.needRealIpSync) {
      initLines.push(
        "",
        "# Populate reverse proxy CDN real-IP config now that the web server is installed",
        "if [[ -x /usr/local/bin/cdn-whitelist.sh ]]; then",
        "    /usr/local/bin/cdn-whitelist.sh || true",
        "fi"
      );
    }
  }

  function appendDatabasesInit(initLines, opts, ctx) {
    if (!ctx.anyDb) return;
    initLines.push("", "# Databases");

    if (ctx.installClickhouse) {
      initLines.push(
        "mkdir -p /etc/apt/keyrings /etc/apt/preferences.d",
        'if curl -fsSL --max-time 15 https://packages.clickhouse.com/rpm/lts/repodata/repomd.xml.key -o /etc/apt/keyrings/clickhouse.asc; then',
        "    chmod 0644 /etc/apt/keyrings/clickhouse.asc",
        `    echo "deb [signed-by=/etc/apt/keyrings/clickhouse.asc] https://packages.clickhouse.com/deb ${ctx.clickhouseTrack} main" > /etc/apt/sources.list.d/clickhouse.list`,
        "    cat <<'EOF' > /etc/apt/preferences.d/99clickhouse",
        "Package: clickhouse-server clickhouse-client clickhouse-common-static",
        `Pin: version ${ctx.clickhouseVersion}.*`,
        "Pin-Priority: 900",
        "EOF",
        "else",
        '    rm -f /etc/apt/keyrings/clickhouse.asc /etc/apt/sources.list.d/clickhouse.list /etc/apt/preferences.d/99clickhouse',
        '    echo "WARNING: ClickHouse signing key unavailable; falling back to distro package."',
        "fi"
      );
    }
    if (ctx.installPostgres && ctx.pgVersion !== "distro") {
      initLines.push(
        'PG_PKG="postgresql"',
        "mkdir -p /etc/apt/keyrings",
        `if curl -fsI --max-time 10 "https://apt.postgresql.org/pub/repos/apt/dists/\${VERSION_CODENAME}-pgdg/Release" >/dev/null 2>&1 \\`,
        "    && curl -fsSL --max-time 15 https://www.postgresql.org/media/keys/ACCC4CF8.asc -o /etc/apt/keyrings/postgresql.asc; then",
        "    chmod 0644 /etc/apt/keyrings/postgresql.asc",
        '    echo "deb [signed-by=/etc/apt/keyrings/postgresql.asc] https://apt.postgresql.org/pub/repos/apt ${VERSION_CODENAME}-pgdg main" > /etc/apt/sources.list.d/pgdg.list',
        `    PG_PKG="postgresql-${ctx.pgVersion}"`,
        "else",
        '    rm -f /etc/apt/keyrings/postgresql.asc /etc/apt/sources.list.d/pgdg.list',
        `    echo "WARNING: PGDG repo unavailable for \${VERSION_CODENAME}; falling back to distro postgresql package."`,
        "fi"
      );
    } else if (ctx.installPostgres) {
      initLines.push('PG_PKG="postgresql"');
    }
    if (ctx.installMariadb && ctx.mariadbVersion !== "distro") {
      initLines.push(
        "mkdir -p /etc/apt/keyrings",
        `if curl -fsI --max-time 10 "https://deb.mariadb.org/${ctx.mariadbVersion}/\${ID}/dists/\${VERSION_CODENAME}/Release" >/dev/null 2>&1 \\`,
        "    && curl -fsSL --max-time 15 https://mariadb.org/mariadb_release_signing_key.pgp -o /etc/apt/keyrings/mariadb.asc; then",
        "    chmod 0644 /etc/apt/keyrings/mariadb.asc",
        `    echo "deb [signed-by=/etc/apt/keyrings/mariadb.asc] https://deb.mariadb.org/${ctx.mariadbVersion}/\${ID} \${VERSION_CODENAME} main" > /etc/apt/sources.list.d/mariadb.list`,
        "else",
        '    rm -f /etc/apt/keyrings/mariadb.asc /etc/apt/sources.list.d/mariadb.list',
        `    echo "WARNING: MariaDB ${ctx.mariadbVersion} repo unavailable for \${ID} \${VERSION_CODENAME}; falling back to distro mariadb-server package."`,
        "fi"
      );
    }

    initLines.push("apt-get update");
    if (ctx.installPostgres) {
      initLines.push(
        'if ! apt-get install -y --no-install-recommends "$PG_PKG"; then',
        '    if [[ "$PG_PKG" != "postgresql" ]]; then',
        '        echo "WARNING: ${PG_PKG} unavailable; falling back to distro postgresql."',
        '        apt-get install -y --no-install-recommends postgresql || echo "WARNING: PostgreSQL installation failed."',
        "    else",
        '        echo "WARNING: PostgreSQL installation failed."',
        "    fi",
        "fi"
      );
    }
    if (ctx.installMariadb) {
      initLines.push('apt-get install -y --no-install-recommends mariadb-server || echo "WARNING: MariaDB installation failed."');
    }
    if (ctx.installClickhouse) {
      initLines.push(
        `if ! apt-get install -y --no-install-recommends "clickhouse-server=${ctx.clickhouseVersion}.*" "clickhouse-client=${ctx.clickhouseVersion}.*" "clickhouse-common-static=${ctx.clickhouseVersion}.*"; then`,
        `    echo "WARNING: ClickHouse ${ctx.clickhouseVersion}.* unavailable; falling back to latest in ${ctx.clickhouseTrack}."`,
        '    apt-get install -y --no-install-recommends clickhouse-server clickhouse-client || echo "WARNING: ClickHouse installation failed."',
        "fi"
      );
    }

    initLines.push(
      'DB_PQ_CURVE="X25519"',
      'PG_SSL_GROUPS="X25519:prime256v1"',
      'if openssl list -tls-groups 2>/dev/null | grep -qi "X25519MLKEM768" || openssl list -kem-algorithms 2>/dev/null | grep -qiE "X25519MLKEM768|ML-KEM-768"; then',
      '    DB_PQ_CURVE="X25519MLKEM768:X25519"',
      '    PG_SSL_GROUPS="X25519MLKEM768:X25519:prime256v1"',
      "fi"
    );

    if (ctx.dbTls) {
      initLines.push(
        "gen_db_cert() {",
        '    local name="$1" owner="$2"',
        '    local dir="/etc/ssl/db-tls/${name}"',
        '    local key="${dir}/tls.key"',
        '    local crt="${dir}/tls.crt"',
        '    [[ -f "$key" && -f "$crt" ]] && return 0',
        "    mkdir -p /etc/ssl/db-tls",
        "    chmod 0755 /etc/ssl/db-tls",
        '    mkdir -p "$dir"',
        '    chown "${owner}:${owner}" "$dir"',
        '    chmod 0700 "$dir"',
        '    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \\',
        '        -keyout "$key" -out "$crt" -days 365 -sha256 \\',
        '        -subj "/CN=${name}.local" \\',
        '        -addext "subjectAltName=DNS:localhost,DNS:$(hostname -s),IP:127.0.0.1,IP:::1" 2>/dev/null',
        '    chown "${owner}:${owner}" "$key"',
        '    chown root:root "$crt"',
        '    chmod 0600 "$key"',
        '    chmod 0644 "$crt"',
        "}"
      );
      if (ctx.installPostgres) initLines.push("gen_db_cert postgres postgres");
      if (ctx.installMariadb) initLines.push("gen_db_cert mariadb mysql");
      if (ctx.installClickhouse) initLines.push("gen_db_cert clickhouse clickhouse");
    }

    if (ctx.installPostgres) {
      const hbaCidrs = ctx.dbBind === "tailnet"
        ? ["100.64.0.0/10", "fd7a:115c:a1e0::/48"]
        : ctx.dbBind === "custom"
          ? [...ctx.customV4, ...ctx.customV6]
          : [];
      const hbaType = ctx.dbTls ? "hostssl" : "host";
      initLines.push(
        "",
        "# PostgreSQL hardening",
        'PG_CONF_DIR="$(ls -d /etc/postgresql/*/main/conf.d 2>/dev/null | sort -V | tail -n 1 || true)"',
        'if [[ -n "$PG_CONF_DIR" ]]; then',
        '    PG_MAJOR="$(basename "$(dirname "$(dirname "$PG_CONF_DIR")")")"',
        '    mkdir -p "$PG_CONF_DIR"',
        `    PG_LISTEN="${ctx.dbBind === "loopback" ? "localhost" : "*"}"`,
        '    cat <<EOF > "${PG_CONF_DIR}/99-hardening.conf"',
        "listen_addresses = '${PG_LISTEN}'",
        "max_connections = 100",
        "password_encryption = 'scram-sha-256'",
        ...(ctx.dbTls
          ? [
              "ssl = on",
              "ssl_cert_file = '/etc/ssl/db-tls/postgres/tls.crt'",
              "ssl_key_file = '/etc/ssl/db-tls/postgres/tls.key'",
              "ssl_min_protocol_version = 'TLSv1.3'",
            ]
          : ["ssl = off"]),
        "EOF",
        ...(ctx.dbTls
          ? [
              '    if [[ "$PG_MAJOR" =~ ^[0-9]+$ && "$PG_MAJOR" -ge 18 ]]; then',
              '        echo "ssl_groups = \'${PG_SSL_GROUPS}\'" >> "${PG_CONF_DIR}/99-hardening.conf"',
              "    else",
              '        echo "ssl_ecdh_curve = \'X25519\'" >> "${PG_CONF_DIR}/99-hardening.conf"',
              "    fi",
            ]
          : []),
        '    chmod 0644 "${PG_CONF_DIR}/99-hardening.conf"',
        ...(hbaCidrs.length > 0
          ? [
              '    HBA_FILE="$(dirname "$PG_CONF_DIR")/pg_hba.conf"',
              '    if [[ -f "$HBA_FILE" ]]; then',
              ...hbaCidrs.map((cidr) =>
                `        grep -qF '${hbaType} all all ${cidr} scram-sha-256' "$HBA_FILE" || printf '${hbaType}  all  all  %s  scram-sha-256\\n' '${cidr}' >> "$HBA_FILE"`
              ),
              "    fi",
            ]
          : []),
        '    if ! systemctl restart postgresql; then',
        '        if grep -q "X25519MLKEM768" "${PG_CONF_DIR}/99-hardening.conf"; then',
        '            echo "WARNING: PostgreSQL rejected X25519MLKEM768; falling back to X25519:prime256v1."',
        '            sed -i -E "s|^ssl_groups .*|ssl_groups = \'X25519:prime256v1\'|" "${PG_CONF_DIR}/99-hardening.conf"',
        '            systemctl restart postgresql',
        "        else",
        '            echo "WARNING: PostgreSQL failed to start with hardening config." >&2',
        "        fi",
        "    fi",
        "fi"
      );
    }

    if (ctx.installMariadb) {
      initLines.push(
        "",
        "# MariaDB hardening",
        'MARIADB_CONF="/etc/mysql/mariadb.conf.d/99-hardening.cnf"',
        'cat <<EOF > "$MARIADB_CONF"',
        "[mysqld]",
        ctx.dbBind === "loopback" ? "bind-address = 127.0.0.1" : "bind-address = *",
        "skip-name-resolve",
        "local-infile = 0",
        "symbolic-links = 0",
        "max_connections = 100",
        ...(ctx.dbTls
          ? [
              "ssl-cert = /etc/ssl/db-tls/mariadb/tls.crt",
              "ssl-key = /etc/ssl/db-tls/mariadb/tls.key",
              "tls_version = TLSv1.3",
              ...(ctx.dbBind !== "loopback" ? ["require_secure_transport = ON"] : []),
            ]
          : []),
        "EOF",
        'chmod 0644 "$MARIADB_CONF"',
        'systemctl restart mariadb || echo "WARNING: MariaDB failed to start with hardening config." >&2'
      );
    }

    if (ctx.installClickhouse) {
      initLines.push(
        "",
        "# ClickHouse hardening",
        "mkdir -p /etc/clickhouse-server/config.d /etc/clickhouse-server/users.d /etc/clickhouse-client",
        'cat <<EOF > /etc/clickhouse-server/config.d/99-hardening.xml',
        "<clickhouse>",
        ...(ctx.dbBind === "loopback"
          ? ["    <listen_host>127.0.0.1</listen_host>", "    <listen_host>::1</listen_host>"]
          : ["    <listen_host>0.0.0.0</listen_host>", "    <listen_host>::</listen_host>"]),
        "    <tcp_port>9000</tcp_port>",
        "    <http_port>8123</http_port>",
        ...(ctx.dbTls
          ? [
              "    <https_port>8443</https_port>",
              "    <openSSL>",
              "        <server>",
              "            <certificateFile>/etc/ssl/db-tls/clickhouse/tls.crt</certificateFile>",
              "            <privateKeyFile>/etc/ssl/db-tls/clickhouse/tls.key</privateKeyFile>",
              "            <loadDefaultCAFile>true</loadDefaultCAFile>",
              "            <cacheSessions>true</cacheSessions>",
              "            <disableProtocols>sslv2,sslv3,tlsv1,tlsv1.1,tlsv1.2</disableProtocols>",
              "            <preferServerCiphers>true</preferServerCiphers>",
              "        </server>",
              "    </openSSL>",
            ]
          : []),
        "    <max_connections>100</max_connections>",
        "    <logger>",
        "        <level>warning</level>",
        "    </logger>",
        "</clickhouse>",
        "EOF",
        "chown clickhouse:clickhouse /etc/clickhouse-server/config.d/99-hardening.xml",
        "chmod 0640 /etc/clickhouse-server/config.d/99-hardening.xml",
        "if [[ ! -f /etc/clickhouse-server/users.d/99-hardening.xml ]]; then",
        '    CH_PASS="$(openssl rand -hex 24)"',
        '    CH_PASS_SHA="$(printf \'%s\' "$CH_PASS" | sha256sum | awk \'{print $1}\')"',
        '    cat <<EOF > /etc/clickhouse-server/users.d/99-hardening.xml',
        "<clickhouse>",
        "    <users>",
        "        <default>",
        '            <password remove="1" />',
        "            <password_sha256_hex>${CH_PASS_SHA}</password_sha256_hex>",
        "        </default>",
        "    </users>",
        "</clickhouse>",
        "EOF",
        "    chown clickhouse:clickhouse /etc/clickhouse-server/users.d/99-hardening.xml",
        "    chmod 0640 /etc/clickhouse-server/users.d/99-hardening.xml",
        '    cat <<EOF > /etc/clickhouse-client/config.xml',
        "<config>",
        "    <user>default</user>",
        "    <password>${CH_PASS}</password>",
        "</config>",
        "EOF",
        "    chown root:root /etc/clickhouse-client/config.xml",
        "    chmod 0600 /etc/clickhouse-client/config.xml",
        "    unset CH_PASS CH_PASS_SHA",
        "fi",
        'systemctl restart clickhouse-server || echo "WARNING: ClickHouse failed to start with hardening config." >&2'
      );
    }
  }

  function appendResticInit(initLines, opts, ctx) {
    if (!ctx.enableRestic || !ctx.resticUpstream) return;
    initLines.push(
      "",
      "# Latest verified upstream restic release",
      'RESTIC_OK="false"',
      'RESTIC_VER="$(curl -fsSL --max-time 15 https://api.github.com/repos/restic/restic/releases/latest | grep \'"tag_name"\' | cut -d \'"\' -f4 | sed \'s/^v//\' || true)"',
      `RESTIC_VER="\${RESTIC_VER:-${ctx.resticFallback}}"`,
      'if [[ "$RESTIC_VER" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+$ ]]; then',
      '    case "$(uname -m)" in',
      '        x86_64) RESTIC_ARCH="amd64" ;;',
      '        aarch64|arm64) RESTIC_ARCH="arm64" ;;',
      '        *) RESTIC_ARCH="" ;;',
      "    esac",
      '    if [[ -n "$RESTIC_ARCH" ]]; then',
      '        install_temp_pkgs bzip2',
      '        RESTIC_TMP="$(mktemp -d)"',
      '        RESTIC_ARCHIVE="restic_${RESTIC_VER}_linux_${RESTIC_ARCH}.bz2"',
      '        RESTIC_BASE="https://github.com/restic/restic/releases/download/v${RESTIC_VER}"',
      '        if curl -fsSL --max-time 90 "${RESTIC_BASE}/${RESTIC_ARCHIVE}" -o "${RESTIC_TMP}/${RESTIC_ARCHIVE}" \\',
      '            && curl -fsSL --max-time 20 "${RESTIC_BASE}/SHA256SUMS" -o "${RESTIC_TMP}/SHA256SUMS" \\',
      '            && (cd "$RESTIC_TMP" && sha256sum --ignore-missing -c SHA256SUMS) \\',
      '            && bzip2 -dc "${RESTIC_TMP}/${RESTIC_ARCHIVE}" > "${RESTIC_TMP}/restic" \\',
      '            && install -m 0755 "${RESTIC_TMP}/restic" /usr/local/bin/restic; then',
      '            RESTIC_OK="true"',
      "        else",
      '            echo "WARNING: upstream restic verification failed; using distro restic package."',
      "        fi",
      '        rm -rf "$RESTIC_TMP"',
      '        RESTIC_TMP=""',
      "    fi",
      "fi",
      'if [[ "$RESTIC_OK" == "false" ]] && ! command -v restic >/dev/null 2>&1; then',
      '    apt-get update && apt-get install -y --no-install-recommends restic',
      "fi",
      "restic version"
    );
  }

  function appendServerAuditInit(initLines, ctx) {
    if (!ctx.enableServerAudit) return;
    initLines.push(
      "",
      "# server-audit scheduled read-only security audit",
      "install -d -m 0700 -o root -g root /var/lib/server-audit /var/log/server-audit",
      'SA_VER="$(curl -fsSL --max-time 15 https://api.github.com/repos/ametysti/server-audit/releases/latest 2>/dev/null | grep \'"tag_name"\' | cut -d \'"\' -f4 | sed \'s/^v//\' || true)"',
      `SA_VER="\${SA_VER:-${ctx.serverAuditFallback}}"`,
      'if [[ "$SA_VER" =~ ^[0-9]+\\.[0-9]+\\.[0-9]+$ ]]; then',
      '    AUDIT_TMP="$(mktemp -d)"',
      '    SA_BASE="https://github.com/ametysti/server-audit/releases/download/v${SA_VER}"',
      '    if curl -fsSL --max-time 30 "${SA_BASE}/audit.sh" -o "${AUDIT_TMP}/audit.sh" \\',
      '        && curl -fsSL --max-time 15 "${SA_BASE}/SHA256SUMS" -o "${AUDIT_TMP}/SHA256SUMS"; then',
      '        if (cd "$AUDIT_TMP" && sha256sum --ignore-missing -c SHA256SUMS); then',
      '            install -m 0750 "${AUDIT_TMP}/audit.sh" /usr/local/sbin/audit.sh',
      "        else",
      '            echo "ERROR: server-audit SHA-256 verification failed; aborting." >&2',
      "            exit 1",
      "        fi",
      "    else",
      '        echo "WARNING: could not download server-audit v${SA_VER} release asset; scheduled audits will skip until /usr/local/sbin/audit.sh is installed."',
      "    fi",
      '    rm -rf "$AUDIT_TMP"',
      '    AUDIT_TMP=""',
      "fi"
    );
  }

  function buildServerAuditFiles(ctx) {
    if (!ctx.enableServerAudit) return [];
    const files = [
      {
        path: "/usr/local/sbin/server-audit-run.sh",
        permissions: "0750",
        content: [
          "#!/bin/bash",
          "set -euo pipefail",
          'umask 077',
          'MODE="${1:-daily}"',
          'AUDIT_BIN="/usr/local/sbin/audit.sh"',
          'if [[ ! -x "$AUDIT_BIN" ]]; then',
          '    echo "[server-audit] $AUDIT_BIN not installed; skipping."',
          "    exit 0",
          "fi",
          'install -d -m 0700 -o root -g root /var/lib/server-audit /var/log/server-audit',
          'ARGS=(--state-file /var/lib/server-audit/state.json --changes-only --json-out "/var/log/server-audit/${MODE}.json")',
          'if [[ -r /var/lib/restic/backup-evidence.json ]]; then',
          '    ARGS+=(--backup-evidence /var/lib/restic/backup-evidence.json)',
          "fi",
          'if [[ "$MODE" == "weekly" ]]; then',
          '    ARGS+=(--check-cves --check-kev-epss --check-upstream)',
          "fi",
          "RC=0",
          '"$AUDIT_BIN" "${ARGS[@]}" >/dev/null || RC=$?',
          'if [[ "$RC" -eq 0 ]]; then',
          '    date -u \'+%Y-%m-%dT%H:%M:%SZ\' > "/var/lib/server-audit/last-success-${MODE}"',
          "    exit 0",
          "fi",
          'case "$RC" in',
          '    1) REASON="FAIL findings (critical/high or exploited CVE) detected"; LEVEL="critical" ;;',
          '    2) REASON="Audit runtime or scheduler error"; LEVEL="timeSensitive" ;;',
          '    3) REASON="New or changed WARN findings detected"; LEVEL="timeSensitive" ;;',
          '    4) REASON="Partial audit coverage (no FAIL findings)"; LEVEL="passive" ;;',
          '    *) REASON="Scheduled audit exited with code ${RC}"; LEVEL="timeSensitive" ;;',
          "esac",
          'logger -t server-audit-alert "job=${MODE} exit=${RC} reason=${REASON}"',
          'if [[ -x /usr/local/bin/server-notify.sh ]]; then',
          '    HOST="$(hostname -s 2>/dev/null || echo server)"',
          '    /usr/local/bin/server-notify.sh "${HOST}: server-audit (${MODE}, exit ${RC})" "${REASON}. Review /var/log/server-audit/${MODE}.json on host." "$LEVEL" "Security" || true',
          "fi",
          "exit 0",
        ].join("\n"),
      },
      {
        path: "/etc/systemd/system/server-audit-daily.service",
        permissions: "0644",
        content: [
          "[Unit]",
          "Description=Daily read-only server-audit (change-only)",
          "After=network.target",
          ...(ctx.hasAnyAlertChannel ? ["OnFailure=notify-onfailure@%n.service"] : []),
          "",
          "[Service]",
          "Type=oneshot",
          "UMask=0077",
          "ExecStart=/usr/local/sbin/server-audit-run.sh daily",
          "NoNewPrivileges=true",
          "ProtectHome=read-only",
          "PrivateTmp=true",
        ].join("\n"),
      },
      {
        path: "/etc/systemd/system/server-audit-daily.timer",
        permissions: "0644",
        content: [
          "[Unit]",
          "Description=Run daily read-only server-audit",
          "",
          "[Timer]",
          "OnCalendar=*-*-* 03:15:00",
          "RandomizedDelaySec=10min",
          "Persistent=true",
          "",
          "[Install]",
          "WantedBy=timers.target",
        ].join("\n"),
      },
    ];

    if (ctx.serverAuditWeekly) {
      files.push(
        {
          path: "/etc/systemd/system/server-audit-weekly.service",
          permissions: "0644",
          content: [
            "[Unit]",
            "Description=Weekly read-only server-audit (CVEs and upstream versions)",
            "After=network-online.target",
            "Wants=network-online.target",
            ...(ctx.hasAnyAlertChannel ? ["OnFailure=notify-onfailure@%n.service"] : []),
            "",
            "[Service]",
            "Type=oneshot",
            "UMask=0077",
            "ExecStart=/usr/local/sbin/server-audit-run.sh weekly",
            "NoNewPrivileges=true",
            "ProtectHome=read-only",
            "PrivateTmp=true",
          ].join("\n"),
        },
        {
          path: "/etc/systemd/system/server-audit-weekly.timer",
          permissions: "0644",
          content: [
            "[Unit]",
            "Description=Run weekly read-only server-audit",
            "",
            "[Timer]",
            "OnCalendar=Sun *-*-* 04:30:00",
            "RandomizedDelaySec=15min",
            "Persistent=true",
            "",
            "[Install]",
            "WantedBy=timers.target",
          ].join("\n"),
        }
      );
    }

    return files;
  }

  function buildResticFiles(opts, ctx) {
    if (!ctx.enableRestic) return [];

    const envLines = [
      `RESTIC_REPOSITORY=${shellSingleQuote(ctx.resticRepo)}`,
      `RESTIC_PASSWORD=${shellSingleQuote(ctx.resticPassword)}`,
      "RESTIC_CACHE_DIR=/var/cache/restic",
      `RESTIC_BACKEND=${shellSingleQuote(ctx.resticBackend)}`,
      `RESTIC_SOURCES=${shellSingleQuote(ctx.resticSources.join(" "))}`,
      `RESTIC_EXCLUDES=${shellSingleQuote(ctx.resticExcludes.join(" "))}`,
      `RESTIC_KEEP_DAILY=${ctx.resticKeepDaily}`,
      `RESTIC_KEEP_WEEKLY=${ctx.resticKeepWeekly}`,
      `RESTIC_KEEP_MONTHLY=${ctx.resticKeepMonthly}`,
      `RESTIC_KEEP_YEARLY=${ctx.resticKeepYearly}`,
      `RESTIC_CHECK=${ctx.resticCheck ? "1" : "0"}`,
      `RESTIC_RESTORE_TEST=${ctx.resticRestoreTest ? "1" : "0"}`,
      `RESTIC_NOTIFY_ALERTS=${ctx.hasAnyAlertChannel ? "1" : "0"}`,
    ];
    for (const entry of ctx.resticExtraEnv.valid) {
      envLines.push(`${entry.key}=${shellSingleQuote(entry.val)}`);
    }

    const timerLines = ["[Timer]", "OnBootSec=5min"];
    if (ctx.resticSchedule === "daily") {
      timerLines.push(`OnCalendar=*-*-* ${ctx.resticTime}:00`, "Persistent=true", "RandomizedDelaySec=15min");
    } else if (ctx.resticSchedule === "weekly") {
      for (const day of ctx.resticDays) {
        timerLines.push(`OnCalendar=${day} *-*-* ${ctx.resticTime}:00`);
      }
      timerLines.push("Persistent=true", "RandomizedDelaySec=15min");
    } else if (ctx.resticSchedule === "every_n_hours") {
      const hours = clampInt(opts.resticEveryHours, 1, 24, 6);
      timerLines.push(`OnUnitActiveSec=${hours}h`, "Persistent=true", "RandomizedDelaySec=15min");
    }
    timerLines.push("", "[Install]", "WantedBy=timers.target");

    const files = [
      {
        path: "/etc/restic-backup.env",
        permissions: "0600",
        content: envLines.join("\n"),
      },
      {
        path: "/usr/local/bin/restic-backup.sh",
        permissions: "0700",
        content: [
          "#!/bin/bash",
          "set -euo pipefail",
          "",
          'ENV_FILE="/etc/restic-backup.env"',
          '[[ -f "$ENV_FILE" ]] || exit 0',
          "# shellcheck disable=SC1090",
          'source "$ENV_FILE"',
          "",
          "notify_failure() {",
          '    local msg="$1"',
          '    [[ "${RESTIC_NOTIFY_ALERTS:-0}" == "1" ]] || return 0',
          '    [[ -x /usr/local/bin/server-notify.sh ]] && /usr/local/bin/server-notify.sh "$(hostname -s 2>/dev/null || echo server): restic backup failed" "$msg" "timeSensitive" "Backups" || true',
          "}",
          "",
          "fail() {",
          '    echo "[restic-backup] ERROR: $1" >&2',
          '    notify_failure "$1"',
          "    exit 1",
          "}",
          "",
          'if [[ -z "${RESTIC_REPOSITORY:-}" || "$RESTIC_REPOSITORY" == "YOUR_RESTIC_REPOSITORY" || -z "${RESTIC_PASSWORD:-}" || "$RESTIC_PASSWORD" == "YOUR_RESTIC_REPO_PASSWORD" ]]; then',
          '    echo "[restic-backup] Repository or password is still a placeholder; skipping."',
          "    exit 0",
          "fi",
          'command -v restic >/dev/null 2>&1 || { echo "[restic-backup] restic not installed" >&2; exit 1; }',
          "export RESTIC_REPOSITORY RESTIC_PASSWORD",
          'export RESTIC_CACHE_DIR="${RESTIC_CACHE_DIR:-/var/cache/restic}"',
          'mkdir -p "$RESTIC_CACHE_DIR"',
          'RESTIC_OPTS=()',
          'if [[ -n "${RESTIC_SFTP_ARGS:-}" ]]; then',
          '    RESTIC_OPTS+=(--option "sftp.args=${RESTIC_SFTP_ARGS}")',
          "fi",
          "",
          'DB_DUMP_DIR="/var/backups/cloud-init-db"',
          'mkdir -p "$DB_DUMP_DIR"',
          'chmod 0700 "$DB_DUMP_DIR"',
          ...(ctx.anyDb ? ['rm -f "$DB_DUMP_DIR"/*.sql.gz'] : []),
          ...(ctx.installPostgres
            ? [
                'if command -v pg_dumpall >/dev/null 2>&1; then',
                '    runuser -u postgres -- pg_dumpall --clean --if-exists | gzip -c > "$DB_DUMP_DIR/postgresql.sql.gz" || fail "PostgreSQL dump failed"',
                "fi",
              ]
            : []),
          ...(ctx.installMariadb
            ? [
                'DB_DUMP_BIN="$(command -v mariadb-dump || command -v mysqldump || true)"',
                'if [[ -n "$DB_DUMP_BIN" ]]; then',
                '    "$DB_DUMP_BIN" --all-databases --single-transaction --quick --routines --triggers | gzip -c > "$DB_DUMP_DIR/mariadb.sql.gz" || fail "MariaDB dump failed"',
                "fi",
              ]
            : []),
          ...(ctx.installClickhouse
            ? [
                'if command -v clickhouse-client >/dev/null 2>&1; then',
                '    mkdir -p "$DB_DUMP_DIR/clickhouse"',
                '    find "$DB_DUMP_DIR/clickhouse" -mindepth 1 -maxdepth 1 -exec rm -rf {} +',
                '    while IFS= read -r db; do',
                '        [[ -z "$db" || "$db" == "system" || "$db" == "INFORMATION_SCHEMA" || "$db" == "information_schema" ]] && continue',
                '        mkdir -p "$DB_DUMP_DIR/clickhouse/$db"',
                '        clickhouse-client --query "CREATE DATABASE IF NOT EXISTS \\`$db\\`" > "$DB_DUMP_DIR/clickhouse/$db/database.sql" || fail "ClickHouse schema dump failed"',
                '        while IFS= read -r tbl; do',
                '            clickhouse-client --query "SHOW CREATE TABLE \\`$db\\`.\\`$tbl\\`" >> "$DB_DUMP_DIR/clickhouse/$db/schema.sql" || fail "ClickHouse table dump failed"',
                '            clickhouse-client --query "SELECT * FROM \\`$db\\`.\\`$tbl\\` FORMAT TabSeparated" > "$DB_DUMP_DIR/clickhouse/$db/${tbl}.tsv" || fail "ClickHouse data dump failed"',
                '        done < <(clickhouse-client --query "SHOW TABLES FROM \\`$db\\`")',
                '    done < <(clickhouse-client --query "SHOW DATABASES")',
                "fi",
              ]
            : []),
          "",
          'read -r -a BACKUP_SOURCES <<< "${RESTIC_SOURCES:-/etc /root /home}"',
          ...(ctx.anyDb
            ? [
                'HAS_DB_DUMP="false"',
                'for src in "${BACKUP_SOURCES[@]}"; do',
                '    [[ "$src" == "$DB_DUMP_DIR" ]] && HAS_DB_DUMP="true"',
                "done",
                '[[ "$HAS_DB_DUMP" == "false" ]] && BACKUP_SOURCES+=("$DB_DUMP_DIR")',
              ]
            : []),
          'read -r -a BACKUP_EXCLUDES <<< "${RESTIC_EXCLUDES:-}"',
          "EXCLUDE_ARGS=()",
          'for pat in "${BACKUP_EXCLUDES[@]}"; do',
          '    [[ -n "$pat" ]] && EXCLUDE_ARGS+=(--exclude "$pat")',
          "done",
          'restic "${RESTIC_OPTS[@]}" backup --one-file-system --tag server "${EXCLUDE_ARGS[@]}" "${BACKUP_SOURCES[@]}" || fail "restic backup failed"',
          'restic "${RESTIC_OPTS[@]}" forget --keep-daily "${RESTIC_KEEP_DAILY:-7}" --keep-weekly "${RESTIC_KEEP_WEEKLY:-4}" --keep-monthly "${RESTIC_KEEP_MONTHLY:-6}" --keep-yearly "${RESTIC_KEEP_YEARLY:-1}" --prune || fail "restic forget/prune failed"',
          'if [[ "${RESTIC_CHECK:-0}" == "1" ]]; then',
          '    restic "${RESTIC_OPTS[@]}" check --read-data-subset=1% || fail "restic check failed"',
          "fi",
          "",
          "# Write secret-free backup evidence metadata atomically for server-audit --backup-evidence",
          'EV_DIR="/var/lib/restic"',
          'EV_FILE="${EV_DIR}/backup-evidence.json"',
          'mkdir -p "$EV_DIR"',
          'chmod 0700 "$EV_DIR"',
          'SNAP_TS="$(date -u \'+%Y-%m-%dT%H:%M:%SZ\')"',
          'RT_AT="unknown"',
          'RT_RES="unknown"',
          'if [[ "${RESTIC_RESTORE_TEST:-0}" == "1" ]]; then',
          '    RT_TMP="$(mktemp -d)"',
          '    chmod 0700 "$RT_TMP"',
          '    trap \'rm -rf "${RT_TMP:-}"\' EXIT',
          '    if restic "${RESTIC_OPTS[@]}" restore latest --target "$RT_TMP" --include /etc/passwd && [[ -s "$RT_TMP/etc/passwd" ]]; then',
          '        RT_AT="$SNAP_TS"',
          '        RT_RES="passed"',
          "    else",
          '        RT_AT="$SNAP_TS"',
          '        RT_RES="failed"',
          "    fi",
          '    rm -rf "$RT_TMP"',
          '    RT_TMP=""',
          "fi",
          'if [[ "${RESTIC_BACKEND:-}" == "local" ]]; then',
          '    LOC_TYPE="local"',
          '    REMOTE_VER="false"',
          "else",
          '    LOC_TYPE="remote"',
          '    REMOTE_VER="true"',
          "fi",
          'if [[ "${RESTIC_CHECK:-0}" == "1" ]]; then',
          '    SNAP_VER="true"',
          "else",
          '    SNAP_VER="false"',
          "fi",
          'RET_POL="daily=${RESTIC_KEEP_DAILY:-7},weekly=${RESTIC_KEEP_WEEKLY:-4},monthly=${RESTIC_KEEP_MONTHLY:-6},yearly=${RESTIC_KEEP_YEARLY:-1}"',
          'EV_TMP="$(mktemp "${EV_DIR}/.backup-evidence.XXXXXX")"',
          "chmod 0600 \"$EV_TMP\"",
          "printf '{\\n  \"last_successful_snapshot_at\": \"%s\",\\n  \"snapshot_location_type\": \"%s\",\\n  \"remote_verified\": %s,\\n  \"snapshot_verified\": %s,\\n  \"encryption_verified\": true,\\n  \"retention_policy\": \"%s\",\\n  \"last_restore_test_at\": \"%s\",\\n  \"last_restore_test_result\": \"%s\"\\n}\\n' \"$SNAP_TS\" \"$LOC_TYPE\" \"$REMOTE_VER\" \"$SNAP_VER\" \"$RET_POL\" \"$RT_AT\" \"$RT_RES\" > \"$EV_TMP\"",
          'mv -f "$EV_TMP" "$EV_FILE"',
          'if [[ "$RT_RES" == "failed" ]]; then',
          '    fail "restic isolated restore test failed"',
          "fi",
          'echo "[restic-backup] Backup complete."',
        ].join("\n"),
      },
      {
        path: "/etc/systemd/system/restic-backup.service",
        permissions: "0644",
        content: [
          "[Unit]",
          "Description=Encrypted restic backup with database dumps",
          "After=network-online.target",
          "Wants=network-online.target",
          ...(ctx.hasAnyAlertChannel ? ["OnFailure=notify-onfailure@%n.service"] : []),
          "",
          "[Service]",
          "Type=oneshot",
          "ExecStart=/usr/local/bin/restic-backup.sh",
          "NoNewPrivileges=true",
          "PrivateTmp=true",
          "ProtectKernelTunables=true",
          "ProtectControlGroups=true",
          "ProtectClock=true",
          "RestrictSUIDSGID=true",
          "LockPersonality=true",
          "CacheDirectory=restic",
          "StateDirectory=restic",
          "StateDirectoryMode=0700",
          "EnvironmentFile=-/etc/restic-backup.env",
        ].join("\n"),
      },
      {
        path: "/etc/systemd/system/restic-backup.timer",
        permissions: "0644",
        content: timerLines.join("\n"),
      },
    ];

    return files;
  }

  function buildInitScript(opts, ctx) {
    const initLines = [];
    appendBaseInit(initLines, opts, ctx);
    appendOpenSshInit(initLines, ctx);
    appendSecurityServicesInit(initLines, opts);
    appendTailscaleInit(initLines, opts);
    appendNodeExporterInit(initLines, opts);
    appendWebStackInit(initLines, opts, ctx);
    appendDatabasesInit(initLines, opts, ctx);
    appendResticInit(initLines, opts, ctx);
    appendServerAuditInit(initLines, ctx);

    const enableSvcs = [];
    if (opts.installNodeExporter) enableSvcs.push("node_exporter");
    if (ctx.installHaproxy) enableSvcs.push("haproxy");
    if (ctx.installNginx) enableSvcs.push("nginx");
    if (ctx.installCaddy) enableSvcs.push("caddy");
    if (opts.installVinyl) enableSvcs.push("vinyl-cache");

    initLines.push("", "systemctl daemon-reload");
    if (enableSvcs.length > 0) {
      initLines.push(`systemctl enable --now ${enableSvcs.join(" ")}`);
    }
    initLines.push('sysctl --system || echo "WARNING: some sysctl keys were rejected by the kernel/container"');
    if (opts.enableNftables) {
      initLines.push("nft -f /etc/nftables.conf");
    }
    if (opts.enableAuditd) {
      initLines.push(
        "if command -v augenrules >/dev/null 2>&1; then",
        "    augenrules --load 2>/dev/null || true",
        "fi"
      );
    }
    initLines.push(
      "",
      "# Cleanup temporary build and helper packages",
      'if [[ "${#TEMP_PKGS[@]}" -gt 0 ]]; then',
      '    apt-get purge -y "${TEMP_PKGS[@]}" >/dev/null 2>&1 || true',
      "fi",
      "apt-get autoremove --purge -y >/dev/null 2>&1 || true",
      "apt-get clean >/dev/null 2>&1 || true",
      'echo "Provisioning complete."'
    );

    return {
      path: "/usr/local/bin/server-init.sh",
      permissions: "0700",
      content: initLines.join("\n"),
    };
  }

  function buildAlertsFiles(opts, ctx) {
    if (!ctx.hasAnyAlertChannel) return [];

    const bEndpoint = sanitizeHttpsUrl(opts.barkEndpoint, "https://api.day.app/push");
    const bKey = sanitizeAlertToken(opts.barkKey) || "YOUR_BARK_DEVICE_KEY";
    const bEncKey = opts.barkEncrypt ? sanitizeAlertToken(opts.barkEncKey) : "";
    const bEncIV = opts.barkEncrypt ? sanitizeAlertToken(opts.barkEncIV) : "";
    const ntfyUrl = sanitizeHttpsUrl(opts.ntfyUrl, "");
    const ntfyToken = sanitizeAlertToken(opts.ntfyToken);
    const discordWebhook = sanitizeHttpsUrl(opts.discordWebhook, "");
    const tgToken = sanitizeAlertToken(opts.telegramBotToken);
    const tgChatId = sanitizeAlertToken(opts.telegramChatId);
    const gotifyUrl = sanitizeHttpsUrl(opts.gotifyUrl, "");
    const gotifyToken = sanitizeAlertToken(opts.gotifyToken);
    const pushoverToken = sanitizeAlertToken(opts.pushoverToken);
    const pushoverUser = sanitizeAlertToken(opts.pushoverUser);
    const webhookUrl = sanitizeHttpsUrl(opts.webhookUrl, "");
    const webhookAuth = sanitizeAlertToken(opts.webhookAuthHeader);
    const bInterval = clampInt(opts.barkIntervalMin, 1, 1440, 5);
    const bDisk = clampInt(opts.barkMaxDisk, 10, 99, 85);
    const bRam = clampInt(opts.barkMinRam, 16, 1048576, 100);
    const bLoad = clampFloat(opts.barkMaxLoad, 0.1, 1000, 2.0);

    const notifyScript = [
      "#!/bin/bash",
      "set -euo pipefail",
      "",
      'ENV_FILE="/etc/server-alerts.env"',
      '[[ -f "$ENV_FILE" ]] || exit 0',
      "# shellcheck disable=SC1090",
      'source "$ENV_FILE"',
      "",
      'TITLE="${1:-Server alert}"',
      'BODY="${2:-}"',
      'LEVEL="${3:-timeSensitive}"',
      'GROUP="${4:-Server}"',
      'HOST="$(hostname -s 2>/dev/null || echo server)"',
      'TS="$(date -u \'+%Y-%m-%dT%H:%M:%SZ\')"',
      "",
      'if [[ "${NOTIFY_BARK:-0}" == "1" && -n "${BARK_ENDPOINT:-}" && -n "${BARK_KEY:-}" && "$BARK_KEY" != "YOUR_BARK_DEVICE_KEY" ]]; then',
      '    enc_key="${BARK_ENC_KEY:-}" enc_iv="${BARK_ENC_IV:-}"',
      '    key_hex="" iv_hex="" bark_payload',
      '    if [[ -n "$enc_key" && -n "$enc_iv" ]] && command -v openssl >/dev/null 2>&1; then',
      '        key_hex="$(printf \'%s\' "$enc_key" | od -v -An -tx1 | tr -d \' \\n\')"',
      '        iv_hex="$(printf \'%s\' "$enc_iv" | od -v -An -tx1 | tr -d \' \\n\')"',
      "    fi",
      '    if [[ "${#key_hex}" -eq 64 && "${#iv_hex}" -eq 32 ]]; then',
      '        inner="$(jq -nc --arg t "$TITLE" --arg b "$BODY" --arg l "$LEVEL" --arg g "$GROUP" \'{title:$t,body:$b,level:$l,group:$g,isArchive:1}\')"',
      '        ct="$(printf \'%s\' "$inner" | openssl enc -aes-256-cbc -K "$key_hex" -iv "$iv_hex" -base64 -A)"',
      '        bark_payload="$(jq -nc --arg k "$BARK_KEY" --arg c "$ct" --arg i "$enc_iv" --arg g "$GROUP" --arg l "$LEVEL" \'{device_key:$k,ciphertext:$c,iv:$i,group:$g,level:$l,isArchive:1}\')"',
      "    else",
      '        bark_payload="$(jq -nc --arg k "$BARK_KEY" --arg t "$TITLE" --arg b "$BODY" --arg l "$LEVEL" --arg g "$GROUP" \'{device_key:$k,title:$t,body:$b,level:$l,group:$g,isArchive:1}\')"',
      "    fi",
      '    curl -fsSL --max-time 10 -H "Content-Type: application/json; charset=utf-8" -d "$bark_payload" "$BARK_ENDPOINT" >/dev/null || true',
      "fi",
      "",
      'if [[ "${NOTIFY_NTFY:-0}" == "1" && -n "${NTFY_URL:-}" ]]; then',
      '    case "$LEVEL" in critical) ntfy_prio=5 ;; passive) ntfy_prio=2 ;; *) ntfy_prio=4 ;; esac',
      '    ntfy_hdrs=(-H "Title: ${TITLE}" -H "Priority: ${ntfy_prio}" -H "Tags: ${GROUP}")',
      '    [[ -n "${NTFY_TOKEN:-}" ]] && ntfy_hdrs+=(-H "Authorization: Bearer ${NTFY_TOKEN}")',
      '    curl -fsSL --max-time 10 "${ntfy_hdrs[@]}" --data-binary "$BODY" "$NTFY_URL" >/dev/null || true',
      "fi",
      "",
      'if [[ "${NOTIFY_DISCORD:-0}" == "1" && -n "${DISCORD_WEBHOOK:-}" ]]; then',
      '    case "$LEVEL" in critical) d_color=15158332 ;; passive) d_color=3066993 ;; *) d_color=15105570 ;; esac',
      '    d_payload="$(jq -nc --arg t "$TITLE" --arg d "$BODY" --argjson c "$d_color" --arg f "${HOST} | ${GROUP}" --arg ts "$TS" \'{embeds:[{title:$t,description:$d,color:$c,footer:{text:$f},timestamp:$ts}]}\')"',
      '    curl -fsSL --max-time 10 -H "Content-Type: application/json; charset=utf-8" -d "$d_payload" "$DISCORD_WEBHOOK" >/dev/null || true',
      "fi",
      "",
      'if [[ "${NOTIFY_TELEGRAM:-0}" == "1" && -n "${TELEGRAM_BOT_TOKEN:-}" && -n "${TELEGRAM_CHAT_ID:-}" ]]; then',
      '    tg_silent="false"',
      '    [[ "$LEVEL" == "passive" ]] && tg_silent="true"',
      '    tg_text="[${GROUP}] ${TITLE}"$\'\\n\'"${BODY}"',
      '    tg_payload="$(jq -nc --arg c "$TELEGRAM_CHAT_ID" --arg t "$tg_text" --argjson s "$tg_silent" \'{chat_id:$c,text:$t,disable_notification:$s}\')"',
      '    curl -fsSL --max-time 10 -H "Content-Type: application/json; charset=utf-8" -d "$tg_payload" "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage" >/dev/null || true',
      "fi",
      "",
      'if [[ "${NOTIFY_GOTIFY:-0}" == "1" && -n "${GOTIFY_URL:-}" && -n "${GOTIFY_TOKEN:-}" ]]; then',
      '    case "$LEVEL" in critical) g_prio=8 ;; passive) g_prio=2 ;; *) g_prio=5 ;; esac',
      '    g_payload="$(jq -nc --arg t "$TITLE" --arg m "$BODY" --argjson p "$g_prio" \'{title:$t,message:$m,priority:$p}\')"',
      '    curl -fsSL --max-time 10 -H "Content-Type: application/json; charset=utf-8" -H "X-Gotify-Key: ${GOTIFY_TOKEN}" -d "$g_payload" "$GOTIFY_URL" >/dev/null || true',
      "fi",
      "",
      'if [[ "${NOTIFY_PUSHOVER:-0}" == "1" && -n "${PUSHOVER_TOKEN:-}" && -n "${PUSHOVER_USER:-}" ]]; then',
      '    case "$LEVEL" in critical) po_prio=1 ;; passive) po_prio=-1 ;; *) po_prio=0 ;; esac',
      '    po_payload="$(jq -nc --arg tok "$PUSHOVER_TOKEN" --arg u "$PUSHOVER_USER" --arg t "$TITLE" --arg m "$BODY" --argjson p "$po_prio" \'{token:$tok,user:$u,title:$t,message:$m,priority:$p}\')"',
      '    curl -fsSL --max-time 10 -H "Content-Type: application/json; charset=utf-8" -d "$po_payload" "https://api.pushover.net/1/messages.json" >/dev/null || true',
      "fi",
      "",
      'if [[ "${NOTIFY_WEBHOOK:-0}" == "1" && -n "${WEBHOOK_URL:-}" ]]; then',
      '    wh_hdrs=(-H "Content-Type: application/json; charset=utf-8")',
      '    [[ -n "${WEBHOOK_AUTH:-}" ]] && wh_hdrs+=(-H "Authorization: ${WEBHOOK_AUTH}")',
      '    wh_payload="$(jq -nc --arg h "$HOST" --arg t "$TITLE" --arg b "$BODY" --arg l "$LEVEL" --arg g "$GROUP" --arg ts "$TS" \'{host:$h,title:$t,body:$b,level:$l,group:$g,timestamp:$ts}\')"',
      '    curl -fsSL --max-time 10 "${wh_hdrs[@]}" -d "$wh_payload" "$WEBHOOK_URL" >/dev/null || true',
      "fi",
    ];

    const monitorScript = [
      "#!/bin/bash",
      "set -euo pipefail",
      "",
      'ENV_FILE="/etc/server-alerts.env"',
      'STATE_DIR="/run/server-monitor"',
      'mkdir -p "$STATE_DIR"',
      'chmod 700 "$STATE_DIR"',
      '[[ -f "$ENV_FILE" ]] || exit 0',
      "# shellcheck disable=SC1090",
      'source "$ENV_FILE"',
      "",
      "notify() {",
      '    /usr/local/bin/server-notify.sh "$1" "$2" "${3:-passive}" "${4:-Server}" || true',
      "}",
      "",
      "alert_once() {",
      '    local key="$1" title="$2" body="$3" level="${4:-timeSensitive}" group="${5:-Server}"',
      '    if [[ ! -f "$STATE_DIR/$key" ]]; then',
      '        echo "firing" > "$STATE_DIR/$key"',
      '        notify "$title" "$body" "$level" "$group"',
      "    fi",
      "}",
      "",
      "clear_alert() {",
      '    local key="$1" title="$2" body="$3" group="${4:-Server}"',
      '    if [[ -f "$STATE_DIR/$key" ]]; then',
      '        rm -f "$STATE_DIR/$key"',
      '        [[ -n "$title" ]] && notify "$title" "$body" "passive" "$group"',
      "    fi",
      "}",
      "",
      'HOST="$(hostname -s 2>/dev/null || echo server)"',
      'METRICS=""',
      'if [[ "${USE_NODE_EXPORTER:-0}" == "1" ]]; then',
      '    if METRICS="$(curl -fsSL --max-time 3 http://127.0.0.1:9100/metrics 2>/dev/null)"; then',
      '        clear_alert "node_exporter" "$HOST: node_exporter up" "Metrics endpoint reachable." "Health"',
      "    else",
      '        alert_once "node_exporter" "$HOST: node_exporter down" "http://127.0.0.1:9100/metrics unreachable." "critical" "Health"',
      "    fi",
      "fi",
      "",
      "# Disk usage (%)",
      'DISK_PCT="$(df -P / | awk \'NR==2{gsub("%","",$5); print $5}\')"',
      'if [[ "$DISK_PCT" =~ ^[0-9]+$ ]]; then',
      '    if [[ "$DISK_PCT" -ge "$MAX_DISK_PCT" ]]; then',
      '        alert_once "disk" "$HOST: Disk at ${DISK_PCT}%" "Root filesystem exceeded ${MAX_DISK_PCT}%." "timeSensitive" "Health"',
      "    else",
      '        clear_alert "disk" "$HOST: Disk ok (${DISK_PCT}%)" "Root filesystem back under ${MAX_DISK_PCT}%." "Health"',
      "    fi",
      "fi",
      "",
      "# Inode usage (%)",
      'INODE_PCT="$(df -Pi / | awk \'NR==2{gsub("%","",$5); print $5}\')"',
      'if [[ "$INODE_PCT" =~ ^[0-9]+$ ]]; then',
      '    if [[ "$INODE_PCT" -ge 85 ]]; then',
      '        alert_once "inodes" "$HOST: Inodes at ${INODE_PCT}%" "Root filesystem inode usage reached ${INODE_PCT}%." "timeSensitive" "Health"',
      "    else",
      '        clear_alert "inodes" "$HOST: Inodes ok (${INODE_PCT}%)" "Root filesystem inode usage back under 85%." "Health"',
      "    fi",
      "fi",
      "",
      "# Available RAM (MB)",
      'RAM_MB=""',
      'if [[ -n "$METRICS" ]]; then',
      '    RAM_MB="$(awk \'/^node_memory_MemAvailable_bytes /{printf "%d", $2/1048576; exit}\' <<< "$METRICS")"',
      "fi",
      'if [[ -z "$RAM_MB" ]]; then',
      '    RAM_MB="$(awk \'/^MemAvailable:/{printf "%d", $2/1024; exit}\' /proc/meminfo)"',
      "fi",
      'if [[ "$RAM_MB" =~ ^[0-9]+$ ]]; then',
      '    if [[ "$RAM_MB" -lt "$MIN_RAM_MB" ]]; then',
      '        alert_once "ram" "$HOST: Low RAM (${RAM_MB} MB)" "Available RAM below ${MIN_RAM_MB} MB." "timeSensitive" "Health"',
      "    else",
      '        clear_alert "ram" "$HOST: RAM ok (${RAM_MB} MB)" "Available RAM back above ${MIN_RAM_MB} MB." "Health"',
      "    fi",
      "fi",
      "",
      "# 15m CPU load",
      'LOAD15=""',
      'if [[ -n "$METRICS" ]]; then',
      '    LOAD15="$(awk \'/^node_load15 /{print $2; exit}\' <<< "$METRICS")"',
      "fi",
      'if [[ -z "$LOAD15" ]]; then',
      '    LOAD15="$(awk \'{print $3}\' /proc/loadavg)"',
      "fi",
      'if [[ -n "$LOAD15" ]]; then',
      '    if awk -v l="$LOAD15" -v m="$MAX_LOAD_15" \'BEGIN{exit !(l >= m)}\'; then',
      '        alert_once "load" "$HOST: High load ($LOAD15)" "15m load exceeded $MAX_LOAD_15." "timeSensitive" "Health"',
      "    else",
      '        clear_alert "load" "$HOST: Load normal ($LOAD15)" "15m load back under $MAX_LOAD_15." "Health"',
      "    fi",
      "fi",
      "",
      "# Failed systemd units",
      'if [[ "${CHECK_SERVICES:-0}" == "1" ]]; then',
      '    FAILED="$(systemctl --failed --no-legend --plain 2>/dev/null | awk \'{print $1}\' | paste -sd, - || true)"',
      '    if [[ -n "$FAILED" ]]; then',
      '        alert_once "systemd_failed" "$HOST: Failed units" "$FAILED" "timeSensitive" "Health"',
      "    else",
      '        clear_alert "systemd_failed" "$HOST: Units ok" "No failed systemd units." "Health"',
      "    fi",
      "fi",
      "",
      "# Kernel OOM kills",
      'if [[ "${CHECK_OOM:-0}" == "1" ]]; then',
      '    OOM_STATE="$STATE_DIR/oom_since"',
      '    OOM_SINCE="$(cat "$OOM_STATE" 2>/dev/null || echo "10 minutes ago")"',
      '    date -u +"%Y-%m-%d %H:%M:%S UTC" > "$OOM_STATE"',
      '    OOM_LINE="$(journalctl -k --since "$OOM_SINCE" --no-pager 2>/dev/null | grep -i "out of memory: killed process" | tail -n 1 || true)"',
      '    if [[ -n "$OOM_LINE" ]]; then',
      '        notify "$HOST: OOM kill" "$OOM_LINE" "critical" "Health"',
      "    fi",
      "fi",
      "",
      "# Reboot detection",
      'if [[ "${CHECK_REBOOT:-0}" == "1" && ! -f "$STATE_DIR/boot_notified" ]]; then',
      '    touch "$STATE_DIR/boot_notified"',
      '    UP_SEC="$(awk \'{printf "%d", $1}\' /proc/uptime)"',
      '    if [[ "$UP_SEC" =~ ^[0-9]+$ && "$UP_SEC" -lt 900 ]]; then',
      '        notify "$HOST: Server rebooted" "Back online on Linux $(uname -r) (up ${UP_SEC}s)." "timeSensitive" "Maintenance"',
      "    fi",
      "fi",
      "",
      "# Interactive SSH logins",
      'if [[ "${CHECK_SSH:-0}" == "1" ]]; then',
      '    SSH_STATE="$STATE_DIR/ssh_since"',
      '    SSH_SINCE="$(cat "$SSH_STATE" 2>/dev/null || echo "10 minutes ago")"',
      '    date -u +"%Y-%m-%d %H:%M:%S UTC" > "$SSH_STATE"',
      '    SSH_HIT="$(journalctl -u ssh -u sshd -u tailscaled --since "$SSH_SINCE" --no-pager 2>/dev/null | grep -E "Accepted (publickey|password|keyboard-interactive)|starting pty command" | grep -v -- "--cmd=" | tail -n 1 || true)"',
      '    if [[ -n "$SSH_HIT" ]]; then',
      '        notify "$HOST: SSH login" "$SSH_HIT" "timeSensitive" "Security"',
      "    fi",
      "fi",
    ];

    const envLines = [
      `NOTIFY_BARK=${ctx.notifyBark ? "1" : "0"}`,
      `BARK_ENDPOINT=${shellSingleQuote(bEndpoint)}`,
      `BARK_KEY=${shellSingleQuote(bKey)}`,
      `BARK_ENC_KEY=${shellSingleQuote(bEncKey)}`,
      `BARK_ENC_IV=${shellSingleQuote(bEncIV)}`,
      `NOTIFY_NTFY=${ctx.notifyNtfy ? "1" : "0"}`,
      `NTFY_URL=${shellSingleQuote(ntfyUrl)}`,
      `NTFY_TOKEN=${shellSingleQuote(ntfyToken)}`,
      `NOTIFY_DISCORD=${ctx.notifyDiscord ? "1" : "0"}`,
      `DISCORD_WEBHOOK=${shellSingleQuote(discordWebhook)}`,
      `NOTIFY_TELEGRAM=${ctx.notifyTelegram ? "1" : "0"}`,
      `TELEGRAM_BOT_TOKEN=${shellSingleQuote(tgToken)}`,
      `TELEGRAM_CHAT_ID=${shellSingleQuote(tgChatId)}`,
      `NOTIFY_GOTIFY=${ctx.notifyGotify ? "1" : "0"}`,
      `GOTIFY_URL=${shellSingleQuote(gotifyUrl)}`,
      `GOTIFY_TOKEN=${shellSingleQuote(gotifyToken)}`,
      `NOTIFY_PUSHOVER=${ctx.notifyPushover ? "1" : "0"}`,
      `PUSHOVER_TOKEN=${shellSingleQuote(pushoverToken)}`,
      `PUSHOVER_USER=${shellSingleQuote(pushoverUser)}`,
      `NOTIFY_WEBHOOK=${ctx.notifyWebhook ? "1" : "0"}`,
      `WEBHOOK_URL=${shellSingleQuote(webhookUrl)}`,
      `WEBHOOK_AUTH=${shellSingleQuote(webhookAuth)}`,
      `MAX_DISK_PCT=${bDisk}`,
      `MIN_RAM_MB=${bRam}`,
      `MAX_LOAD_15=${bLoad}`,
      `USE_NODE_EXPORTER=${opts.installNodeExporter ? "1" : "0"}`,
      `CHECK_SERVICES=${opts.barkCheckServices ? "1" : "0"}`,
      `CHECK_OOM=${opts.barkCheckOom ? "1" : "0"}`,
      `CHECK_REBOOT=${opts.barkCheckReboot ? "1" : "0"}`,
      `CHECK_SSH=${opts.barkCheckSsh ? "1" : "0"}`,
    ];

    return [
      {
        path: "/etc/server-alerts.env",
        permissions: "0600",
        content: envLines.join("\n"),
      },
      {
        path: "/usr/local/bin/server-notify.sh",
        permissions: "0700",
        content: notifyScript.join("\n"),
      },
      {
        path: "/usr/local/bin/server-monitor.sh",
        permissions: "0700",
        content: monitorScript.join("\n"),
      },
      {
        path: "/etc/systemd/system/server-monitor.service",
        permissions: "0644",
        content: [
          "[Unit]",
          "Description=Server health and security monitor",
          "After=network-online.target",
          "Wants=network-online.target",
          "",
          "[Service]",
          "Type=oneshot",
          "ExecStart=/usr/local/bin/server-monitor.sh",
          "NoNewPrivileges=true",
          "ProtectHome=true",
          "PrivateTmp=true",
        ].join("\n"),
      },
      {
        path: "/etc/systemd/system/server-monitor.timer",
        permissions: "0644",
        content: [
          "[Unit]",
          `Description=Run server monitor every ${bInterval} minute(s)`,
          "",
          "[Timer]",
          "OnBootSec=1min",
          `OnUnitActiveSec=${bInterval}min`,
          "AccuracySec=10s",
          "",
          "[Install]",
          "WantedBy=timers.target",
        ].join("\n"),
      },
      {
        path: "/etc/systemd/system/notify-onfailure@.service",
        permissions: "0644",
        content: [
          "[Unit]",
          "Description=Send alert on unit failure (%i)",
          "",
          "[Service]",
          "Type=oneshot",
          'ExecStart=/bin/bash -c \'/usr/local/bin/server-notify.sh "$(hostname -s 2>/dev/null || echo server): unit failed (%i)" "Systemd unit %i failed. Inspect journalctl -u %i" "timeSensitive" "Health"\'',
          "NoNewPrivileges=true",
          "ProtectHome=true",
          "PrivateTmp=true",
        ].join("\n"),
      },
    ];
  }

  function generateCloudInit(opts) {
    const ctx = normalizeContext(opts);
    const files = [
      ...buildSystemFiles(opts, ctx),
      ...buildFirewallFiles(opts, ctx),
      ...buildWebHardeningFiles(ctx),
      buildInitScript(opts, ctx),
      ...buildServerAuditFiles(ctx),
      ...buildResticFiles(opts, ctx),
      ...buildAlertsFiles(opts, ctx),
    ];

    const out = ["#cloud-config"];

    if (opts.ipv6Dns64) {
      out.push(
        "bootcmd:",
        "  - |",
        '    if ! ip -4 addr show scope global | grep -q "inet "; then',
        "      if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet systemd-resolved 2>/dev/null; then",
        "        mkdir -p /etc/systemd/resolved.conf.d",
        '        printf "[Resolve]\\nDNS=2a00:1098:2b::1 2a00:1098:2c::1\\nFallbackDNS=2606:4700:4700::64 2606:4700:4700::6400\\n" > /etc/systemd/resolved.conf.d/99-dns64.conf',
        "        systemctl restart systemd-resolved || true",
        "      else",
        '        printf "nameserver 2a00:1098:2b::1\\nnameserver 2a00:1098:2c::1\\nnameserver 2606:4700:4700::64\\n" > /etc/resolv.conf',
        "      fi",
        "    fi",
        ""
      );
    }

    out.push(
      "package_update: true",
      "package_upgrade: true",
      `timezone: ${ctx.tz}`,
      "",
      "packages:"
    );
    for (const p of ctx.pkgs) out.push(`  - ${p}`);

    out.push("", "write_files:");
    for (const f of files) {
      out.push(`  - path: ${f.path}`);
      out.push(`    permissions: '${f.permissions}'`);
      if (f.defer) out.push("    defer: true");
      out.push("    content: |");
      out.push(yamlBlock(f.content, 6));
    }

    const runcmd = [
      '\'sysctl --system || echo "WARNING: some sysctl keys were rejected by the kernel/container"\'',
    ];
    if (opts.enableNftables) {
      runcmd.push("systemctl enable --now nftables");
    }
    if (ctx.needCdnScript) {
      runcmd.push("/usr/local/bin/cdn-whitelist.sh || true");
    }
    runcmd.push("systemctl daemon-reload");
    if (ctx.needCdnScript && ctx.hasDynamicCdn && ctx.cdnSchedule !== "boot_only") {
      runcmd.push("systemctl enable --now cdn-whitelist.timer");
    }
    if (opts.unattendedUpgrades && opts.autoReboot && opts.rebootSchedule === "days") {
      runcmd.push("systemctl enable --now unattended-reboot.timer");
    }
    runcmd.push("/usr/local/bin/server-init.sh");
    if (ctx.enableAide) {
      runcmd.push("systemctl enable --now aide-check.timer");
    }
    if (ctx.enableServerAudit) {
      runcmd.push("systemctl enable --now server-audit-daily.timer");
      if (ctx.serverAuditWeekly) {
        runcmd.push("systemctl enable --now server-audit-weekly.timer");
      }
    }
    if (ctx.enableRestic) {
      runcmd.push("systemctl enable --now restic-backup.timer");
    }
    if (ctx.hasAnyAlertChannel) {
      runcmd.push("systemctl enable --now server-monitor.timer");
    }

    out.push("", "runcmd:");
    for (const cmd of runcmd) {
      out.push(`  - ${cmd}`);
    }

    return out.join("\n") + "\n";
  }

  function generateApplyScript(opts, selectedModules) {
    const sel = selectedModules || {};
    const useAlerts = Boolean(sel.alerts);
    const useRestic = Boolean(sel.restic);
    const useDbs = Boolean(sel.databases);
    const useAudit = Boolean(sel.serverAudit);
    const useNodeExp = Boolean(sel.nodeExporter);
    const useAide = Boolean(sel.aide);
    const useF2b = Boolean(sel.fail2ban);
    const useAuditd = Boolean(sel.auditd);

    const scopedOpts = {
      ...opts,
      ipv6Dns64: false,
      unattendedUpgrades: false,
      autoReboot: false,
      swapMode: "none",
      enableNftables: false,
      installTailscale: false,
      webServer: "none",
      installVinyl: false,
      enableFail2ban: useF2b,
      enableAuditd: useAuditd,
      enableAide: useAide,
      enableServerAudit: useAudit,
      installPostgres: useDbs && Boolean(opts.installPostgres),
      installMariadb: useDbs && Boolean(opts.installMariadb),
      installClickhouse: useDbs && Boolean(opts.installClickhouse),
      installNodeExporter: useNodeExp,
      enableRestic: useRestic,
      enableAlerts: useAlerts,
      enableBark: false,
    };

    const ctx = normalizeContext(scopedOpts);
    const basePkgs = ["curl", "ca-certificates"];
    if (useF2b) basePkgs.push("fail2ban", "python3-systemd");
    if (useAuditd) basePkgs.push("auditd");
    if (useAide) basePkgs.push("aide", "aide-common");
    if (useAudit) basePkgs.push("python3");
    if (ctx.hasAnyAlertChannel) basePkgs.push("jq");
    if ((ctx.hasAnyAlertChannel && ctx.notifyBark && scopedOpts.barkEncrypt) || ctx.anyDb) {
      basePkgs.push("openssl");
    }
    if (useRestic && !ctx.resticUpstream) basePkgs.push("restic");

    const files = [];
    const sysFiles = buildSystemFiles(scopedOpts, ctx);
    for (const f of sysFiles) {
      if (
        (useF2b && f.path.startsWith("/etc/fail2ban/")) ||
        (useAuditd && f.path.startsWith("/etc/audit/")) ||
        (useAide && (f.path.startsWith("/etc/aide/") || f.path.startsWith("/etc/systemd/system/aide-check.")))
      ) {
        files.push(f);
      }
    }
    files.push(...buildServerAuditFiles(ctx));
    files.push(...buildResticFiles(scopedOpts, ctx));
    files.push(...buildAlertsFiles(scopedOpts, ctx));

    const lines = [
      "#!/bin/bash",
      "set -euo pipefail",
      "export DEBIAN_FRONTEND=noninteractive",
      "",
      'if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then',
      '    echo "Run as root (sudo bash setup-modules.sh)." >&2',
      "    exit 1",
      "fi",
      "",
      "# Standalone modules script for an existing server.",
      "# Does not touch /etc/nftables.conf, OpenSSH, Tailscale, sysctl, or reverse proxies.",
      "",
      'TMP_DIR=""',
      'RESTIC_TMP=""',
      'AUDIT_TMP=""',
      "TEMP_PKGS=()",
      "trap 'rm -rf \"${TMP_DIR:-}\" \"${RESTIC_TMP:-}\" \"${AUDIT_TMP:-}\"' EXIT",
      "",
      "install_temp_pkgs() {",
      "    local missing=()",
      '    for p in "$@"; do',
      '        dpkg -s "$p" >/dev/null 2>&1 || missing+=("$p")',
      "    done",
      '    if [[ "${#missing[@]}" -gt 0 ]]; then',
      '        apt-get install -y --no-install-recommends "${missing[@]}"',
      '        TEMP_PKGS+=("${missing[@]}")',
      "    fi",
      "}",
      "",
      "if [[ -f /etc/os-release ]]; then",
      "    # shellcheck disable=SC1091",
      "    . /etc/os-release",
      '    ID="${ID:-debian}"',
      '    VERSION_CODENAME="${VERSION_CODENAME:-$(lsb_release -cs 2>/dev/null || true)}"',
      "else",
      '    echo "Cannot detect OS. /etc/os-release missing." >&2',
      "    exit 1",
      "fi",
      "",
      "apt-get update",
      `apt-get install -y --no-install-recommends ${basePkgs.join(" ")}`,
    ];

    if (useDbs && ctx.anyDb && ctx.dbBindRequested !== "loopback") {
      lines.push(
        "",
        `# NOTE: dbBind was set to '${ctx.dbBindRequested}'. Allow DB ports (${ctx.dbTcpPorts.join(", ")}) in your existing firewall if needed.`
      );
    }

    for (const f of files) {
      let marker = "__CLOUD_INIT_EOF__";
      while (f.content.includes(marker)) marker += "_X";
      lines.push("", `mkdir -p "$(dirname ${shellSingleQuote(f.path)})"`);
      if (f.path === "/etc/server-alerts.env" || f.path === "/etc/restic-backup.env") {
        lines.push(`[[ -f ${shellSingleQuote(f.path)} ]] && cp -a ${shellSingleQuote(f.path)} "${f.path}.bak.$(date +%s)"`);
      }
      lines.push(
        `cat <<'${marker}' > ${shellSingleQuote(f.path)}`,
        f.content.replace(/\n+$/, ""),
        marker,
        `chmod ${f.permissions} ${shellSingleQuote(f.path)}`
      );
    }

    if (useF2b) {
      lines.push(
        "",
        "if command -v nft >/dev/null 2>&1 && systemctl is-active --quiet nftables 2>/dev/null; then",
        "    if ! grep -q '^banaction' /etc/fail2ban/jail.d/99-sshd.conf 2>/dev/null; then",
        '        echo "banaction = nftables-multiport" >> /etc/fail2ban/jail.d/99-sshd.conf',
        "    fi",
        "fi"
      );
    }

    appendSecurityServicesInit(lines, scopedOpts);
    appendNodeExporterInit(lines, scopedOpts);
    appendDatabasesInit(lines, scopedOpts, ctx);
    appendResticInit(lines, scopedOpts, ctx);
    appendServerAuditInit(lines, ctx);

    const enableUnits = [];
    if (useNodeExp) enableUnits.push("node_exporter");
    if (useAide) enableUnits.push("aide-check.timer");
    if (useAudit) {
      enableUnits.push("server-audit-daily.timer");
      if (ctx.serverAuditWeekly) enableUnits.push("server-audit-weekly.timer");
    }
    if (useRestic) enableUnits.push("restic-backup.timer");
    if (ctx.hasAnyAlertChannel) enableUnits.push("server-monitor.timer");

    lines.push("", "systemctl daemon-reload");
    if (enableUnits.length > 0) {
      lines.push(`systemctl enable --now ${enableUnits.join(" ")}`);
    }
    lines.push(
      "",
      'if [[ "${#TEMP_PKGS[@]}" -gt 0 ]]; then',
      '    apt-get purge -y "${TEMP_PKGS[@]}" >/dev/null 2>&1 || true',
      "fi",
      "apt-get autoremove --purge -y >/dev/null 2>&1 || true",
      "apt-get clean >/dev/null 2>&1 || true",
      'echo "Done."'
    );

    return lines.join("\n") + "\n";
  }

  globalThis.CloudInit = Object.assign(globalThis.CloudInit || {}, { generateCloudInit, generateApplyScript });
  if (typeof module !== "undefined" && module.exports) {
    module.exports = { generateCloudInit, generateApplyScript };
  }
})();
