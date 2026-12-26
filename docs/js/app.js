(() => {
  "use strict";
  if (typeof document === "undefined") return;

  document.documentElement.classList.add("is-init");

  const {
    DEFAULT_CADDY_VERSION,
    DEFAULT_VINYL_VERSION,
    DEFAULT_VINYL_SHA256,
    DEFAULT_RESTIC_VERSION,
    DEFAULT_PG_VERSION,
    DEFAULT_MARIADB_VERSION,
    DEFAULT_CLICKHOUSE_VERSION,
    DEFAULT_CLICKHOUSE_TRACK,
    DEFAULT_SERVER_AUDIT_VERSION,
    randomAlnum,
    isValidBackupPath,
    isValidExcludePattern,
    isValidResticRepo,
    isValidResticPassword,
    sanitizeExtraEnv,
    isValidIpv4Cidr,
    isValidIpv6Cidr,
    isValidAptPackage,
    isValidSshUser,
    isValidTcpPort,
    filterTokens,
    generateCloudInit,
    generateApplyScript,
  } = globalThis.CloudInit;

  const ids = [
    "timezone", "ipv6Dns64", "unattendedUpgrades", "autoReboot", "rebootSchedule", "rebootTime",
    "swapMode", "swapSizeMb", "extraPackages",
    "enableNftables", "allowPublicSsh", "cdnCloudflare", "cdnBunny", "cdnFastly", "cdnCloudfront", "cdnGcore",
    "customV4", "customV6", "port80", "port443", "port443Udp", "customTcpPorts", "syncCdnRealIp",
    "cdnSchedule", "cdnEveryHours", "cdnTime",
    "sshAllowUsers", "enableFail2ban", "enableAuditd", "enableAide",
    "enableServerAudit", "serverAuditWeekly",
    "installTailscale", "tsAuthKey", "tsSsh", "tsDisableForwarding", "tsStrictFirewall",
    "haproxyVersion", "nginxBranch", "installVinyl", "vinylCacheMb",
    "installPostgres", "installMariadb", "installClickhouse",
    "pgVersion", "mariadbVersion", "clickhouseVersion", "dbBind", "dbTls",
    "installNodeExporter", "enableRestic", "resticBackend", "resticRepo", "resticPassword",
    "resticRawEnvToggle", "resticSchedule", "resticTime",
    "resticEveryHours", "resticKeepDaily", "resticKeepWeekly", "resticKeepMonthly",
    "resticKeepYearly", "resticCheck", "resticRestoreTest", "resticUpstream",
    "enableAlerts", "notifyBark", "notifyNtfy", "notifyDiscord", "notifyTelegram",
    "notifyGotify", "notifyPushover", "notifyWebhook",
    "barkEndpoint", "barkKey", "barkEncrypt", "barkEncKey", "barkEncIV",
    "ntfyUrl", "ntfyToken", "discordWebhook", "telegramBotToken", "telegramChatId",
    "gotifyUrl", "gotifyToken", "pushoverToken", "pushoverUser",
    "webhookUrl", "webhookAuthHeader",
    "barkIntervalMin", "barkMaxDisk", "barkMinRam", "barkMaxLoad",
    "barkCheckServices", "barkCheckOom", "barkCheckReboot", "barkCheckSsh",
  ];
  const textEncoder = new TextEncoder();
  const el = (id) => document.getElementById(id);
  const checkedDays = (name) => Array.from(document.querySelectorAll(`input[name="${name}"]:checked`)).map((n) => n.value);
  const prefersReducedMotion = () =>
    typeof window !== "undefined" &&
    typeof window.matchMedia === "function" &&
    window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  const collapseTimers = new WeakMap();

  function setCollapsed(node, collapsed) {
    if (!node) return;
    const isAlreadyCollapsed = node.classList.contains("is-collapsed");
    if (isAlreadyCollapsed === collapsed) {
      node.inert = collapsed;
      node.setAttribute("aria-hidden", String(collapsed));
      return;
    }
    const prevTimer = collapseTimers.get(node);
    if (prevTimer) {
      clearTimeout(prevTimer);
      collapseTimers.delete(node);
    }
    node.inert = collapsed;
    node.setAttribute("aria-hidden", String(collapsed));
    if (collapsed) {
      node.classList.remove("is-settled");
      node.classList.add("is-collapsed");
    } else {
      node.classList.remove("is-collapsed");
      if (prefersReducedMotion() || document.documentElement.classList.contains("is-init")) {
        node.classList.add("is-settled");
        return;
      }
      node.classList.remove("is-settled");
      const onEnd = (e) => {
        if (e.target !== node || e.propertyName !== "grid-template-rows") return;
        node.removeEventListener("transitionend", onEnd);
        if (!node.classList.contains("is-collapsed")) {
          node.classList.add("is-settled");
        }
      };
      node.addEventListener("transitionend", onEnd);
      const t = setTimeout(() => {
        node.removeEventListener("transitionend", onEnd);
        collapseTimers.delete(node);
        if (!node.classList.contains("is-collapsed")) {
          node.classList.add("is-settled");
        }
      }, 280);
      collapseTimers.set(node, t);
    }
  }

  const BACKEND_ENV = {
    s3: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"],
    b2: ["B2_ACCOUNT_ID", "B2_ACCOUNT_KEY"],
    gcs: ["GOOGLE_APPLICATION_CREDENTIALS"],
    azure: ["AZURE_ACCOUNT_NAME", "AZURE_ACCOUNT_KEY"],
    sftp: ["RESTIC_SFTP_ARGS"],
    rest: ["RESTIC_REST_USERNAME", "RESTIC_REST_PASSWORD"],
  };
  const BACKEND_SUGGESTIONS = {
    s3: ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_DEFAULT_REGION", "AWS_ENDPOINT_URL_S3", "AWS_SESSION_TOKEN"],
    b2: ["B2_ACCOUNT_ID", "B2_ACCOUNT_KEY"],
    gcs: ["GOOGLE_APPLICATION_CREDENTIALS"],
    azure: ["AZURE_ACCOUNT_NAME", "AZURE_ACCOUNT_KEY", "AZURE_ENVIRONMENT", "AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"],
    sftp: ["RESTIC_SFTP_ARGS"],
    rest: ["RESTIC_REST_USERNAME", "RESTIC_REST_PASSWORD"],
  };
  const BACKEND_HINT = {
    s3: "AWS S3 or any S3-compatible endpoint; add AWS_DEFAULT_REGION or AWS_ENDPOINT_URL_S3 only when needed.",
    b2: "Backblaze B2 application key ID and application key.",
    gcs: "GOOGLE_APPLICATION_CREDENTIALS is the path to a service-account JSON file on the server.",
    azure: "Azure Blob storage account name and key.",
    sftp: "Restic connects over SSH as root; RESTIC_SFTP_ARGS passes -i /root/.ssh/restic_ed25519 to sftp.",
    rest: "HTTP Basic credentials for a rest-server endpoint.",
  };
  const BACKEND_REPO_PLACEHOLDER = {
    s3: "s3:s3.amazonaws.com/my-bucket/server",
    b2: "b2:my-bucket:server",
    gcs: "gcs:my-bucket:/server",
    azure: "azure:my-container:/server",
    sftp: "sftp:user@host:/srv/restic-repo",
    rest: "rest:https://user:pass@host:8000/my-repo",
  };
  const BACKEND_RAW_PLACEHOLDER = {
    s3: "AWS_ENDPOINT_URL_S3=https://s3.example.com",
    sftp: "RESTIC_SFTP_ARGS=-o StrictHostKeyChecking=accept-new",
  };
  const EXPLICIT_SECRET_KEYS = new Set([
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "B2_ACCOUNT_KEY",
    "AZURE_ACCOUNT_KEY",
    "AZURE_CLIENT_SECRET",
    "RESTIC_REST_PASSWORD",
  ]);
  const DEFAULT_SOURCES = ["/etc", "/root", "/home"];
  const DEFAULT_EXCLUDES = ["/var/cache", "/tmp", "/root/.cache"];
  const envValuesByBackend = {};
  let renderedBackend = "";
  let syncingEnv = false;

  function isSecretEnvKey(key) {
    const k = String(key || "").trim().toUpperCase();
    if (!k) return false;
    if (EXPLICIT_SECRET_KEYS.has(k)) return true;
    if (k === "GOOGLE_APPLICATION_CREDENTIALS" || /(?:_ID|_NAME)$/.test(k)) return false;
    return /(SECRET|KEY|TOKEN|PASS)/.test(k);
  }

  function makeEyeSvg(cls) {
    const ns = "http://www.w3.org/2000/svg";
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("class", cls);
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("fill", "none");
    svg.setAttribute("stroke", "currentColor");
    svg.setAttribute("stroke-width", "1.8");
    svg.setAttribute("stroke-linecap", "round");
    svg.setAttribute("stroke-linejoin", "round");
    svg.setAttribute("aria-hidden", "true");
    if (cls === "icon-eye") {
      const p = document.createElementNS(ns, "path");
      p.setAttribute("d", "M2 12s3.6-6.5 10-6.5S22 12 22 12s-3.6 6.5-10 6.5S2 12 2 12Z");
      const c = document.createElementNS(ns, "circle");
      c.setAttribute("cx", "12");
      c.setAttribute("cy", "12");
      c.setAttribute("r", "2.8");
      svg.appendChild(p);
      svg.appendChild(c);
    } else {
      for (const d of [
        "M3 3l18 18",
        "M10.6 5.6A10.6 10.6 0 0 1 12 5.5c6.4 0 10 6.5 10 6.5a17.4 17.4 0 0 1-3.2 4",
        "M6.3 6.8A17.4 17.4 0 0 0 2 12s3.6 6.5 10 6.5a10.6 10.6 0 0 0 3.6-.6",
      ]) {
        const p = document.createElementNS(ns, "path");
        p.setAttribute("d", d);
        svg.appendChild(p);
      }
    }
    return svg;
  }

  function makeSecretToggleBtn(ariaLabel) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn icon-btn";
    btn.dataset.action = "toggle-secret";
    btn.setAttribute("aria-pressed", "false");
    btn.setAttribute("aria-label", ariaLabel);
    btn.appendChild(makeEyeSvg("icon-eye"));
    btn.appendChild(makeEyeSvg("icon-eye-off"));
    return btn;
  }

  function makeInput(cls, value, placeholder, ariaLabel, autocompleteOff, type = "text") {
    const input = document.createElement("input");
    input.type = type;
    input.className = cls;
    input.value = value;
    input.placeholder = placeholder;
    input.setAttribute("aria-label", ariaLabel);
    input.spellcheck = false;
    if (autocompleteOff) input.autocomplete = type === "password" ? "new-password" : "off";
    return input;
  }

  function makeRemoveButton(label) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "btn row-btn";
    btn.dataset.action = "remove";
    btn.setAttribute("aria-label", label);
    btn.textContent = "×";
    return btn;
  }

  function renderEnvRows(items, backend, animateLast = false) {
    const suggestions = el("resticEnvSuggestions");
    suggestions.innerHTML = "";
    for (const key of BACKEND_SUGGESTIONS[backend] || BACKEND_SUGGESTIONS.s3) {
      const opt = document.createElement("option");
      opt.value = key;
      suggestions.appendChild(opt);
    }
    const container = el("resticEnvRows");
    container.innerHTML = "";
    items.forEach((item, idx) => {
      const row = document.createElement("div");
      row.className = animateLast && idx === items.length - 1 ? "env-row is-entering" : "env-row";
      const keyInput = makeInput("mono env-key", item.key, "ENV_NAME", "Environment variable name", true);
      keyInput.setAttribute("list", "resticEnvSuggestions");
      const secret = isSecretEnvKey(item.key);
      const valWrap = document.createElement("div");
      valWrap.className = "env-val-wrap";
      const valInput = makeInput("mono env-val", item.val, "Value", "Environment variable value", true, secret ? "password" : "text");
      valWrap.appendChild(valInput);
      if (secret) {
        valWrap.appendChild(makeSecretToggleBtn("Reveal variable value"));
      }
      row.appendChild(keyInput);
      row.appendChild(valWrap);
      row.appendChild(makeRemoveButton("Remove environment variable"));
      container.appendChild(row);
    });
  }

  function renderListRows(containerId, values, placeholder, ariaLabel, animateLast = false) {
    const container = el(containerId);
    container.innerHTML = "";
    values.forEach((val, idx) => {
      const row = document.createElement("div");
      row.className = animateLast && idx === values.length - 1 ? "path-row is-entering" : "path-row";
      row.appendChild(makeInput("mono", val, placeholder, ariaLabel, true));
      row.appendChild(makeRemoveButton("Remove " + ariaLabel.toLowerCase()));
      container.appendChild(row);
    });
  }

  function collectEnvRows() {
    return Array.from(document.querySelectorAll("#resticEnvRows .env-row")).map((row) => ({
      key: row.querySelector(".env-key").value.trim(),
      val: row.querySelector(".env-val").value,
    }));
  }

  function collectListValues(containerId, keepEmpty = false) {
    const vals = Array.from(document.querySelectorAll(`#${containerId} .path-row input`))
      .map((n) => n.value.trim());
    return keepEmpty ? vals : vals.filter(Boolean);
  }

  function saveEnvRows() {
    if (renderedBackend) envValuesByBackend[renderedBackend] = collectEnvRows();
  }

  function serializeEnvRows() {
    return collectEnvRows()
      .filter((r) => r.key && r.val !== "")
      .map((r) => `${r.key}=${r.val}`)
      .join("\n");
  }

  function syncRowsToRaw() {
    if (!el("resticRawEnvToggle").checked) return;
    syncingEnv = true;
    el("resticRawEnv").value = serializeEnvRows();
    syncingEnv = false;
  }

  function syncRawToRows() {
    if (!el("resticRawEnvToggle").checked || syncingEnv) return;
    const backend = el("resticBackend").value;
    envValuesByBackend[backend] = sanitizeExtraEnv(el("resticRawEnv").value).valid.map((e) => ({ key: e.key, val: e.val }));
    syncingEnv = true;
    renderEnvRows(envValuesByBackend[backend], backend);
    syncingEnv = false;
  }

  function syncEnvRowsFor(backend) {
    if (renderedBackend === backend) return;
    if (renderedBackend) envValuesByBackend[renderedBackend] = collectEnvRows();
    const defaults = BACKEND_ENV[backend] || BACKEND_ENV.s3;
    const saved = envValuesByBackend[backend] || defaults.map((key) => ({ key, val: "" }));
    renderEnvRows(saved, backend);
    renderedBackend = backend;
    el("resticBackendHint").textContent = BACKEND_HINT[backend] || "";
    el("resticRepo").placeholder = BACKEND_REPO_PLACEHOLDER[backend] || BACKEND_REPO_PLACEHOLDER.s3;
    el("resticRawEnv").placeholder = BACKEND_RAW_PLACEHOLDER[backend] || "KEY=VALUE";
  }

  function collectResticEnvLines() {
    if (el("resticRawEnvToggle").checked) {
      return String(el("resticRawEnv").value || "").replace(/\r\n/g, "\n");
    }
    return serializeEnvRows();
  }

  function syncQuickPathChips() {
    const active = new Set(collectListValues("resticSourceRows"));
    for (const chip of document.querySelectorAll("#resticQuickPaths .chip")) {
      const p = chip.dataset.path;
      chip.setAttribute("aria-pressed", String(active.has(p)));
    }
  }

  function selectedWebServer() {
    const checked = document.querySelector('input[name="webServer"]:checked');
    return checked ? checked.value : "haproxy";
  }

  function selectedClickhouseTrack() {
    const sel = el("clickhouseVersion");
    const opt = sel.options[sel.selectedIndex];
    return opt && opt.dataset.track === "stable" ? "stable" : DEFAULT_CLICKHOUSE_TRACK;
  }

  function populateTimezones() {
    const tzSelect = el("timezone");
    let zones = ["UTC"];
    try {
      if (typeof Intl !== "undefined" && typeof Intl.supportedValuesOf === "function") {
        zones = Intl.supportedValuesOf("timeZone");
      }
    } catch {
      zones = [
        "UTC", "Europe/Amsterdam", "Europe/Berlin", "Europe/Helsinki", "Europe/London",
        "Europe/Paris", "America/New_York", "America/Chicago", "America/Los_Angeles",
        "Asia/Tokyo", "Asia/Singapore", "Australia/Sydney",
      ];
    }
    const sorted = ["UTC", ...zones.filter((z) => z !== "UTC").sort()];
    for (const z of sorted) {
      const opt = document.createElement("option");
      opt.value = z;
      opt.textContent = z;
      tzSelect.appendChild(opt);
    }
    tzSelect.value = "UTC";
  }

  function regenKeys() {
    el("barkEncKey").value = randomAlnum(32);
    el("barkEncIV").value = randomAlnum(16);
  }

  let defaultHaproxyVersion = "3.4";
  let defaultNginxBranch = "mainline";
  let defaultPgVersion = DEFAULT_PG_VERSION;
  let defaultMariadbVersion = DEFAULT_MARIADB_VERSION;
  let defaultClickhouseVersion = DEFAULT_CLICKHOUSE_VERSION;
  let caddyFallbackVersion = DEFAULT_CADDY_VERSION;
  let vinylFallbackVersion = DEFAULT_VINYL_VERSION;
  let vinylFallbackSha256 = DEFAULT_VINYL_SHA256;
  let resticFallbackVersion = DEFAULT_RESTIC_VERSION;
  let serverAuditFallbackVersion = DEFAULT_SERVER_AUDIT_VERSION;
  let outputMode = "cloud-init";
  const applyModules = new Set();
  const MODULE_FORM_MAP = [
    ["alerts", () => el("enableAlerts").checked],
    ["restic", () => el("enableRestic").checked],
    ["databases", () => el("installPostgres").checked || el("installMariadb").checked || el("installClickhouse").checked],
    ["serverAudit", () => el("enableServerAudit").checked],
    ["nodeExporter", () => el("installNodeExporter").checked],
    ["aide", () => el("enableAide").checked],
    ["fail2ban", () => el("enableFail2ban").checked],
    ["auditd", () => el("enableAuditd").checked],
  ];

  function getSelectedModulesObj() {
    const obj = {};
    for (const [k] of MODULE_FORM_MAP) obj[k] = applyModules.has(k);
    return obj;
  }

  function syncApplyModeUI(opts) {
    const isScript = outputMode === "script";
    el("modeCloudInit").setAttribute("aria-pressed", String(!isScript));
    el("modeExisting").setAttribute("aria-pressed", String(isScript));
    setCollapsed(el("applyModulesBar"), !isScript);
    for (const chip of document.querySelectorAll("#applyModuleChips .chip")) {
      chip.setAttribute("aria-pressed", String(applyModules.has(chip.dataset.module)));
    }
    const warns = [];
    if (isScript) {
      if (applyModules.size === 0) {
        warns.push("Select at least one module.");
      }
      if (applyModules.has("databases") && !opts.installPostgres && !opts.installMariadb && !opts.installClickhouse) {
        warns.push("Check PostgreSQL, MariaDB, or ClickHouse in the Databases card.");
      }
      if (
        applyModules.has("alerts") &&
        !opts.notifyBark && !opts.notifyNtfy && !opts.notifyDiscord &&
        !opts.notifyTelegram && !opts.notifyGotify && !opts.notifyPushover && !opts.notifyWebhook
      ) {
        warns.push("Enable at least one channel in the Alerts card.");
      }
    }
    el("applyModulesWarn").textContent = warns.join(" ");
  }

  function readOpts() {
    const o = {};
    for (const id of ids) {
      const node = el(id);
      o[id] = node.type === "checkbox" ? node.checked : node.value;
    }
    o.webServer = selectedWebServer();
    o.clickhouseTrack = selectedClickhouseTrack();
    o.rebootDays = checkedDays("rebootDay");
    o.cdnDays = checkedDays("cdnDay");
    o.resticDays = checkedDays("resticDay");
    o.caddyFallbackVersion = caddyFallbackVersion;
    o.vinylFallbackVersion = vinylFallbackVersion;
    o.vinylFallbackSha256 = vinylFallbackSha256;
    o.resticFallbackVersion = resticFallbackVersion;
    o.serverAuditFallbackVersion = serverAuditFallbackVersion;
    o.resticSources = collectListValues("resticSourceRows").join(" ");
    o.resticExclude = collectListValues("resticExcludeRows").join(" ");
    o.resticExtraEnv = collectResticEnvLines();
    return o;
  }

  function updateBarkEncValidation() {
    const kBytes = textEncoder.encode(el("barkEncKey").value).length;
    const iBytes = textEncoder.encode(el("barkEncIV").value).length;
    const note = el("barkEncValidation");
    if (kBytes === 32 && iBytes === 16) {
      note.textContent = "Valid key and IV (32 B / 16 B).";
    } else {
      const errs = [];
      if (kBytes !== 32) errs.push(`Key must be 32 bytes (got ${kBytes})`);
      if (iBytes !== 16) errs.push(`IV must be 16 bytes (got ${iBytes})`);
      note.textContent = errs.join("; ") + ". Unencrypted until fixed.";
    }
  }

  function updateTokenWarning(elId, tokensResult) {
    el(elId).textContent =
      tokensResult.invalid.length > 0
        ? `Skipped invalid: ${tokensResult.invalid.join(", ")}`
        : "";
  }

  function syncVisibility() {
    const nftOn = el("enableNftables").checked;
    const tsOn = el("installTailscale").checked;
    const pubSsh = el("allowPublicSsh").checked;
    const f2bOn = el("enableFail2ban").checked;
    const cfOn = el("cdnCloudflare").checked;
    const bunnyOn = el("cdnBunny").checked;
    const fastlyOn = el("cdnFastly").checked;
    const cfAwsOn = el("cdnCloudfront").checked;
    const gcoreOn = el("cdnGcore").checked;
    const anyDynamicCdn = cfOn || bunnyOn || fastlyOn || cfAwsOn || gcoreOn;
    const cTcp = filterTokens(el("customTcpPorts").value, isValidTcpPort, (s) => String(parseInt(s, 10)));
    const hasPorts = el("port80").checked || el("port443").checked || el("port443Udp").checked || cTcp.valid.length > 0;
    const cV4 = filterTokens(el("customV4").value, isValidIpv4Cidr);
    const cV6 = filterTokens(el("customV6").value, isValidIpv6Cidr);
    const anyWhitelist = anyDynamicCdn || cV4.valid.length > 0 || cV6.valid.length > 0;
    const webSrv = selectedWebServer();
    const showRealIp = webSrv !== "none" && anyWhitelist;
    const showCdnSchedule = anyDynamicCdn && (hasPorts || (showRealIp && el("syncCdnRealIp").checked));

    setCollapsed(el("rebootOpts"), !el("unattendedUpgrades").checked);
    setCollapsed(el("rebootScheduleOpts"), !el("autoReboot").checked);
    setCollapsed(el("rebootDaysOpts"), el("rebootSchedule").value !== "days");
    setCollapsed(el("swapSizeOpts"), el("swapMode").value !== "swapfile");
    setCollapsed(el("nftOpts"), !nftOn);
    setCollapsed(el("cdnRealIpRow"), !showRealIp);
    setCollapsed(el("cdnScheduleOpts"), !showCdnSchedule);
    const cs = el("cdnSchedule").value;
    el("cdnEveryHoursOpts").classList.toggle("hidden", cs !== "every_n_hours");
    setCollapsed(el("cdnDaysOpts"), cs !== "weekly");
    el("cdnTimeOpts").classList.toggle("hidden", cs !== "daily" && cs !== "weekly");
    setCollapsed(el("tsOpts"), !tsOn);
    setCollapsed(el("haproxyOpts"), webSrv !== "haproxy");
    setCollapsed(el("nginxOpts"), webSrv !== "nginx");
    setCollapsed(el("caddyOpts"), webSrv !== "caddy");
    setCollapsed(el("vinylOpts"), !el("installVinyl").checked);

    const pgOn = el("installPostgres").checked;
    const mariaOn = el("installMariadb").checked;
    const chOn = el("installClickhouse").checked;
    const anyDb = pgOn || mariaOn || chOn;
    setCollapsed(el("dbOpts"), !anyDb);
    setCollapsed(el("pgVersionRow"), !pgOn);
    setCollapsed(el("mariadbVersionRow"), !mariaOn);
    setCollapsed(el("clickhouseVersionRow"), !chOn);

    const bindSelect = el("dbBind");
    const tailnetOpt = bindSelect.querySelector('option[value="tailnet"]');
    const customOpt = bindSelect.querySelector('option[value="custom"]');
    const customCidrs = cV4.valid.length > 0 || cV6.valid.length > 0;
    const tailnetSupported = tsOn;
    const customSupported = nftOn && customCidrs;
    tailnetOpt.hidden = !tailnetSupported;
    tailnetOpt.disabled = !tailnetSupported;
    customOpt.hidden = !customSupported;
    customOpt.disabled = !customSupported;
    if ((bindSelect.value === "tailnet" && !tailnetSupported) || (bindSelect.value === "custom" && !customSupported)) {
      bindSelect.value = "loopback";
    }

    const dbWarnings = [];
    if (anyDb && bindSelect.value === "tailnet" && !el("tsStrictFirewall").checked) {
      dbWarnings.push("Tailscale strict firewall is off; database ports are not filtered on tailscale0.");
    }
    el("dbBindWarn").textContent = dbWarnings.join(" ");
    el("dbTlsWarn").textContent =
      anyDb && bindSelect.value !== "loopback" && !el("dbTls").checked
        ? "Database TLS is disabled on a non-loopback bind. Traffic and credentials will travel unencrypted."
        : "";

    const rOn = el("enableRestic").checked;
    const rSched = el("resticSchedule").value;
    setCollapsed(el("resticOpts"), !rOn);
    el("resticTimeOpts").classList.toggle("hidden", rSched !== "daily" && rSched !== "weekly");
    el("resticEveryHoursOpts").classList.toggle("hidden", rSched !== "every_n_hours");
    setCollapsed(el("resticDaysOpts"), rSched !== "weekly");
    const rRepo = el("resticRepo").value.trim();
    const rPass = el("resticPassword").value;
    const rRepoDirty = el("resticRepo").dataset.dirty === "1";
    const rPassDirty = el("resticPassword").dataset.dirty === "1";
    el("resticRepoWarn").textContent =
      rOn && rRepoDirty && rRepo && !isValidResticRepo(rRepo)
        ? "Enter a valid repository URL (for example s3:s3.amazonaws.com/bucket/server)."
        : "";
    el("resticPasswordWarn").textContent =
      rOn && rPassDirty && rPass && !isValidResticPassword(rPass)
        ? "Password contains invalid control characters or exceeds 256 characters."
        : "";
    const extraEnv = sanitizeExtraEnv(collectResticEnvLines());
    el("resticExtraEnvWarn").textContent =
      extraEnv.invalid.length > 0 ? `Skipped invalid lines: ${extraEnv.invalid.join(", ")}` : "";
    updateTokenWarning("resticSourcesWarn", filterTokens(collectListValues("resticSourceRows").join(" "), isValidBackupPath));
    updateTokenWarning("resticExcludeWarn", filterTokens(collectListValues("resticExcludeRows").join(" "), isValidExcludePattern));
    el("resticDaysWarn").textContent =
      rOn && rSched === "weekly" && checkedDays("resticDay").length === 0
        ? "No day selected. Defaults to Sun."
        : "";
    el("resticWarn").textContent =
      rOn && (rRepoDirty || rPassDirty) && ((rRepo && !isValidResticRepo(rRepo)) || (rPass && !isValidResticPassword(rPass)))
        ? "Fix the invalid repository URL or password before deploying."
        : "";
    el("resticDbBadge").classList.toggle("hidden", !anyDb);
    syncQuickPathChips();

    setCollapsed(el("serverAuditOpts"), !el("enableServerAudit").checked);
    const alertsOn = el("enableAlerts").checked;
    const anyChannel =
      el("notifyBark").checked ||
      el("notifyNtfy").checked ||
      el("notifyDiscord").checked ||
      el("notifyTelegram").checked ||
      el("notifyGotify").checked ||
      el("notifyPushover").checked ||
      el("notifyWebhook").checked;
    setCollapsed(el("alertsOpts"), !alertsOn);
    setCollapsed(el("barkChannelOpts"), !el("notifyBark").checked);
    setCollapsed(el("ntfyChannelOpts"), !el("notifyNtfy").checked);
    setCollapsed(el("discordChannelOpts"), !el("notifyDiscord").checked);
    setCollapsed(el("telegramChannelOpts"), !el("notifyTelegram").checked);
    setCollapsed(el("gotifyChannelOpts"), !el("notifyGotify").checked);
    setCollapsed(el("pushoverChannelOpts"), !el("notifyPushover").checked);
    setCollapsed(el("webhookChannelOpts"), !el("notifyWebhook").checked);
    setCollapsed(el("barkEncOpts"), !el("barkEncrypt").checked);
    el("alertsChannelWarn").textContent =
      alertsOn && !anyChannel ? "Select at least one notification channel." : "";

    el("sshLockoutWarn").textContent =
      nftOn && !tsOn && !pubSsh
        ? "Tailscale and public SSH are both off. Port 22 will be blocked."
        : "";
    el("sshFail2banHint").textContent =
      pubSsh && !tsOn && !f2bOn
        ? "Consider enabling fail2ban when exposing SSH without Tailscale."
        : "";
    el("portsWarn").textContent =
      nftOn && !hasPorts && anyWhitelist
        ? "All public ports are off. CDN firewall rules are skipped."
        : "";
    updateTokenWarning("extraPackagesWarn", filterTokens(el("extraPackages").value, isValidAptPackage, (s) => s.toLowerCase()));
    updateTokenWarning("customV4Warn", cV4);
    updateTokenWarning("customV6Warn", cV6);
    updateTokenWarning("customTcpPortsWarn", cTcp);
    updateTokenWarning("sshAllowUsersWarn", filterTokens(el("sshAllowUsers").value, isValidSshUser));
    el("rebootDaysWarn").textContent =
      el("rebootSchedule").value === "days" && checkedDays("rebootDay").length === 0
        ? "No day selected. Defaults to Sun."
        : "";
    el("cdnDaysWarn").textContent =
      showCdnSchedule && cs === "weekly" && checkedDays("cdnDay").length === 0
        ? "No day selected. Defaults to Sun."
        : "";
  }

  let statusTimer = null;

  function setStatus(msg) {
    el("status").textContent = msg;
    if (statusTimer !== null) clearTimeout(statusTimer);
    statusTimer = setTimeout(() => {
      el("status").textContent = "";
      statusTimer = null;
    }, 2000);
  }

  function render() {
    syncEnvRowsFor(el("resticBackend").value);
    if (!syncingEnv) syncRowsToRaw();
    syncVisibility();
    const tz = el("timezone").value || "UTC";
    el("rebootTzLabel").textContent = tz;
    el("cdnTzLabel").textContent = tz;
    el("resticTzLabel").textContent = tz;
    if (el("enableAlerts").checked && el("notifyBark").checked && el("barkEncrypt").checked) {
      updateBarkEncValidation();
    }
    const opts = readOpts();
    syncApplyModeUI(opts);
    const out = el("output");
    const prevTop = out.scrollTop;
    const prevLeft = out.scrollLeft;
    const content = outputMode === "script"
      ? generateApplyScript(opts, getSelectedModulesObj())
      : generateCloudInit(opts);
    out.value = content;
    out.scrollTop = prevTop;
    out.scrollLeft = prevLeft;
    const lineCount = content ? content.split("\n").length : 0;
    const kb = (textEncoder.encode(content).length / 1024).toFixed(1);
    el("outputMeta").textContent = `${lineCount} lines, ${kb} KB`;
  }

  async function copyText(text, label) {
    try {
      await navigator.clipboard.writeText(text);
      setStatus(`Copied ${label}.`);
      return;
    } catch {
      // Fallback for file:// or restricted clipboard contexts.
    }
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-9999px";
    ta.style.left = "-9999px";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    setStatus(ok ? `Copied ${label}.` : "Copy failed; select manually.");
  }

  function populateSelectFromVersions(selectId, entries, keyField, fallbackValue, options = {}) {
    if (!Array.isArray(entries) || entries.length === 0) return fallbackValue;
    const sel = el(selectId);
    const prev = sel.value;
    const valid = entries.filter((item) => item && typeof item[keyField] === "string" && options.pattern.test(item[keyField]));
    if (valid.length === 0) return fallbackValue;
    sel.innerHTML = "";
    const def = valid.find((item) => item.default) || valid[0];
    const nextDefault = def[keyField];
    for (const item of valid) {
      const opt = document.createElement("option");
      opt.value = item[keyField];
      opt.textContent = typeof item.label === "string" && item.label ? item.label : item[keyField];
      if (options.trackAttr && item.track) opt.dataset.track = item.track;
      opt.defaultSelected = item[keyField] === nextDefault;
      sel.appendChild(opt);
    }
    if (options.includeDistro) {
      const distOpt = document.createElement("option");
      distOpt.value = "distro";
      distOpt.textContent = "Distro default (OS repo)";
      sel.appendChild(distOpt);
    }
    const hasPrev = prev === "distro" && options.includeDistro
      ? true
      : valid.some((item) => item[keyField] === prev);
    sel.value = hasPrev ? prev : nextDefault;
    return nextDefault;
  }

  async function loadVersions() {
    try {
      const res = await fetch("./versions.json", { cache: "no-store" });
      if (!res.ok) return;
      const data = await res.json();
      defaultHaproxyVersion = populateSelectFromVersions("haproxyVersion", data.haproxy, "branch", defaultHaproxyVersion, {
        pattern: /^\d+\.\d+$/,
      });
      defaultNginxBranch = populateSelectFromVersions("nginxBranch", data.nginx, "branch", defaultNginxBranch, {
        pattern: /^(mainline|stable)$/,
      });
      defaultPgVersion = populateSelectFromVersions("pgVersion", data.postgresql, "major", defaultPgVersion, {
        pattern: /^\d+$/,
        includeDistro: true,
      });
      defaultMariadbVersion = populateSelectFromVersions("mariadbVersion", data.mariadb, "branch", defaultMariadbVersion, {
        pattern: /^\d+\.\d+$/,
        includeDistro: true,
      });
      defaultClickhouseVersion = populateSelectFromVersions("clickhouseVersion", data.clickhouse, "branch", defaultClickhouseVersion, {
        pattern: /^\d+\.\d+$/,
        trackAttr: true,
      });
      if (data.caddy && typeof data.caddy.latest === "string" && /^\d+\.\d+\.\d+$/.test(data.caddy.latest)) {
        caddyFallbackVersion = data.caddy.latest;
        el("caddyVerLabel").textContent = caddyFallbackVersion;
      }
      if (data.vinyl && typeof data.vinyl.latest === "string" && /^\d+\.\d+\.\d+$/.test(data.vinyl.latest)) {
        vinylFallbackVersion = data.vinyl.latest;
        el("vinylVerLabel").textContent = vinylFallbackVersion;
      }
      if (data.vinyl && typeof data.vinyl.sha256 === "string" && /^[0-9a-fA-F]{64}$/.test(data.vinyl.sha256)) {
        vinylFallbackSha256 = data.vinyl.sha256.toLowerCase();
      }
      if (data.restic && typeof data.restic.latest === "string" && /^\d+\.\d+\.\d+$/.test(data.restic.latest)) {
        resticFallbackVersion = data.restic.latest;
        el("resticVerLabel").textContent = resticFallbackVersion;
      }
      if (data.serverAudit && typeof data.serverAudit.latest === "string" && /^\d+\.\d+\.\d+$/.test(data.serverAudit.latest)) {
        serverAuditFallbackVersion = data.serverAudit.latest;
      }
      render();
    } catch {
      // Offline / file:// uses static fallback options embedded in index.html.
    }
  }

  populateTimezones();
  regenKeys();
  renderListRows("resticSourceRows", DEFAULT_SOURCES, "/path", "Backup path");
  renderListRows("resticExcludeRows", DEFAULT_EXCLUDES, "/path/to/exclude", "Exclude pattern");
  el("installTailscale").addEventListener("change", () => {
    if (!el("installTailscale").checked) {
      el("allowPublicSsh").checked = true;
    }
  });

  function updateEnvRowSecretType(row) {
    const keyInput = row.querySelector(".env-key");
    const valWrap = row.querySelector(".env-val-wrap");
    const valInput = row.querySelector(".env-val");
    if (!keyInput || !valWrap || !valInput) return;
    const shouldBeSecret = isSecretEnvKey(keyInput.value);
    const existingBtn = valWrap.querySelector('button[data-action="toggle-secret"]');
    if (shouldBeSecret && !existingBtn) {
      valInput.type = "password";
      valInput.autocomplete = "new-password";
      valWrap.appendChild(makeSecretToggleBtn("Reveal variable value"));
    } else if (!shouldBeSecret && existingBtn) {
      valInput.type = "text";
      valInput.autocomplete = "off";
      existingBtn.remove();
    }
  }

  function onCfgInput(e) {
    if (e.target && e.target.id === "resticRawEnv") {
      syncRawToRows();
    } else if (e.target && e.target.classList.contains("env-key")) {
      const row = e.target.closest(".env-row");
      if (row) updateEnvRowSecretType(row);
    }
    render();
  }
  el("cfg").addEventListener("input", onCfgInput);
  el("cfg").addEventListener("change", render);
  el("cfg").addEventListener("click", (e) => {
    const chip = e.target.closest("#resticQuickPaths .chip");
    if (chip) {
      const targetPath = chip.dataset.path;
      const current = collectListValues("resticSourceRows");
      const exists = current.includes(targetPath);
      const next = exists ? current.filter((p) => p !== targetPath) : [...current, targetPath];
      renderListRows("resticSourceRows", next.length > 0 ? next : [""], "/path", "Backup path", !exists);
      render();
      return;
    }
    const btn = e.target.closest("button[data-action]");
    if (!btn) return;
    if (btn.dataset.action === "toggle-secret") {
      const targetId = btn.dataset.target;
      const input = targetId
        ? el(targetId)
        : (btn.closest(".env-val-wrap") ? btn.closest(".env-val-wrap").querySelector(".env-val") : null);
      if (!input) return;
      const revealed = input.type === "password";
      input.type = revealed ? "text" : "password";
      btn.setAttribute("aria-pressed", String(revealed));
      btn.setAttribute("aria-label", revealed ? "Hide value" : "Reveal value");
      return;
    }
    const row = btn.closest(".env-row, .path-row");
    if (btn.dataset.action === "remove" && row) {
      row.remove();
      if (row.classList.contains("env-row")) saveEnvRows();
      render();
      return;
    }
    if (btn.dataset.action !== "add") return;
    const target = btn.dataset.target;
    if (target === "env") {
      saveEnvRows();
      const items = [...collectEnvRows(), { key: "", val: "" }];
      envValuesByBackend[el("resticBackend").value] = items;
      renderEnvRows(items, el("resticBackend").value, true);
      const newRow = el("resticEnvRows").querySelector(".env-row:last-child");
      if (newRow) newRow.querySelector(".env-key").focus();
    } else if (target === "source" || target === "exclude") {
      const containerId = target === "source" ? "resticSourceRows" : "resticExcludeRows";
      const placeholder = target === "source" ? "/path" : "/path/to/exclude";
      const label = target === "source" ? "Backup path" : "Exclude pattern";
      renderListRows(containerId, [...collectListValues(containerId, true), ""], placeholder, label, true);
      const newRow = el(containerId).querySelector(".path-row:last-child");
      if (newRow) newRow.querySelector("input").focus();
    }
    render();
  });

  el("resticRawEnvToggle").addEventListener("change", () => {
    const on = el("resticRawEnvToggle").checked;
    setCollapsed(el("resticRawEnvWrap"), !on);
    if (on) {
      syncRowsToRaw();
    } else {
      envValuesByBackend[el("resticBackend").value] = collectEnvRows();
      el("resticRawEnv").value = "";
    }
    render();
  });
  el("regenEnc").addEventListener("click", () => {
    regenKeys();
    render();
    setStatus("Generated new key & IV.");
  });
  el("regenResticPass").addEventListener("click", () => {
    el("resticPassword").value = randomAlnum(32);
    el("resticPassword").dataset.dirty = "1";
    render();
    setStatus("Generated restic repository password.");
  });
  el("toggleResticPass").addEventListener("click", () => {
    const input = el("resticPassword");
    const revealed = input.type === "password";
    input.type = revealed ? "text" : "password";
    el("toggleResticPass").setAttribute("aria-pressed", String(revealed));
    el("toggleResticPass").setAttribute("aria-label", revealed ? "Hide repository password" : "Reveal repository password");
  });
  el("copyResticPass").addEventListener("click", () => {
    const pass = el("resticPassword").value;
    if (!pass) {
      setStatus("Enter or generate a repository password first.");
      return;
    }
    copyText(pass, "restic repository password");
  });
  for (const id of ["resticRepo", "resticPassword"]) {
    el(id).addEventListener("input", () => {
      el(id).dataset.dirty = "1";
    });
  }
  el("copyEncKey").addEventListener("click", () => copyText(el("barkEncKey").value, "AES key"));
  el("copyEncIV").addEventListener("click", () => copyText(el("barkEncIV").value, "IV"));
  el("toggleWrap").addEventListener("click", () => {
    const out = el("output");
    const wrapped = out.classList.toggle("is-wrapped");
    out.setAttribute("wrap", wrapped ? "soft" : "off");
    el("toggleWrap").setAttribute("aria-pressed", String(wrapped));
  });
  el("modeCloudInit").addEventListener("click", () => {
    outputMode = "cloud-init";
    render();
  });
  el("modeExisting").addEventListener("click", () => {
    if (outputMode !== "script") {
      applyModules.clear();
      for (const [key, isOn] of MODULE_FORM_MAP) {
        if (isOn()) applyModules.add(key);
      }
      if (applyModules.size === 0) applyModules.add("alerts");
      outputMode = "script";
    }
    render();
  });
  el("applyModuleChips").addEventListener("click", (e) => {
    const chip = e.target.closest(".chip[data-module]");
    if (!chip) return;
    const mod = chip.dataset.module;
    if (applyModules.has(mod)) applyModules.delete(mod);
    else applyModules.add(mod);
    render();
  });
  el("copyYaml").addEventListener("click", () =>
    copyText(el("output").value, outputMode === "script" ? "setup-modules.sh" : "cloud-init.yaml")
  );
  el("downloadYaml").addEventListener("click", () => {
    const isScript = outputMode === "script";
    const blob = new Blob([el("output").value], {
      type: isScript ? "text/x-shellscript;charset=utf-8" : "text/yaml;charset=utf-8",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = isScript ? "setup-modules.sh" : "cloud-init.yaml";
    a.click();
    URL.revokeObjectURL(url);
  });
  el("resetDefaults").addEventListener("click", () => {
    el("cfg").reset();
    const defaultWeb = document.querySelector('input[name="webServer"][value="haproxy"]');
    if (defaultWeb) defaultWeb.checked = true;
    el("timezone").value = "UTC";
    el("haproxyVersion").value = defaultHaproxyVersion;
    el("nginxBranch").value = defaultNginxBranch;
    el("pgVersion").value = defaultPgVersion;
    el("mariadbVersion").value = defaultMariadbVersion;
    el("clickhouseVersion").value = defaultClickhouseVersion;
    el("swapMode").value = "zram";
    delete el("resticRepo").dataset.dirty;
    delete el("resticPassword").dataset.dirty;
    for (const key of Object.keys(envValuesByBackend)) delete envValuesByBackend[key];
    renderedBackend = "";
    el("resticRawEnvToggle").checked = false;
    setCollapsed(el("resticRawEnvWrap"), true);
    el("resticRawEnv").value = "";
    el("toggleResticPass").setAttribute("aria-pressed", "false");
    el("toggleResticPass").setAttribute("aria-label", "Reveal repository password");
    el("resticPassword").type = "password";
    for (const secretId of ["ntfyToken", "discordWebhook", "telegramBotToken", "gotifyToken", "pushoverToken", "pushoverUser", "webhookAuthHeader"]) {
      el(secretId).type = "password";
    }
    for (const btn of document.querySelectorAll('#sec-alerts button[data-action="toggle-secret"]')) {
      btn.setAttribute("aria-pressed", "false");
      btn.setAttribute("aria-label", "Reveal value");
    }
    renderListRows("resticSourceRows", DEFAULT_SOURCES, "/path", "Backup path");
    renderListRows("resticExcludeRows", DEFAULT_EXCLUDES, "/path/to/exclude", "Exclude pattern");
    outputMode = "cloud-init";
    applyModules.clear();
    regenKeys();
    render();
    setStatus("Reset to defaults.");
  });

  render();
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      document.documentElement.classList.remove("is-init");
    });
  });
  loadVersions();
})();
