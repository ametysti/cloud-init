(() => {
  "use strict";

  const VALID_DAYS = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"];
  const DEFAULT_VINYL_VERSION = "9.1.1";
  const DEFAULT_VINYL_SHA256 = "697cf80e93d7bd107f43bb3e9ed2f17e0eb56e6eaa3f4ac4b4c51eefea008160";
  const DEFAULT_CADDY_VERSION = "2.11.9";
  const DEFAULT_RESTIC_VERSION = "0.20.0";
  const DEFAULT_PG_VERSION = "19";
  const DEFAULT_MARIADB_VERSION = "12.3";
  const DEFAULT_CLICKHOUSE_VERSION = "26.8";
  const DEFAULT_CLICKHOUSE_TRACK = "lts";
  const DEFAULT_SERVER_AUDIT_VERSION = "0.2.0";

  function randomAlnum(length) {
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    const limit = Math.floor(256 / alphabet.length) * alphabet.length;
    const out = [];
    const buf = new Uint8Array(length * 2);
    while (out.length < length) {
      crypto.getRandomValues(buf);
      for (let i = 0; i < buf.length && out.length < length; i++) {
        if (buf[i] < limit) {
          out.push(alphabet[buf[i] % alphabet.length]);
        }
      }
    }
    return out.join("");
  }

  function splitTokens(str) {
    return String(str || "")
      .split(/[\s,]+/)
      .map((s) => s.trim())
      .filter(Boolean);
  }

  function yamlBlock(content, spaces) {
    const pad = " ".repeat(spaces);
    return content
      .replace(/\r\n/g, "\n")
      .replace(/\n+$/, "")
      .split("\n")
      .map((line) => (line.length ? pad + line : ""))
      .join("\n");
  }

  function sanitizeTimezone(str) {
    const s = String(str || "").trim();
    if (!s || s.length > 64 || s.includes("..") || !/^[A-Za-z0-9_/+.-]+$/.test(s)) {
      return "UTC";
    }
    return s;
  }

  function sanitizeTime(str, fallback) {
    const s = String(str || "").trim();
    return /^([01]\d|2[0-3]):[0-5]\d$/.test(s) ? s : fallback;
  }

  function sanitizeDays(arr) {
    const wanted = new Set(Array.isArray(arr) ? arr.map((d) => String(d || "").trim()) : []);
    const filtered = VALID_DAYS.filter((d) => wanted.has(d));
    return filtered.length > 0 ? filtered : ["Sun"];
  }

  function isValidIpv4Cidr(token) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(token);
    if (!m) return false;
    for (let i = 1; i <= 4; i++) {
      const n = Number(m[i]);
      if (n < 0 || n > 255) return false;
    }
    if (m[5] !== undefined) {
      const prefix = Number(m[5]);
      if (prefix < 0 || prefix > 32) return false;
    }
    return true;
  }

  function isValidIpv6Cidr(token) {
    const parts = token.split("/");
    if (parts.length > 2) return false;
    const addr = parts[0];
    if (parts.length === 2) {
      if (!/^\d{1,3}$/.test(parts[1])) return false;
      const prefix = Number(parts[1]);
      if (prefix < 0 || prefix > 128) return false;
    }
    if (!addr.includes(":") || !/^[0-9a-fA-F:]+$/.test(addr) || addr.includes(":::")) {
      return false;
    }
    const dblSplit = addr.split("::");
    if (dblSplit.length > 2) return false;
    const checkGroups = (seg) => {
      if (seg === "") return [];
      const groups = seg.split(":");
      for (const g of groups) {
        if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
      }
      return groups;
    };
    if (dblSplit.length === 2) {
      const left = checkGroups(dblSplit[0]);
      const right = checkGroups(dblSplit[1]);
      if (left === null || right === null) return null;
      return left.length + right.length < 8;
    }
    const groups = checkGroups(addr);
    return groups !== null && groups.length === 8;
  }

  function isValidAptPackage(token) {
    return /^[a-z0-9][a-z0-9+.-]*$/.test(token);
  }

  function isValidSshUser(token) {
    return /^[a-zA-Z0-9._@*?/-]+$/.test(token);
  }

  function isValidTcpPort(token) {
    if (!/^\d{1,5}$/.test(token)) return false;
    const n = Number(token);
    return n >= 1 && n <= 65535;
  }

  function filterTokens(str, validator, transform) {
    const raw = splitTokens(str);
    const valid = [];
    const invalid = [];
    for (const t of raw) {
      const candidate = transform ? transform(t) : t;
      if (validator(candidate)) {
        if (!valid.includes(candidate)) valid.push(candidate);
      } else {
        invalid.push(t);
      }
    }
    return { valid, invalid };
  }

  function clampInt(val, min, max, fallback) {
    const n = parseInt(val, 10);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
  }

  function clampFloat(val, min, max, fallback) {
    const n = parseFloat(val);
    if (!Number.isFinite(n)) return fallback;
    return Math.max(min, Math.min(max, n));
  }

  function shellSingleQuote(str) {
    return "'" + String(str || "").replace(/[\r\n]+/g, "").replace(/'/g, "'\\''") + "'";
  }

  function sanitizeHaproxyVersion(val) {
    const s = String(val || "").trim();
    return /^\d+\.\d+$/.test(s) ? s : "3.4";
  }

  function sanitizeSemver(val, fallback) {
    const s = String(val || "").trim();
    return /^\d+\.\d+\.\d+$/.test(s) ? s : fallback;
  }

  function sanitizeSha256(val, fallback) {
    const s = String(val || "").trim().toLowerCase();
    return /^[0-9a-f]{64}$/.test(s) ? s : fallback;
  }

  function sanitizeWebServer(val) {
    const s = String(val || "").trim().toLowerCase();
    return ["haproxy", "nginx", "caddy", "none"].includes(s) ? s : "haproxy";
  }

  function sanitizeNginxBranch(val) {
    const s = String(val || "").trim().toLowerCase();
    return s === "stable" ? "stable" : "mainline";
  }

  function sanitizeSwapMode(val) {
    const s = String(val || "").trim().toLowerCase();
    return ["none", "zram", "swapfile"].includes(s) ? s : "none";
  }

  function sanitizeResticBackend(val) {
    const s = String(val || "").trim().toLowerCase();
    return ["s3", "b2", "gcs", "azure", "sftp", "rest"].includes(s) ? s : "s3";
  }

  function sanitizeResticSchedule(val) {
    const s = String(val || "").trim().toLowerCase();
    return ["daily", "weekly", "every_n_hours", "boot_only"].includes(s) ? s : "daily";
  }

  function sanitizeDbBind(val) {
    const s = String(val || "").trim().toLowerCase();
    return ["loopback", "tailnet", "custom"].includes(s) ? s : "loopback";
  }

  function sanitizePgVersion(val) {
    const s = String(val || "").trim().toLowerCase();
    if (s === "distro") return "distro";
    if (/^\d{2,3}$/.test(s) && Number(s) >= 13) return s;
    return DEFAULT_PG_VERSION;
  }

  function sanitizeMariadbVersion(val) {
    const s = String(val || "").trim().toLowerCase();
    if (s === "distro") return "distro";
    return /^\d+\.\d+$/.test(s) ? s : DEFAULT_MARIADB_VERSION;
  }

  function sanitizeClickhouseVersion(val) {
    const s = String(val || "").trim();
    return /^\d+\.\d+$/.test(s) ? s : DEFAULT_CLICKHOUSE_VERSION;
  }

  function sanitizeClickhouseTrack(val) {
    const s = String(val || "").trim().toLowerCase();
    return s === "stable" ? "stable" : "lts";
  }

  function sanitizeHttpsUrl(val, fallback = "") {
    const s = String(val || "").replace(/[\r\n]+/g, "").trim();
    if (!s || s.length > 512 || !/^https:\/\//i.test(s) || /[\s\x00-\x1f\x7f]/.test(s)) {
      return fallback;
    }
    return s;
  }

  function sanitizeAlertToken(val) {
    const s = String(val || "").replace(/[\r\n\x00-\x1f\x7f]+/g, "").trim();
    return s.length > 512 ? s.slice(0, 512) : s;
  }

  function isValidBackupPath(token) {
    if (!token.startsWith("/") || token.length > 256) return false;
    if (!/^\/[A-Za-z0-9_./*+-]*$/.test(token)) return false;
    return !token.split("/").includes("..");
  }

  function isValidExcludePattern(token) {
    if (!token || token.length > 256) return false;
    if (!/^[A-Za-z0-9_./*+?-]+$/.test(token)) return false;
    return !token.split("/").includes("..");
  }

  function isValidResticRepo(url) {
    const s = String(url || "").trim();
    return s.length > 0 && s.length <= 512 && /^[A-Za-z0-9_.:/@?=&%~+-]+$/.test(s) && !s.includes("..");
  }

  function isValidResticPassword(str) {
    const s = String(str || "");
    return s.length > 0 && s.length <= 256 && !/[\r\n\t\0]/.test(s) && !/[\x00-\x1f\x7f]/.test(s);
  }

  function sanitizeExtraEnv(str) {
    const valid = [];
    const invalid = [];
    const blocked = new Set([
      "RESTIC_REPOSITORY",
      "RESTIC_PASSWORD",
      "RESTIC_CACHE_DIR",
      "LD_PRELOAD",
      "LD_LIBRARY_PATH",
      "PATH",
    ]);
    for (const line of String(str || "").split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      const eq = trimmed.indexOf("=");
      if (eq < 1) {
        invalid.push(trimmed);
        continue;
      }
      const key = trimmed.slice(0, eq).trim();
      const val = trimmed.slice(eq + 1).trim();
      if (!/^[A-Z_][A-Z0-9_]*$/.test(key) || blocked.has(key) || /[\r\n\0]/.test(val)) {
        invalid.push(trimmed);
        continue;
      }
      if (!val) continue;
      valid.push({ key, val });
    }
    return { valid, invalid };
  }

  const api = {
    VALID_DAYS,
    DEFAULT_VINYL_VERSION,
    DEFAULT_VINYL_SHA256,
    DEFAULT_CADDY_VERSION,
    DEFAULT_RESTIC_VERSION,
    DEFAULT_PG_VERSION,
    DEFAULT_MARIADB_VERSION,
    DEFAULT_CLICKHOUSE_VERSION,
    DEFAULT_CLICKHOUSE_TRACK,
    DEFAULT_SERVER_AUDIT_VERSION,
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
    randomAlnum,
    splitTokens,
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
  };

  globalThis.CloudInit = Object.assign(globalThis.CloudInit || {}, api);
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
})();
