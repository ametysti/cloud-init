import fs from "node:fs";
import path from "node:path";
import zlib from "node:zlib";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_PATH = path.resolve(__dirname, "..", "docs", "versions.json");
const TIMEOUT_MS = 15000;

const DEBIAN_LABELS = {
  bookworm: "Debian 12",
  trixie: "Debian 13",
  forky: "Debian 14",
};

async function fetchText(url) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: { "User-Agent": "cloud-init-version-sync" },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return await res.text();
}

async function fetchBuffer(url) {
  const res = await fetch(url, {
    signal: AbortSignal.timeout(TIMEOUT_MS),
    headers: { "User-Agent": "cloud-init-version-sync" },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} fetching ${url}`);
  }
  return Buffer.from(await res.arrayBuffer());
}

function compareSemver(a, b) {
  const pa = a.split(".").map((n) => parseInt(n, 10));
  const pb = b.split(".").map((n) => parseInt(n, 10));
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const diff = (pa[i] || 0) - (pb[i] || 0);
    if (diff !== 0) return diff;
  }
  return 0;
}

function parseHaproxyBranches(homepageHtml, distsHtml) {
  const plain = homepageHtml.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  const rowRe = /\b(\d+\.\d+)\s+\d{4}-\d{2}-\d{2}\s+(\d{4}-Q[1-4])\s*\((LTS|stable|unmaintained)\)\s+(\d+\.\d+\.\d+)/g;
  const byBranch = new Map();

  for (const m of plain.matchAll(rowRe)) {
    const branch = m[1];
    const eol = m[2];
    const status = m[3];
    const latest = m[4];
    if (status === "unmaintained") continue;
    byBranch.set(branch, {
      branch,
      latest,
      eol,
      lts: status === "LTS",
    });
  }

  const distsMap = new Map();
  for (const codename of Object.keys(DEBIAN_LABELS)) {
    const re = new RegExp(`${codename}-backports-(\\d+\\.\\d+)`, "g");
    for (const m of distsHtml.matchAll(re)) {
      const b = m[1];
      if (!distsMap.has(b)) distsMap.set(b, []);
      const list = distsMap.get(b);
      if (!list.includes(codename)) list.push(codename);
    }
  }

  const branches = [...byBranch.values()].sort((a, b) => compareSemver(b.branch, a.branch));
  for (const entry of branches) {
    const debian = (distsMap.get(entry.branch) || []).sort();
    entry.debian = debian;
    const tags = [];
    if (entry.lts) tags.push("LTS");
    if (debian.length > 0) {
      tags.push(debian.map((c) => DEBIAN_LABELS[c].replace("Debian ", "")).join("/"));
      tags[tags.length - 1] = "Debian " + tags[tags.length - 1];
    }
    entry.label = tags.length > 0 ? `${entry.branch} (${tags.join(", ")})` : entry.branch;
    entry.default = false;
  }

  // Prefer newest LTS branch as default (generated script falls back to 3.2 LTS on Debian 12).
  const defaultEntry = branches.find((b) => b.lts) || branches[0];
  if (defaultEntry) {
    defaultEntry.default = true;
  }

  return branches;
}

function parseNginxBranches(downloadHtml) {
  const plain = downloadHtml.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ");
  const mainlineMatch = plain.match(/Mainline version\s+CHANGES\s+nginx-(\d+\.\d+\.\d+)/i);
  const stableMatch = plain.match(/Stable version\s+CHANGES-\d+\.\d+\s+nginx-(\d+\.\d+\.\d+)/i);
  const mainline = mainlineMatch ? mainlineMatch[1] : null;
  const stable = stableMatch ? stableMatch[1] : null;

  if (!mainline || !/^\d+\.\d+\.\d+$/.test(mainline)) {
    throw new Error(`Invalid Nginx mainline parse result: ${String(mainline)}`);
  }
  if (!stable || !/^\d+\.\d+\.\d+$/.test(stable)) {
    throw new Error(`Invalid Nginx stable parse result: ${String(stable)}`);
  }

  return [
    { branch: "mainline", latest: mainline, label: `Mainline (${mainline})`, default: true },
    { branch: "stable", latest: stable, label: `Stable (${stable})`, default: false },
  ];
}

function parseVinylLatest(releasesHtml) {
  const versions = [
    ...new Set(
      [...releasesHtml.matchAll(/vinyl-cache-(9\.\d+\.\d+)\.tgz/g)].map((m) => m[1])
    ),
  ].sort(compareSemver);
  return versions.length > 0 ? versions[versions.length - 1] : null;
}

async function fetchVinylSha256(version) {
  const html = await fetchText(`https://vinyl-cache.org/releases/rel${version}.html`);
  const match = html.match(/SHA256=([0-9a-fA-F]{64})/);
  const sha = match ? match[1].toLowerCase() : null;
  if (!sha || !/^[0-9a-f]{64}$/.test(sha)) {
    throw new Error(`Invalid Vinyl Cache SHA-256 parse result for ${version}: ${String(sha)}`);
  }
  return sha;
}

async function fetchGithubReleaseLatest(repo, label) {
  const text = await fetchText(`https://api.github.com/repos/${repo}/releases/latest`);
  const data = JSON.parse(text);
  const ver = String(data.tag_name || "").replace(/^v/, "");
  if (!/^\d+\.\d+\.\d+$/.test(ver)) {
    throw new Error(`Invalid ${label} version parse result: ${String(ver)}`);
  }
  return ver;
}

async function fetchNodeExporterLatest() {
  try {
    return await fetchGithubReleaseLatest("prometheus/node_exporter", "node_exporter");
  } catch {
    return null;
  }
}

async function fetchServerAuditLatest() {
  try {
    return await fetchGithubReleaseLatest("ametysti/server-audit", "server-audit");
  } catch {
    return null;
  }
}

function parsePostgresSupported(jsonText) {
  const rows = JSON.parse(jsonText);
  if (!Array.isArray(rows)) {
    throw new Error("Invalid PostgreSQL versions.json format");
  }
  const items = rows
    .filter((entry) => entry && entry.supported === true && /^\d+$/.test(String(entry.major || "")))
    .map((entry) => {
      const major = String(entry.major);
      const minor = String(entry.latestMinor ?? "0");
      const latest = `${major}.${minor}`;
      if (!/^\d+\.\d+$/.test(latest)) {
        throw new Error(`Invalid PostgreSQL version parse result: ${latest}`);
      }
      const eol = String(entry.eolDate || "").slice(0, 7);
      const current = entry.current === true;
      const parts = [];
      if (current) parts.push("Current");
      parts.push(latest);
      if (/^\d{4}-\d{2}$/.test(eol)) parts.push(`EOL ${eol}`);
      return {
        major,
        latest,
        eol: /^\d{4}-\d{2}$/.test(eol) ? eol : "",
        current,
        label: `${major} (${parts.join(", ")})`,
        default: false,
      };
    })
    .sort((a, b) => Number(b.major) - Number(a.major));

  if (items.length === 0) {
    throw new Error("No supported PostgreSQL versions found");
  }
  const def = items.find((i) => i.current) || items[0];
  def.default = true;
  return items;
}

async function fetchMariadbSupported() {
  const today = new Date().toISOString().slice(0, 10);
  const [apiText, debHtml] = await Promise.all([
    fetchText("https://downloads.mariadb.org/rest-api/mariadb/"),
    fetchText("https://deb.mariadb.org/"),
  ]);
  const api = JSON.parse(apiText);
  const releases = Array.isArray(api.major_releases) ? api.major_releases : [];
  const debDirs = new Set([...debHtml.matchAll(/href="(\d+\.\d+)\/"/g)].map((m) => m[1]));

  const qualifying = releases
    .filter((r) => {
      if (!r || !/^\d+\.\d+$/.test(String(r.release_id || ""))) return false;
      if (r.release_status !== "Stable") return false;
      if (r.release_support_type !== "Long Term Support") return false;
      if (!r.release_eol_date || String(r.release_eol_date) < today) return false;
      return debDirs.has(String(r.release_id));
    })
    .sort((a, b) => compareSemver(String(b.release_id), String(a.release_id)));

  if (qualifying.length === 0) {
    throw new Error("No supported MariaDB LTS releases found on deb.mariadb.org");
  }

  const branchDetails = await Promise.all(
    qualifying.map(async (r) => {
      const branch = String(r.release_id);
      const detail = JSON.parse(await fetchText(`https://downloads.mariadb.org/rest-api/mariadb/${branch}/`));
      const vers = Object.keys(detail.releases || {}).filter((v) => /^\d+\.\d+\.\d+$/.test(v));
      if (vers.length === 0) {
        throw new Error(`No patch versions found for MariaDB ${branch}`);
      }
      vers.sort(compareSemver);
      const latest = vers[vers.length - 1];
      const eol = String(r.release_eol_date).slice(0, 7);
      return {
        branch,
        latest,
        eol,
        lts: true,
        label: `${branch} (LTS, ${latest}, EOL ${eol})`,
        default: false,
      };
    })
  );

  branchDetails[0].default = true;
  return branchDetails;
}

function parseClickhousePackages(gzBuf) {
  const txt = zlib.gunzipSync(gzBuf).toString("utf8");
  const byBranch = new Map();
  let inServer = false;
  for (const raw of txt.split("\n")) {
    const line = raw.trim();
    if (line.startsWith("Package:")) {
      inServer = line === "Package: clickhouse-server";
    } else if (inServer && line.startsWith("Version:")) {
      const ver = line.slice(8).trim();
      const m = /^(\d+\.\d+)\./.exec(ver);
      if (!m) continue;
      const branch = m[1];
      const prev = byBranch.get(branch);
      if (!prev || compareSemver(ver, prev) > 0) {
        byBranch.set(branch, ver);
      }
    }
  }
  return byBranch;
}

async function fetchClickhouseSupported() {
  const [secMd, ltsBuf, stableBuf] = await Promise.all([
    fetchText("https://raw.githubusercontent.com/ClickHouse/ClickHouse/master/SECURITY.md"),
    fetchBuffer("https://packages.clickhouse.com/deb/dists/lts/main/binary-amd64/Packages.gz"),
    fetchBuffer("https://packages.clickhouse.com/deb/dists/stable/main/binary-amd64/Packages.gz"),
  ]);

  const supportedBranches = new Set();
  for (const raw of secMd.split("\n")) {
    const m = /^\|\s*(\d+\.\d+)\s*\|\s*(?:✔️|✅|yes)/i.exec(raw.trim());
    if (m) supportedBranches.add(m[1]);
  }
  if (supportedBranches.size === 0) {
    throw new Error("Could not parse supported ClickHouse branches from SECURITY.md");
  }

  const ltsMap = parseClickhousePackages(ltsBuf);
  const stableMap = parseClickhousePackages(stableBuf);

  const items = [];
  for (const branch of supportedBranches) {
    if (!/^\d+\.\d+$/.test(branch)) continue;
    const isLts = ltsMap.has(branch);
    const latest = isLts ? ltsMap.get(branch) : stableMap.get(branch);
    if (!latest) continue;
    const track = isLts ? "lts" : "stable";
    const trackLabel = isLts ? "LTS" : "Stable";
    items.push({
      branch,
      latest,
      track,
      lts: isLts,
      label: `${branch} (${trackLabel}, ${latest})`,
      default: false,
    });
  }

  items.sort((a, b) => compareSemver(b.branch, a.branch));
  if (items.length === 0) {
    throw new Error("No supported ClickHouse branches found in official deb repository");
  }
  const def = items.find((i) => i.lts) || items[0];
  def.default = true;
  return items;
}

async function main() {
  const [
    haproxyHome,
    haproxyDists,
    nginxDownload,
    caddyLatest,
    vinylReleases,
    nodeExporterLatest,
    resticLatest,
    serverAuditLatest,
    pgJson,
    mariadb,
    clickhouse,
  ] = await Promise.all([
    fetchText("https://www.haproxy.org/"),
    fetchText("https://haproxy.debian.net/dists/"),
    fetchText("https://nginx.org/en/download.html"),
    fetchGithubReleaseLatest("caddyserver/caddy", "Caddy"),
    fetchText("https://vinyl-cache.org/releases/index.html"),
    fetchNodeExporterLatest(),
    fetchGithubReleaseLatest("restic/restic", "restic"),
    fetchServerAuditLatest(),
    fetchText("https://www.postgresql.org/versions.json"),
    fetchMariadbSupported(),
    fetchClickhouseSupported(),
  ]);

  const haproxy = parseHaproxyBranches(haproxyHome, haproxyDists);
  const nginx = parseNginxBranches(nginxDownload);
  const vinylLatest = parseVinylLatest(vinylReleases);
  const postgresql = parsePostgresSupported(pgJson);

  if (haproxy.length === 0 || !haproxy.every((h) => /^\d+\.\d+$/.test(h.branch))) {
    throw new Error(`Invalid HAProxy branch parse result: ${JSON.stringify(haproxy)}`);
  }
  if (!vinylLatest || !/^9\.\d+\.\d+$/.test(vinylLatest)) {
    throw new Error(`Invalid Vinyl Cache version parse result: ${String(vinylLatest)}`);
  }

  const vinylSha256 = await fetchVinylSha256(vinylLatest);

  const out = {
    updatedAt: new Date().toISOString().slice(0, 10),
    haproxy,
    nginx,
    caddy: {
      latest: caddyLatest,
    },
    vinyl: {
      latest: vinylLatest,
      sha256: vinylSha256,
    },
    postgresql,
    mariadb,
    clickhouse,
  };
  if (nodeExporterLatest) {
    out.nodeExporter = { latest: nodeExporterLatest };
  }
  if (serverAuditLatest) {
    out.serverAudit = { latest: serverAuditLatest };
  }
  out.restic = { latest: resticLatest };

  fs.writeFileSync(OUT_PATH, JSON.stringify(out, null, 2) + "\n", "utf8");
  console.log(`Updated ${OUT_PATH}`);
  console.log(`HAProxy: ${haproxy.map((h) => h.label + (h.default ? " [default]" : "")).join(", ")}`);
  console.log(`Nginx: ${nginx.map((n) => n.label + (n.default ? " [default]" : "")).join(", ")}`);
  console.log(`Caddy: ${caddyLatest}`);
  console.log(`Vinyl Cache: ${vinylLatest} (sha256: ${vinylSha256})`);
  console.log(`PostgreSQL: ${postgresql.map((p) => p.label + (p.default ? " [default]" : "")).join(", ")}`);
  console.log(`MariaDB: ${mariadb.map((m) => m.label + (m.default ? " [default]" : "")).join(", ")}`);
  console.log(`ClickHouse: ${clickhouse.map((c) => c.label + (c.default ? " [default]" : "")).join(", ")}`);
  if (nodeExporterLatest) console.log(`node_exporter: ${nodeExporterLatest}`);
  if (serverAuditLatest) console.log(`server-audit: ${serverAuditLatest}`);
  console.log(`restic: ${resticLatest}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
