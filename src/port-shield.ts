import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { expandIpv6 } from "./delegation.js";

/**
 * ElysiumX² Port Shield — optional server-side handshake rate limiter & temporary-ban engine.
 *
 * - Bounded LRU sliding-window limiter keyed on (canonical client IP, target port).
 * - Rejects target ports outside the signed bound_ports set BEFORE any PQC math runs.
 * - Active verified sessions (sid) take a fast path and never consume the handshake budget.
 * - Strike tracking: cap breaches / invalid cryptographic attempts increment strikes; at the
 *   strike threshold the (ip, port) pair is temporarily banned and a fail2ban-parseable line is logged.
 * - Generates non-conflicting firewall snippets (isolated nftables table, fail2ban filter/jail,
 *   Nginx/Caddy limit_req) that never touch SSH port 22 and never disable ufw or firewalld.
 */

export type PortShieldFirewallMode = "auto" | "ufw-fail2ban" | "firewalld-fail2ban" | "nftables-isolated" | "none";

export interface PortShieldConfig {
  enabled: boolean;
  maxHandshakesPerMin: number; // default 15 (range 1..600)
  strikeThreshold: number; // default 3 invalid crypto attempts or cap breaches
  banMinutes: number; // default 10
  banLogPath?: string; // optional structured ban log file for fail2ban
  firewallMode?: PortShieldFirewallMode;
}

export const PORT_SHIELD_DEFAULTS: Readonly<Required<Omit<PortShieldConfig, "banLogPath">> & { banLogPath?: string }> = {
  enabled: false,
  maxHandshakesPerMin: 15,
  strikeThreshold: 3,
  banMinutes: 10,
  firewallMode: "auto",
};

export const PORT_SHIELD_DEFAULT_MAX_KEYS = 10_000;
export const PORT_SHIELD_WINDOW_MS = 60_000;
export const PORT_SHIELD_BAN_MARKER = "ELYSIUMX2-PORT-SHIELD-BAN";
export const PORT_SHIELD_DEFAULT_BAN_LOG = "/var/log/elysiumx2-pqc/port-shield-bans.log";

/** Accepts camelCase (runtime) or snake_case (saved wrapper.json / wizard) Port Shield config. */
export function normalizePortShieldConfig(raw: unknown): PortShieldConfig {
  const r = (raw && typeof raw === "object" ? raw : {}) as Record<string, unknown>;
  const num = (v: unknown, fallback: number, min: number, max: number): number => {
    const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v;
    if (typeof n !== "number" || !Number.isFinite(n)) return fallback;
    return Math.min(max, Math.max(min, Math.floor(n)));
  };
  const modes: PortShieldFirewallMode[] = ["auto", "ufw-fail2ban", "firewalld-fail2ban", "nftables-isolated", "none"];
  const modeRaw = r.firewallMode ?? r.firewall_mode;
  const banLog = r.banLogPath ?? r.ban_log_path;
  const enabledRaw = r.enabled;
  return {
    enabled: enabledRaw === true || enabledRaw === "true" || enabledRaw === "on" || enabledRaw === 1,
    maxHandshakesPerMin: num(r.maxHandshakesPerMin ?? r.max_handshakes_per_min, 15, 1, 600),
    strikeThreshold: num(r.strikeThreshold ?? r.strike_threshold, 3, 1, 1000),
    banMinutes: num(r.banMinutes ?? r.ban_minutes, 10, 1, 7 * 24 * 60),
    ...(typeof banLog === "string" && banLog.trim() ? { banLogPath: banLog.trim() } : {}),
    firewallMode: modes.includes(modeRaw as PortShieldFirewallMode) ? (modeRaw as PortShieldFirewallMode) : "auto",
  };
}

/** Saved (snake_case) representation for wrapper.json. */
export function portShieldConfigToSaved(cfg: PortShieldConfig): Record<string, unknown> {
  return {
    enabled: cfg.enabled,
    max_handshakes_per_min: cfg.maxHandshakesPerMin,
    strike_threshold: cfg.strikeThreshold,
    ban_minutes: cfg.banMinutes,
    ...(cfg.banLogPath ? { ban_log_path: cfg.banLogPath } : {}),
    firewall_mode: cfg.firewallMode ?? "auto",
  };
}

function ipv4Octets(ip: string): number[] | null {
  const m = ip.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (!m) return null;
  const o = m.slice(1).map(Number);
  return o.every((n) => n >= 0 && n <= 255) ? o : null;
}

/**
 * Canonical client IP:
 * - strips "[...]" brackets, "%zone" ids and ":port" suffixes on IPv4 / bracketed IPv6,
 * - expands IPv6 to full RFC 4291 form (2001:db8::10 -> 2001:0db8:0000:0000:0000:0000:0000:0010),
 * - unwraps IPv4-mapped IPv6 (::ffff:192.0.2.1 / ::ffff:c000:0201) to plain IPv4.
 */
export function canonicalizeClientIp(input: string | undefined | null): string {
  if (!input) return "unknown";
  let ip = String(input).trim().toLowerCase();
  if (!ip) return "unknown";
  // First entry of a comma-separated list (defensive)
  ip = ip.split(",")[0].trim();
  const bracketed = ip.match(/^\[([^\]]+)\](?::\d+)?$/);
  if (bracketed) ip = bracketed[1];
  ip = ip.split("%")[0];
  // IPv4 with port "1.2.3.4:5678"
  const v4port = ip.match(/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/);
  if (v4port) ip = v4port[1];
  const v4 = ipv4Octets(ip);
  if (v4) return v4.join(".");
  const groups = expandIpv6(ip);
  if (!groups) return ip;
  // IPv4-mapped ::ffff:a.b.c.d
  if (groups.slice(0, 5).every((g) => g === "0000") && groups[5] === "ffff") {
    const hi = parseInt(groups[6], 16);
    const lo = parseInt(groups[7], 16);
    return [hi >> 8, hi & 0xff, lo >> 8, lo & 0xff].join(".");
  }
  return groups.join(":");
}

export interface PortShieldDecision {
  allowed: boolean;
  status: 200 | 403 | 429;
  retryAfterSec: number;
  reason: string;
  canonicalIp: string;
  port: number;
  fastPath?: boolean;
  banned?: boolean;
  strikes?: number;
}

interface ShieldEntry {
  hits: number[];
  strikes: number;
  bannedUntil: number;
  lastSeen: number;
}

export interface PortShieldOptions {
  boundPorts?: number[];
  maxKeys?: number;
  now?: () => number;
}

export class PortShield {
  readonly config: PortShieldConfig;
  private boundPorts: Set<number>;
  private readonly maxKeys: number;
  private readonly now: () => number;
  private readonly entries = new Map<string, ShieldEntry>();
  private evictions = 0;

  constructor(config: unknown, options: PortShieldOptions = {}) {
    this.config = normalizePortShieldConfig(config);
    this.boundPorts = new Set((options.boundPorts ?? []).filter((p) => Number.isInteger(p) && p > 0 && p <= 65535));
    this.maxKeys = Math.max(1, Math.floor(options.maxKeys ?? PORT_SHIELD_DEFAULT_MAX_KEYS));
    this.now = options.now ?? (() => Date.now());
  }

  get enabled(): boolean {
    return this.config.enabled;
  }

  setBoundPorts(ports: number[]): void {
    this.boundPorts = new Set(ports.filter((p) => Number.isInteger(p) && p > 0 && p <= 65535));
  }

  getBoundPorts(): number[] {
    return Array.from(this.boundPorts).sort((a, b) => a - b);
  }

  size(): number {
    return this.entries.size;
  }

  evictionCount(): number {
    return this.evictions;
  }

  private touch(key: string, t: number): ShieldEntry {
    let e = this.entries.get(key);
    if (e) {
      this.entries.delete(key);
      this.entries.set(key, e);
      e.lastSeen = t;
      return e;
    }
    while (this.entries.size >= this.maxKeys) {
      const oldest = this.entries.keys().next();
      if (oldest.done) break;
      this.entries.delete(oldest.value);
      this.evictions++;
    }
    e = { hits: [], strikes: 0, bannedUntil: 0, lastSeen: t };
    this.entries.set(key, e);
    return e;
  }

  private prune(e: ShieldEntry, t: number): void {
    const cutoff = t - PORT_SHIELD_WINDOW_MS;
    if (e.hits.length && e.hits[0] <= cutoff) e.hits = e.hits.filter((h) => h > cutoff);
    if (e.bannedUntil && e.bannedUntil <= t) {
      e.bannedUntil = 0;
      e.strikes = 0;
    }
  }

  private banLog(ip: string, port: number, reason: string, ttlSec: number, t: number): void {
    if (!this.config.banLogPath) return;
    const safeReason = reason.replace(/[^a-zA-Z0-9_.-]+/g, "_");
    const line = new Date(t).toISOString() + " " + PORT_SHIELD_BAN_MARKER + " ip=" + ip + " port=" + port + " reason=" + safeReason + " ttl=" + ttlSec + "\n";
    try {
      fs.mkdirSync(path.dirname(this.config.banLogPath), { recursive: true });
      fs.appendFileSync(this.config.banLogPath, line, { mode: 0o644 });
    } catch {
      // Logging must never break request handling.
    }
  }

  private addStrike(e: ShieldEntry, ip: string, port: number, reason: string, t: number): boolean {
    e.strikes++;
    if (e.strikes >= this.config.strikeThreshold && e.bannedUntil <= t) {
      const ttlSec = this.config.banMinutes * 60;
      e.bannedUntil = t + ttlSec * 1000;
      this.banLog(ip, port, reason, ttlSec, t);
      return true;
    }
    return false;
  }

  /** Record an invalid/malformed cryptographic attempt from (ip, port). */
  recordStrike(ip: string, port: number, reason: string): PortShieldDecision {
    const canonicalIp = canonicalizeClientIp(ip);
    const t = this.now();
    const base = { canonicalIp, port, retryAfterSec: 0 };
    if (!this.config.enabled) return { ...base, allowed: true, status: 200, reason: "disabled" };
    const e = this.touch(canonicalIp + "|" + port, t);
    this.prune(e, t);
    if (e.bannedUntil > t) {
      return { ...base, allowed: false, status: 429, reason: "banned", banned: true, strikes: e.strikes, retryAfterSec: Math.max(1, Math.ceil((e.bannedUntil - t) / 1000)) };
    }
    const banned = this.addStrike(e, canonicalIp, port, reason, t);
    return {
      ...base,
      allowed: true,
      status: 200,
      reason: banned ? "strike_ban_started:" + reason : "strike:" + reason,
      banned,
      strikes: e.strikes,
      ...(banned ? { retryAfterSec: this.config.banMinutes * 60 } : {}),
    };
  }

  /**
   * Gate a new /handshake or /zk-challenge inquiry. Call BEFORE any ML-KEM / ML-DSA / P-256 math.
   * activeSid = true when the caller presents a sid that is an active verified session (fast path).
   */
  checkHandshake(ip: string, port: number, activeSid = false): PortShieldDecision {
    const canonicalIp = canonicalizeClientIp(ip);
    const t = this.now();
    const base = { canonicalIp, port, retryAfterSec: 0 };
    if (!this.config.enabled) return { ...base, allowed: true, status: 200, reason: "disabled" };

    if (this.boundPorts.size > 0 && !this.boundPorts.has(port)) {
      const e = this.touch(canonicalIp + "|" + port, t);
      this.prune(e, t);
      const banned = e.bannedUntil > t ? false : this.addStrike(e, canonicalIp, port, "port_not_bound", t);
      return { ...base, allowed: false, status: 403, reason: "port_not_bound", banned: banned || e.bannedUntil > t, strikes: e.strikes };
    }

    const e = this.touch(canonicalIp + "|" + port, t);
    this.prune(e, t);
    if (e.bannedUntil > t) {
      return { ...base, allowed: false, status: 429, reason: "banned", banned: true, strikes: e.strikes, retryAfterSec: Math.max(1, Math.ceil((e.bannedUntil - t) / 1000)) };
    }

    if (activeSid) {
      return { ...base, allowed: true, status: 200, reason: "active_session_fast_path", fastPath: true, strikes: e.strikes };
    }

    if (e.hits.length >= this.config.maxHandshakesPerMin) {
      const banned = this.addStrike(e, canonicalIp, port, "rate_limit_exceeded", t);
      const windowRetry = Math.max(1, Math.ceil((e.hits[0] + PORT_SHIELD_WINDOW_MS - t) / 1000));
      return {
        ...base,
        allowed: false,
        status: 429,
        reason: banned ? "banned" : "rate_limit_exceeded",
        banned,
        strikes: e.strikes,
        retryAfterSec: banned ? this.config.banMinutes * 60 : windowRetry,
      };
    }

    e.hits.push(t);
    return { ...base, allowed: true, status: 200, reason: "allowed", strikes: e.strikes };
  }

  isBanned(ip: string, port: number): boolean {
    const e = this.entries.get(canonicalizeClientIp(ip) + "|" + port);
    return Boolean(e && e.bannedUntil > this.now());
  }
}

// ---------------------------------------------------------------------------------------------
// Firewall detection & snippet generation
// ---------------------------------------------------------------------------------------------

export type DetectedLinuxFirewall = "ufw" | "firewalld" | "nftables" | "none";

export interface LinuxFirewallDetection {
  platform: string;
  ufwInstalled: boolean;
  ufwActive: boolean;
  firewalldInstalled: boolean;
  firewalldRunning: boolean;
  nftablesInstalled: boolean;
  detected: DetectedLinuxFirewall;
  recommendedMode: Exclude<PortShieldFirewallMode, "auto">;
}

function hasBinary(name: string, extraDirs: string[] = []): boolean {
  const dirs = [...(process.env.PATH ?? "").split(path.delimiter), "/usr/sbin", "/sbin", "/usr/bin", "/bin", ...extraDirs];
  for (const d of dirs) {
    if (!d) continue;
    try {
      fs.accessSync(path.join(d, name), fs.constants.X_OK);
      return true;
    } catch {
      // continue
    }
  }
  return false;
}

function runQuiet(cmd: string, args: string[]): { ok: boolean; out: string } {
  try {
    const r = spawnSync(cmd, args, { encoding: "utf8", timeout: 4000, stdio: ["ignore", "pipe", "pipe"] });
    return { ok: r.status === 0, out: (r.stdout ?? "") + (r.stderr ?? "") };
  } catch {
    return { ok: false, out: "" };
  }
}

/** Safely detects the host firewall. Never throws; returns "none" on non-Linux or when binaries are missing. */
export function detectLinuxFirewall(): LinuxFirewallDetection {
  const platform = process.platform;
  const result: LinuxFirewallDetection = {
    platform,
    ufwInstalled: false,
    ufwActive: false,
    firewalldInstalled: false,
    firewalldRunning: false,
    nftablesInstalled: false,
    detected: "none",
    recommendedMode: "none",
  };
  if (platform !== "linux") return result;
  result.ufwInstalled = hasBinary("ufw");
  result.firewalldInstalled = hasBinary("firewall-cmd");
  result.nftablesInstalled = hasBinary("nft");
  if (result.ufwInstalled) {
    const s = runQuiet("ufw", ["status"]);
    if (s.ok && /Status:\s*active/i.test(s.out)) result.ufwActive = true;
    else {
      // Non-root users cannot query ufw status; fall back to the persisted enabled flag.
      try {
        if (/^\s*ENABLED\s*=\s*yes/im.test(fs.readFileSync("/etc/ufw/ufw.conf", "utf8"))) result.ufwActive = true;
      } catch {
        // ignore
      }
    }
  }
  if (result.firewalldInstalled) {
    const s = runQuiet("firewall-cmd", ["--state"]);
    result.firewalldRunning = s.ok && /running/i.test(s.out);
  }
  if (result.ufwActive) {
    result.detected = "ufw";
    result.recommendedMode = "ufw-fail2ban";
  } else if (result.firewalldRunning) {
    result.detected = "firewalld";
    result.recommendedMode = "firewalld-fail2ban";
  } else if (result.nftablesInstalled) {
    result.detected = "nftables";
    result.recommendedMode = "nftables-isolated";
  }
  return result;
}

export interface PortShieldSnippetInput {
  boundPorts: number[];
  maxHandshakesPerMin?: number;
  banMinutes?: number;
  banLogPath?: string;
  detectedFirewall?: DetectedLinuxFirewall | LinuxFirewallDetection | PortShieldFirewallMode;
  strikeThreshold?: number;
}

export interface PortShieldSnippets {
  mode: Exclude<PortShieldFirewallMode, "auto">;
  boundPorts: number[];
  nftables: string;
  fail2banFilter: string;
  fail2banJail: string;
  nginx: string;
  caddy: string;
  combined: string;
}

function resolveMode(d: PortShieldSnippetInput["detectedFirewall"], detection?: LinuxFirewallDetection): Exclude<PortShieldFirewallMode, "auto"> {
  if (d === "ufw-fail2ban" || d === "firewalld-fail2ban" || d === "nftables-isolated" || d === "none") return d;
  if (d === "ufw") return "ufw-fail2ban";
  if (d === "firewalld") return "firewalld-fail2ban";
  if (d === "nftables") return "nftables-isolated";
  if (d && typeof d === "object") return d.recommendedMode;
  return (detection ?? detectLinuxFirewall()).recommendedMode;
}

export function generatePortShieldSnippets(input: PortShieldSnippetInput): PortShieldSnippets {
  // SSH (22) is never included in Port Shield rules, even if it were somehow listed.
  const ports = Array.from(new Set(input.boundPorts.filter((p) => Number.isInteger(p) && p > 0 && p <= 65535 && p !== 22))).sort((a, b) => a - b);
  const effectivePorts = ports.length ? ports : [443];
  const portSet = effectivePorts.join(", ");
  const max = Math.min(600, Math.max(1, Math.floor(input.maxHandshakesPerMin ?? 15)));
  const banMinutes = Math.max(1, Math.floor(input.banMinutes ?? 10));
  const banSeconds = banMinutes * 60;
  const strikes = Math.max(1, Math.floor(input.strikeThreshold ?? 3));
  const banLogPath = input.banLogPath ?? PORT_SHIELD_DEFAULT_BAN_LOG;
  const mode = resolveMode(input.detectedFirewall);
  const burst = Math.max(2, Math.ceil(max / 3));

  const nftables = [
    "# ElysiumX2 Port Shield - isolated nftables table (optional, review before applying)",
    "# Load with: sudo nft -f /etc/nftables.d/elysiumx2-port-shield.nft",
    "# This file ONLY creates/replaces its own table 'inet elysiumx2_port_shield'.",
    "# It never flushes the ruleset and never disables or modifies ufw / firewalld rules.",
    "# Scope: strictly tcp dport { " + portSet + " }. SSH and every other port are untouched.",
    "table inet elysiumx2_port_shield",
    "delete table inet elysiumx2_port_shield",
    "",
    "table inet elysiumx2_port_shield {",
    "  set ps_banned_v4 {",
    "    type ipv4_addr",
    "    flags timeout",
    "  }",
    "  set ps_banned_v6 {",
    "    type ipv6_addr",
    "    flags timeout",
    "  }",
    "  chain ps_input {",
    "    type filter hook input priority -5; policy accept;",
    "    tcp dport { " + portSet + " } ip saddr @ps_banned_v4 counter drop",
    "    tcp dport { " + portSet + " } ip6 saddr @ps_banned_v6 counter drop",
    "    tcp dport { " + portSet + " } ct state new meter ps_new_v4 size 65535 { ip saddr timeout 1m limit rate over " + max + "/minute burst " + burst + " packets } counter drop",
    "    tcp dport { " + portSet + " } ct state new meter ps_new_v6 size 65535 { ip6 saddr timeout 1m limit rate over " + max + "/minute burst " + burst + " packets } counter drop",
    "  }",
    "}",
    "",
  ].join("\n");

  const fail2banFilter = [
    "# /etc/fail2ban/filter.d/elysiumx2-port-shield.conf",
    "[Definition]",
    "failregex = ^.*ELYSIUMX2-PORT-SHIELD-BAN ip=<HOST> port=\\d+ reason=\\S+ ttl=\\d+\\s*$",
    "ignoreregex =",
    "datepattern = ^%%Y-%%m-%%dT%%H:%%M:%%S(?:\\.%%f)?(?:Z|[+-]%%z)",
    "",
  ].join("\n");

  const banaction =
    mode === "ufw-fail2ban"
      ? "ufw"
      : mode === "firewalld-fail2ban"
        ? "firewallcmd-rich-rules"
        : "nftables-multiport";
  const fail2banJail = [
    "# /etc/fail2ban/jail.d/elysiumx2-port-shield.local",
    "# Detected firewall mode: " + mode + ". fail2ban inserts its own rule for banned IPs only;",
    "# existing ufw / firewalld / nftables rules (including SSH) are left untouched.",
    "[elysiumx2-port-shield]",
    "enabled = true",
    "filter = elysiumx2-port-shield",
    "logpath = " + banLogPath,
    "backend = auto",
    "port = " + effectivePorts.join(","),
    "protocol = tcp",
    "maxretry = 1",
    "findtime = " + banSeconds,
    "bantime = " + banSeconds,
    "banaction = " + banaction,
    "",
  ].join("\n");

  const nginx = [
    "# ElysiumX2 Port Shield - Nginx limit_req for the PQC handshake endpoints (http{} context zone)",
    "limit_req_zone $binary_remote_addr zone=elysiumx2_port_shield:10m rate=" + max + "r/m;",
    "",
    "# inside your TLS 1.3 server{} block:",
    "location ^~ /.well-known/elysiumx2-pqc/ {",
    "    limit_req zone=elysiumx2_port_shield burst=" + burst + " nodelay;",
    "    limit_req_status 429;",
    "    # ... keep your existing proxy_pass to the ElysiumX2 wrapper Unix socket here ...",
    "}",
    "",
  ].join("\n");

  const caddy = [
    "# ElysiumX2 Port Shield - Caddy rate limit for the PQC handshake endpoints",
    "# Requires the caddy-ratelimit module (github.com/mholt/caddy-ratelimit); Caddy core has no built-in limiter.",
    "@elysiumx2_pqc path /.well-known/elysiumx2-pqc/*",
    "rate_limit @elysiumx2_pqc {",
    "    zone elysiumx2_port_shield {",
    "        key {remote_host}",
    "        events " + max,
    "        window 1m",
    "    }",
    "}",
    "",
  ].join("\n");

  const combined = [
    "# ===== ElysiumX2 Port Shield (optional) =====",
    "# Default " + max + " new handshakes / port / minute; " + strikes + " strikes -> " + banMinutes + " min temporary ban.",
    "# Firewall mode: " + mode,
    "",
    nftables,
    fail2banFilter,
    fail2banJail,
    nginx,
    caddy,
  ].join("\n");

  return { mode, boundPorts: effectivePorts, nftables, fail2banFilter, fail2banJail, nginx, caddy, combined };
}
