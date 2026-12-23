import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  PortShield,
  canonicalizeClientIp,
  detectLinuxFirewall,
  generatePortShieldSnippets,
  normalizePortShieldConfig,
} from "../src/port-shield.js";
import { PqcTunnelClient, startWrapperServer, type RunningWrapper } from "../src/wrapper.js";
import { spkiFromCertificate } from "../src/bytes.js";

const tmpDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}
function generateCert(dir: string): { certPath: string } {
  const certPath = path.join(dir, "server.crt");
  execFileSync(
    "openssl",
    ["req", "-x509", "-newkey", "rsa:2048", "-keyout", path.join(dir, "server.key"), "-out", certPath, "-days", "30", "-nodes", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
    { stdio: "pipe" },
  );
  return { certPath };
}
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
  while (tmpDirs.length) fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
});

function post(
  port: number,
  pathname: string,
  body: string,
  headers: Record<string, string> = {},
): Promise<{ status: number; headers: http.IncomingHttpHeaders; json: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    const req = http.request(
      { host: "127.0.0.1", port, path: pathname, method: "POST", headers: { "content-type": "application/json", "content-length": Buffer.byteLength(body), ...headers } },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => {
          let json: Record<string, unknown> = {};
          try {
            json = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          } catch {
            // ignore
          }
          resolve({ status: res.statusCode ?? 0, headers: res.headers, json });
        });
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}
function get(port: number, pathname: string): Promise<{ status: number; json: Record<string, unknown> }> {
  return new Promise((resolve, reject) => {
    http
      .get({ host: "127.0.0.1", port, path: pathname }, (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, json: JSON.parse(Buffer.concat(chunks).toString("utf8")) }));
      })
      .on("error", reject);
  });
}

const ZK = "/.well-known/elysiumx2-pqc/zk-challenge";
const HS = "/.well-known/elysiumx2-pqc/handshake";
const sid = (n: number) => n.toString(16).padStart(64, "0");
const zkBody = (n: number) => JSON.stringify({ sid: sid(n), challenge: "ab".repeat(32) });

async function startShieldedWrapper(shield: Record<string, unknown>, boundPorts = [443, 8443]): Promise<{ wrapper: RunningWrapper; port: number; certPath: string; dir: string }> {
  const dir = makeTempDir("elysium-port-shield-");
  const { certPath } = generateCert(dir);
  const wrapper = await startWrapperServer({
    certPath,
    upstreamUrl: "http://127.0.0.1:9",
    listenHost: "127.0.0.1",
    listenPort: 0,
    stateDir: path.join(dir, "state"),
    endpointFirewall: {
      root_domain: "localhost",
      allowed_hosts: ["localhost", "127.0.0.1"],
      bound_ips: [],
      bound_ports: boundPorts,
    } as never,
    port_shield: shield,
  });
  cleanups.push(() => wrapper.close());
  return { wrapper, port: wrapper.port, certPath, dir };
}

describe("ElysiumX2 Port Shield core", () => {
  it("normalizes defaults and clamps the 1..600 range; disabled by default", () => {
    const d = normalizePortShieldConfig(undefined);
    expect(d).toMatchObject({ enabled: false, maxHandshakesPerMin: 15, strikeThreshold: 3, banMinutes: 10 });
    expect(normalizePortShieldConfig({ enabled: true, max_handshakes_per_min: 9999 }).maxHandshakesPerMin).toBe(600);
    expect(normalizePortShieldConfig({ enabled: true, maxHandshakesPerMin: 0 }).maxHandshakesPerMin).toBe(1);
  });

  it("allows 15 new handshakes/min and rejects the 16th with 429 + Retry-After", () => {
    let t = 1_000_000;
    const ps = new PortShield({ enabled: true }, { boundPorts: [443], now: () => t });
    for (let i = 0; i < 15; i++) expect(ps.checkHandshake("203.0.113.7", 443).allowed).toBe(true);
    const d = ps.checkHandshake("203.0.113.7", 443);
    expect(d.allowed).toBe(false);
    expect(d.status).toBe(429);
    expect(d.reason).toBe("rate_limit_exceeded");
    expect(d.retryAfterSec).toBeGreaterThan(0);
    expect(d.retryAfterSec).toBeLessThanOrEqual(60);
    // Other IPs are independent
    expect(ps.checkHandshake("203.0.113.8", 443).allowed).toBe(true);
    // Window slides after 60s
    t += 60_001;
    expect(ps.checkHandshake("203.0.113.7", 443).allowed).toBe(true);
  });

  it("isolates budgets per port (443 vs 8443)", () => {
    const ps = new PortShield({ enabled: true }, { boundPorts: [443, 8443] });
    for (let i = 0; i < 15; i++) expect(ps.checkHandshake("198.51.100.1", 443).allowed).toBe(true);
    expect(ps.checkHandshake("198.51.100.1", 443).status).toBe(429);
    for (let i = 0; i < 15; i++) expect(ps.checkHandshake("198.51.100.1", 8443).allowed).toBe(true);
    expect(ps.checkHandshake("198.51.100.1", 8443).status).toBe(429);
  });

  it("rejects unbound target ports with 403 port_not_bound", () => {
    const ps = new PortShield({ enabled: true }, { boundPorts: [443] });
    const d = ps.checkHandshake("198.51.100.2", 9999);
    expect(d.allowed).toBe(false);
    expect(d.status).toBe(403);
    expect(d.reason).toBe("port_not_bound");
  });

  it("active verified sid takes the fast path without consuming the budget", () => {
    const ps = new PortShield({ enabled: true }, { boundPorts: [443] });
    for (let i = 0; i < 15; i++) ps.checkHandshake("198.51.100.3", 443);
    expect(ps.checkHandshake("198.51.100.3", 443).status).toBe(429);
    for (let i = 0; i < 50; i++) {
      const d = ps.checkHandshake("198.51.100.3", 443, true);
      expect(d.allowed).toBe(true);
      expect(d.fastPath).toBe(true);
    }
  });

  it("bans after strikeThreshold and writes a fail2ban-parseable ban log line", () => {
    const dir = makeTempDir("elysium-ps-log-");
    const log = path.join(dir, "bans.log");
    let t = 5_000_000;
    const ps = new PortShield({ enabled: true, strikeThreshold: 3, banMinutes: 10, banLogPath: log }, { boundPorts: [443], now: () => t });
    ps.recordStrike("2001:db8::10", 443, "invalid_binding_signature");
    ps.recordStrike("2001:0db8:0000:0000:0000:0000:0000:0010", 443, "invalid json");
    expect(ps.isBanned("2001:db8::10", 443)).toBe(false);
    const third = ps.recordStrike("[2001:db8::10]", 443, "missing_fields");
    expect(third.banned).toBe(true);
    expect(ps.isBanned("2001:db8::10", 443)).toBe(true);
    const blocked = ps.checkHandshake("2001:db8::10", 443, true);
    expect(blocked.status).toBe(429);
    expect(blocked.reason).toBe("banned");
    expect(blocked.retryAfterSec).toBe(600);
    const lines = fs.readFileSync(log, "utf8").trim().split("\n");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toMatch(
      /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z ELYSIUMX2-PORT-SHIELD-BAN ip=2001:0db8:0000:0000:0000:0000:0000:0010 port=443 reason=missing_fields ttl=600$/,
    );
    // Ban on 443 does not affect 8443... (8443 unbound here, so use a shield with both)
    t += 10 * 60_000 + 1;
    expect(ps.isBanned("2001:db8::10", 443)).toBe(false);
  });

  it("rate-limit breaches count as strikes toward a temporary ban", () => {
    const ps = new PortShield({ enabled: true, maxHandshakesPerMin: 2, strikeThreshold: 3, banMinutes: 5 }, { boundPorts: [443] });
    ps.checkHandshake("192.0.2.9", 443);
    ps.checkHandshake("192.0.2.9", 443);
    expect(ps.checkHandshake("192.0.2.9", 443).reason).toBe("rate_limit_exceeded");
    expect(ps.checkHandshake("192.0.2.9", 443).reason).toBe("rate_limit_exceeded");
    const third = ps.checkHandshake("192.0.2.9", 443);
    expect(third.banned).toBe(true);
    expect(third.retryAfterSec).toBe(300);
  });

  it("bounds memory with an LRU cap so rotating IPs cannot exhaust RAM", () => {
    const ps = new PortShield({ enabled: true }, { boundPorts: [443], maxKeys: 100 });
    for (let i = 0; i < 5000; i++) ps.checkHandshake("10." + (i >> 16) + "." + ((i >> 8) & 255) + "." + (i & 255), 443);
    expect(ps.size()).toBeLessThanOrEqual(100);
    expect(ps.evictionCount()).toBeGreaterThan(0);
    const def = new PortShield({ enabled: true }, { boundPorts: [443] });
    for (let i = 0; i < 10_050; i++) def.checkHandshake("10.1." + (i >> 8) + "." + (i & 255), 443);
    expect(def.size()).toBe(10_000);
  });

  it("canonicalizes IPv4 and RFC 4291 IPv6 forms", () => {
    const full = "2001:0db8:0000:0000:0000:0000:0000:0010";
    expect(canonicalizeClientIp("2001:db8::10")).toBe(full);
    expect(canonicalizeClientIp("[2001:DB8::10]:51432")).toBe(full);
    expect(canonicalizeClientIp("2001:db8::10%eth0")).toBe(full);
    expect(canonicalizeClientIp("2001:0DB8:0:0:0:0:0:10")).toBe(full);
    expect(canonicalizeClientIp("::ffff:192.0.2.1")).toBe("192.0.2.1");
    expect(canonicalizeClientIp("::ffff:c000:0201")).toBe("192.0.2.1");
    expect(canonicalizeClientIp("192.0.2.1:443")).toBe("192.0.2.1");
    const ps = new PortShield({ enabled: true, maxHandshakesPerMin: 2 }, { boundPorts: [443] });
    expect(ps.checkHandshake("2001:db8::10", 443).allowed).toBe(true);
    expect(ps.checkHandshake(full, 443).allowed).toBe(true);
    expect(ps.checkHandshake("[2001:db8::10]", 443).status).toBe(429);
  });

  it("does nothing when disabled", () => {
    const ps = new PortShield({ enabled: false, maxHandshakesPerMin: 1 }, { boundPorts: [443] });
    for (let i = 0; i < 100; i++) expect(ps.checkHandshake("192.0.2.5", 1234).allowed).toBe(true);
  });

  it("detects firewalls safely and generates non-conflicting snippets", () => {
    const det = detectLinuxFirewall();
    expect(["ufw", "firewalld", "nftables", "none"]).toContain(det.detected);
    for (const fw of ["ufw", "firewalld", "nftables", "none"] as const) {
      const s = generatePortShieldSnippets({ boundPorts: [22, 80, 443], maxHandshakesPerMin: 15, banMinutes: 10, detectedFirewall: fw });
      expect(s.nftables).toContain("table inet elysiumx2_port_shield");
      expect(s.nftables).toContain("tcp dport { 80, 443 }");
      for (const text of [s.nftables, s.fail2banJail, s.fail2banFilter, s.nginx, s.caddy]) {
        expect(text).not.toMatch(/ufw\s+(disable|reset)/);
        expect(text).not.toMatch(/flush ruleset/);
        expect(text).not.toMatch(/systemctl\s+(stop|disable)\s+(ufw|firewalld)/);
        expect(text).not.toMatch(/firewall-cmd\s+--complete-reload/);
      }
      expect(s.nftables).not.toMatch(/dport\s*\{?[^\n]*\b22\b/);
      expect(s.fail2banJail).toMatch(/^port = 80,443$/m);
      expect(s.fail2banFilter).toContain("ELYSIUMX2-PORT-SHIELD-BAN ip=<HOST>");
      expect(s.nginx).toContain("rate=15r/m");
      expect(s.nginx).toContain("/.well-known/elysiumx2-pqc/");
      expect(s.caddy).toContain("events 15");
      expect(s.boundPorts).toEqual([80, 443]);
    }
    expect(generatePortShieldSnippets({ boundPorts: [443], detectedFirewall: "ufw" }).fail2banJail).toContain("banaction = ufw");
    expect(generatePortShieldSnippets({ boundPorts: [443], detectedFirewall: "firewalld" }).fail2banJail).toContain("banaction = firewallcmd-rich-rules");
    expect(generatePortShieldSnippets({ boundPorts: [443], detectedFirewall: "nftables" }).fail2banJail).toContain("banaction = nftables-multiport");
  });
});

describe("ElysiumX2 Port Shield live wrapper integration", () => {
  it("gates live zk-challenge / handshake over HTTP, honors X-Real-IP + X-Forwarded-Port, and reports discovery status", async () => {
    const { port, dir } = await startShieldedWrapper({ enabled: true, max_handshakes_per_min: 15, ban_log_path: undefined });
    const disc = await get(port, "/.well-known/elysiumx2-pqc");
    expect(disc.json.port_shield).toEqual({ enabled: true, max_handshakes_per_min: 15 });

    const a = { "x-real-ip": "203.0.113.50", "x-forwarded-port": "443" };
    for (let i = 0; i < 15; i++) {
      const r = await post(port, ZK, zkBody(i + 1), a);
      expect(r.status).toBe(200);
    }
    const blocked = await post(port, ZK, zkBody(99), a);
    expect(blocked.status).toBe(429);
    expect(blocked.headers["retry-after"]).toBeDefined();
    expect(Number(blocked.headers["retry-after"])).toBeGreaterThan(0);
    expect(blocked.json.shield).toBe("elysiumx2-port-shield");
    expect(typeof blocked.json.retry_after_sec).toBe("number");
    // Handshake shares the same (ip, port) budget
    const hsBlocked = await post(port, HS, JSON.stringify({ sid: sid(5), ct: "00", pkBr: "00", sigma: "00" }), a);
    expect(hsBlocked.status).toBe(429);

    // Port-specific isolation: same IP on bound port 8443 still allowed
    const other = await post(port, ZK, zkBody(100), { "x-real-ip": "203.0.113.50", "x-forwarded-port": "8443" });
    expect(other.status).toBe(200);
    // Different IP independent
    const otherIp = await post(port, ZK, zkBody(101), { "x-forwarded-for": "203.0.113.51, 10.0.0.1", "x-forwarded-port": "443" });
    expect(otherIp.status).toBe(200);

    // Unbound port rejected before crypto
    const unbound = await post(port, ZK, zkBody(102), { "x-real-ip": "203.0.113.77", "x-forwarded-port": "9999" });
    expect(unbound.status).toBe(403);
    expect(unbound.json.error).toBe("port_not_bound");
    expect(unbound.json.shield).toBe("elysiumx2-port-shield");
    void dir;
  });

  it("lets an active verified session sid through after the budget is exhausted", async () => {
    const { port, certPath } = await startShieldedWrapper({ enabled: true, max_handshakes_per_min: 3, strike_threshold: 100 }, [443]);
    const client = new PqcTunnelClient("http://127.0.0.1:" + port, { kemSuite: "ML-KEM-768", protocolVersion: "v2" });
    const pkTls = spkiFromCertificate(fs.readFileSync(certPath, "utf8"));
    await client.connect(pkTls);
    const activeSid = Buffer.from(client.sid!).toString("hex");
    client.close();
    const hdr = { "x-real-ip": "127.0.0.1", host: "localhost:443" };
    // Exhaust whatever remains of the budget for this IP/port
    let sawLimit = false;
    for (let i = 0; i < 10 && !sawLimit; i++) {
      const r = await post(port, ZK, zkBody(500 + i), hdr);
      if (r.status === 429) sawLimit = true;
    }
    expect(sawLimit).toBe(true);
    const fast = await post(port, ZK, JSON.stringify({ sid: activeSid, challenge: "cd".repeat(32) }), hdr);
    expect(fast.status).toBe(200);
    expect(fast.json.zk_proof).toBeDefined();
  });

  it("records strikes on malformed cryptographic requests until a temporary ban", async () => {
    const dir = makeTempDir("elysium-ps-live-log-");
    const log = path.join(dir, "bans.log");
    const { port } = await startShieldedWrapper({ enabled: true, strike_threshold: 3, ban_minutes: 10, ban_log_path: log }, [443]);
    const hdr = { "x-real-ip": "198.51.100.200", "x-forwarded-port": "443" };
    expect((await post(port, HS, "{not json", hdr)).status).toBe(400);
    expect((await post(port, ZK, JSON.stringify({ sid: sid(1) }), hdr)).status).toBe(400);
    expect((await post(port, HS, JSON.stringify({ sid: sid(2), ml_kem_ct: "00", browser_ml_dsa_pk: "00", sigma_br: "00" }), hdr)).status).toBe(403);
    const banned = await post(port, ZK, zkBody(3), hdr);
    expect(banned.status).toBe(429);
    expect(banned.json.reason).toBe("banned");
    expect(Number(banned.headers["retry-after"])).toBe(600);
    const lines = fs.readFileSync(log, "utf8").trim().split("\n");
    expect(lines).toHaveLength(1);
    expect(lines[0]).toContain("ELYSIUMX2-PORT-SHIELD-BAN ip=198.51.100.200 port=443");
  });

  it("leaves behaviour unchanged when Port Shield is off", async () => {
    const { port } = await startShieldedWrapper({ enabled: false }, [443]);
    const disc = await get(port, "/.well-known/elysiumx2-pqc");
    expect(disc.json.port_shield).toEqual({ enabled: false, max_handshakes_per_min: 15 });
    for (let i = 0; i < 40; i++) {
      const r = await post(port, ZK, zkBody(i + 1), { "x-real-ip": "203.0.113.90", "x-forwarded-port": "443" });
      expect(r.status).toBe(200);
    }
  });
});
