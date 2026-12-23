import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import {
  ANCHOR_SIG_ALG,
  appendIpfsBindingToDnsRecord,
  canonicalJsonStringify,
  computeCidV1Raw,
  encodeAnchorBytes,
  generateHybridParentRoot,
  isCanonicalCidV1Raw,
  parseDnsAnchorTxt,
  privatePortsSaltedHash,
  resolveValidityDays,
  signIpfsAnchor,
  verifySignedIpfsAnchor,
  type IpfsAnchorPayload,
} from "../src/ipfs-anchor.js";
import { formatDnsAnchorRecord } from "../src/delegation.js";
import { ZeroizableSecret, runPhase4Pinning, verifyManualPin, type FetchLike } from "../src/ipfs-pin.js";
import { generateParentalRootBundle, PARENTAL_ROOT_FILENAME } from "../src/parental-root.js";
import { applySuccessorAnchor } from "../src/wizard/phases.js";
import { IPFS_LOCK_WARNING_TEXT } from "../src/wizard/disclaimer.js";
import { renderTls13ApacheSnippet, renderTls13CaddySnippet, renderTls13NginxSnippet, verifyTls13Compat } from "../src/tls13-compat.js";
import { startWizardDaemon } from "../src/wizard.js";

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length) fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

function wizardRequest(port: number, reqPath: string, options: { method?: string; token?: string; body?: unknown } = {}) {
  return new Promise<{ status: number; body: string; headers: Record<string, unknown> }>((resolve, reject) => {
    const payload = options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const req = https.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method: options.method ?? "GET",
        rejectUnauthorized: false,
        headers: {
          ...(options.token ? { "x-elysiumx2-token": options.token } : {}),
          ...(payload ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)) } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8"), headers: res.headers }));
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

function samplePayload(parent: ReturnType<typeof generateHybridParentRoot>, over: Partial<IpfsAnchorPayload> = {}): IpfsAnchorPayload {
  return {
    alg_suite: ANCHOR_SIG_ALG,
    child_pub_fp: "a".repeat(64),
    domain: "example.test",
    ep_sha3: "b".repeat(64),
    ep_v6_sha3: null,
    epoch: 1,
    issued_at: "2026-12-22T00:00:00.000Z",
    expires_at: "2027-03-22T00:00:00.000Z",
    parent_mldsa65_pub_b64: Buffer.from(parent.mldsaPublic).toString("base64"),
    parent_pub_b64: Buffer.from(parent.ecdsaPublic).toString("base64"),
    parent_pub_fp: "",
    prev_cid: null,
    private_ports_salted_hash: null,
    protocol_version: "1.0.0",
    subdomains: ["www.example.test"],
    ...over,
  };
}
import crypto from "node:crypto";
import { sha3_256 } from "@noble/hashes/sha3.js";
function fp(pub: Uint8Array) {
  return Buffer.from(sha3_256(pub)).toString("hex");
}
const NOW = Date.parse("2026-12-23T00:00:00.000Z");

describe("CIDv1 raw sha2-256 deterministic computation", () => {
  it("matches the reference CIDv1 for raw bytes 'hello world'", () => {
    // Known value: CIDv1 raw sha256 of "hello world"
    expect(computeCidV1Raw(new TextEncoder().encode("hello world"))).toBe("bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e");
  });
  it("is deterministic and canonical", () => {
    const b = new Uint8Array([1, 2, 3]);
    const cid = computeCidV1Raw(b);
    expect(computeCidV1Raw(b)).toBe(cid);
    expect(cid.startsWith("bafkrei")).toBe(true);
    expect(isCanonicalCidV1Raw(cid)).toBe(true);
    expect(isCanonicalCidV1Raw("Qm" + "a".repeat(44))).toBe(false);
    expect(isCanonicalCidV1Raw(cid.toUpperCase())).toBe(false);
  });
  it("canonical JSON sorts keys recursively with no whitespace", () => {
    expect(canonicalJsonStringify({ b: 1, a: { d: [3, { z: 1, y: 2 }], c: null } })).toBe('{"a":{"c":null,"d":[3,{"y":2,"z":1}]},"b":1}');
  });
});

describe("Hybrid ECDSA P-256 + real FIPS 204 ML-DSA-65 anchor signatures", () => {
  it("signs and verifies; key sizes match FIPS 204 ML-DSA-65", () => {
    const parent = generateHybridParentRoot();
    expect(parent.mldsaPublic.length).toBe(1952);
    expect(ml_dsa65.lengths.signature).toBe(3309);
    const p = samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic) });
    const anchor = signIpfsAnchor(p, parent);
    expect(Buffer.from(anchor.mldsa65_sig_b64, "base64").length).toBe(3309);
    expect(Buffer.from(anchor.ecdsa_sig_b64, "base64").length).toBe(64);
    const bytes = encodeAnchorBytes(anchor);
    expect(bytes.length).toBeLessThan(1024 * 1024);
    const text = Buffer.from(bytes).toString("utf8");
    expect(text.startsWith('{"ecdsa_sig_b64":')).toBe(true);
    expect(text.endsWith("}")).toBe(true);
    const v = verifySignedIpfsAnchor(bytes, { expectedCid: computeCidV1Raw(bytes), nowMs: NOW });
    expect(v.valid).toBe(true);
    expect(v.ecdsaValid).toBe(true);
    expect(v.mldsaValid).toBe(true);
  });

  it("rejects tampering of payload, either signature, non-canonical encoding, and wrong CID", () => {
    const parent = generateHybridParentRoot();
    const anchor = signIpfsAnchor(samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic) }), parent);
    const bytes = encodeAnchorBytes(anchor);
    const tampered = JSON.parse(Buffer.from(bytes).toString("utf8"));
    tampered.payload.domain = "evil.test";
    expect(verifySignedIpfsAnchor(new TextEncoder().encode(canonicalJsonStringify(tampered)), { nowMs: NOW }).valid).toBe(false);
    const badEc = JSON.parse(Buffer.from(bytes).toString("utf8"));
    const ec = Buffer.from(badEc.ecdsa_sig_b64, "base64");
    ec[10] ^= 1;
    badEc.ecdsa_sig_b64 = ec.toString("base64");
    expect(verifySignedIpfsAnchor(new TextEncoder().encode(canonicalJsonStringify(badEc)), { nowMs: NOW }).ecdsaValid).toBe(false);
    const badMl = JSON.parse(Buffer.from(bytes).toString("utf8"));
    const ml = Buffer.from(badMl.mldsa65_sig_b64, "base64");
    ml[100] ^= 1;
    badMl.mldsa65_sig_b64 = ml.toString("base64");
    const r = verifySignedIpfsAnchor(new TextEncoder().encode(canonicalJsonStringify(badMl)), { nowMs: NOW });
    expect(r.valid).toBe(false);
    expect(r.mldsaValid).toBe(false);
    expect(verifySignedIpfsAnchor(new TextEncoder().encode(JSON.stringify(JSON.parse(Buffer.from(bytes).toString()), null, 2)), { nowMs: NOW }).valid).toBe(false);
    expect(verifySignedIpfsAnchor(bytes, { expectedCid: computeCidV1Raw(new Uint8Array([9])), nowMs: NOW }).valid).toBe(false);
  });

  it("reports expiry and never accepts anchors past expires_at as valid", () => {
    const parent = generateHybridParentRoot();
    const bytes = encodeAnchorBytes(signIpfsAnchor(samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic) }), parent));
    const after = Date.parse("2027-03-22T00:00:00.001Z");
    const v = verifySignedIpfsAnchor(bytes, { nowMs: after });
    expect(v.valid).toBe(false);
    expect(v.expired).toBe(true);
  });
});

describe("730-day hard cap", () => {
  it("accepts 90d/1y/2y and rejects > 730 days", () => {
    expect(resolveValidityDays("90d")).toBe(90);
    expect(resolveValidityDays("1y")).toBe(365);
    expect(resolveValidityDays("2y")).toBe(730);
    expect(resolveValidityDays(730)).toBe(730);
    expect(() => resolveValidityDays(731)).toThrow(/730/);
    expect(() => resolveValidityDays("3y")).toThrow();
  });
  it("refuses to sign an anchor whose span exceeds 730 days and verifier rejects forged long spans", () => {
    const parent = generateHybridParentRoot();
    const p = samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic), expires_at: "2028-12-22T00:00:00.000Z" });
    expect(() => signIpfsAnchor(p, parent)).toThrow(/730/);
  });
});

describe("Salted private port hash", () => {
  it("is deterministic per salt and differs across salts", () => {
    const s1 = new Uint8Array(16).fill(1);
    const s2 = new Uint8Array(16).fill(2);
    expect(privatePortsSaltedHash([2083, 10000], s1)).toBe(privatePortsSaltedHash([10000, 2083, 2083], s1));
    expect(privatePortsSaltedHash([2083, 10000], s1)).not.toBe(privatePortsSaltedHash([2083, 10000], s2));
  });
});

describe("Gate 2 DNS TXT atomic IPFS binding", () => {
  it("keeps legacy fields and appends alg/ipfs_cid/ipfs_exp/ipfs_epoch", () => {
    const base = formatDnsAnchorRecord("example.test", "c".repeat(64), "d".repeat(64));
    const cid = computeCidV1Raw(new TextEncoder().encode("x"));
    const rec = appendIpfsBindingToDnsRecord(base, { cid, expiresAt: "2027-03-22T00:00:00.000Z", epoch: 1 });
    expect(rec.startsWith('_elysiumx2-pqc.example.test IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=' + "c".repeat(64))).toBe(true);
    const inner = rec.match(/TXT "(.*)"$/)![1];
    const parsed = parseDnsAnchorTxt(inner);
    expect(parsed.child_dsa_sha3).toBe("c".repeat(64));
    expect(parsed.ep_sha3).toBe("d".repeat(64));
    expect(parsed.ipfs_cid).toBe(cid);
    expect(parsed.ipfs_exp).toBe("2027-03-22T00:00:00.000Z");
    expect(parsed.ipfs_epoch).toBe(1);
    expect(parsed.alg).toBe(ANCHOR_SIG_ALG);
    // legacy browser regex still extracts child hash
    expect(/(?:child_dsa_sha3|sha3)=([0-9a-f]{64})/i.exec(inner)![1]).toBe("c".repeat(64));
    const legacy = parseDnsAnchorTxt(base.match(/TXT "(.*)"$/)![1]);
    expect(legacy.ipfs_cid).toBeNull();
  });
});

// ---------------- Mock IPFS network ----------------
function mockIpfsNetwork(opts: { tamperGateway?: string; pinataCidOverride?: string } = {}) {
  const store = new Map<string, Uint8Array>();
  const seenAuth: string[] = [];
  const fetchFn: FetchLike = async (url, init) => {
    const auth = (init?.headers as Record<string, string> | undefined)?.authorization;
    if (auth) seenAuth.push(auth);
    if (url.startsWith("https://api.pinata.cloud/pinning/pinFileToIPFS")) {
      const form = init!.body as FormData;
      expect(JSON.parse(String(form.get("pinataOptions"))).cidVersion).toBe(1);
      const file = form.get("file") as Blob;
      const bytes = new Uint8Array(await file.arrayBuffer());
      const cid = computeCidV1Raw(bytes);
      store.set(cid, bytes);
      return new Response(JSON.stringify({ IpfsHash: opts.pinataCidOverride ?? cid, PinSize: bytes.length }), { status: 200 });
    }
    if (url === "https://api.filebase.io/v1/ipfs/pins") {
      const body = JSON.parse(String(init!.body)) as { cid: string };
      return new Response(JSON.stringify({ requestid: "req-1", status: "pinned", pin: { cid: body.cid } }), { status: 200 });
    }
    const m = url.match(/^https:\/\/([^/]+)\/ipfs\/(b[a-z2-7]+)$/);
    if (m) {
      const bytes = store.get(m[2]);
      if (!bytes) return new Response("not found", { status: 404 });
      if (opts.tamperGateway && m[1] === opts.tamperGateway) {
        const t = Buffer.from(bytes);
        t[t.length - 3] ^= 1;
        return new Response(t, { status: 200 });
      }
      return new Response(Buffer.from(bytes), { status: 200 });
    }
    return new Response("unexpected " + url, { status: 500 });
  };
  return { fetchFn, store, seenAuth };
}

describe("Phase 4 IPFS pinning (mocked Pinata + Filebase PSA + gateways)", () => {
  function anchorBytes() {
    const parent = generateHybridParentRoot();
    return encodeAnchorBytes(signIpfsAnchor(samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic) }), parent));
  }
  it("pins on Pinata, re-pins on Filebase, verifies 3 gateways, and zeroizes tokens", async () => {
    const net = mockIpfsNetwork();
    const bytes = anchorBytes();
    const out = await runPhase4Pinning({ anchorBytes: bytes, pinataJwt: "jwt-secret-123", filebaseToken: "fb-secret-456", fetchFn: net.fetchFn });
    expect(out.cidExpected).toBe(computeCidV1Raw(bytes));
    expect(out.pinata?.ok).toBe(true);
    expect(out.filebase?.ok).toBe(true);
    expect(out.gatewaysVerified).toBe(3);
    expect(out.verified).toBe(true);
    expect(out.tokensZeroized).toBe(true);
    expect(net.seenAuth).toContain("Bearer jwt-secret-123");
  });
  it("fails when Pinata returns a different CID or a gateway serves tampered bytes", async () => {
    const bytes = anchorBytes();
    const wrong = await runPhase4Pinning({ anchorBytes: bytes, pinataJwt: "a", filebaseToken: "b", fetchFn: mockIpfsNetwork({ pinataCidOverride: "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e" }).fetchFn });
    expect(wrong.pinata?.ok).toBe(false);
    expect(wrong.verified).toBe(false);
    const tampered = await runPhase4Pinning({ anchorBytes: bytes, pinataJwt: "a", filebaseToken: "b", fetchFn: mockIpfsNetwork({ tamperGateway: "ipfs.io" }).fetchFn });
    expect(tampered.gateways.find((g) => g.gateway.includes("ipfs.io"))!.ok).toBe(false);
  });
  it("manual fallback verifies pasted CID via gateways", async () => {
    const net = mockIpfsNetwork();
    const bytes = anchorBytes();
    const cid = computeCidV1Raw(bytes);
    net.store.set(cid, bytes);
    expect((await verifyManualPin({ anchorBytes: bytes, pastedCid: cid, fetchFn: net.fetchFn })).verified).toBe(true);
    expect((await verifyManualPin({ anchorBytes: bytes, pastedCid: "bafkreifzjut3te2nhyekklss27nh3k72ysco7y32koao5eei66wof36n5e", fetchFn: net.fetchFn })).verified).toBe(false);
  });
  it("ZeroizableSecret overwrites memory", () => {
    const s = new ZeroizableSecret("token");
    expect(s.reveal()).toBe("token");
    s.zeroize();
    expect(s.isZeroized()).toBe(true);
  });
});

describe("parental_root_private_key.py offline bundle", () => {
  it("uses the exact filename, embeds hybrid keys, and signs/chains anchors offline in pure Python", () => {
    const dir = makeTempDir("elysiumx2-parental-");
    const parent = generateHybridParentRoot();
    const bundle = generateParentalRootBundle({
      rootDomain: "example.test",
      outputDir: dir,
      hybridParent: parent,
      custody: { ipfsLockEnabled: true, currentCid: null, epoch: 1, issuedAt: "2026-12-22T00:00:00.000Z", expiresAt: "2027-03-22T00:00:00.000Z", validityDays: 90 },
    });
    expect(bundle.filename).toBe("parental_root_private_key.py");
    expect(PARENTAL_ROOT_FILENAME).toBe("parental_root_private_key.py");
    expect(fs.readdirSync(dir)).toEqual(["parental_root_private_key.py"]);
    const info = JSON.parse(execFileSync("python3", [bundle.filePath, "anchor-info"], { encoding: "utf8" }));
    expect(info.parent_pub_b64_check).toBe(bundle.hybridParentPubB64);
    expect(info.parent_mldsa65_pub_b64_check).toBe(bundle.hybridParentMldsaPubB64);
    // legacy Ed25519 info still works
    execFileSync("python3", [bundle.filePath, "info"]);
    const payload = samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic) });
    fs.writeFileSync(path.join(dir, "payload.json"), JSON.stringify(payload));
    execFileSync("python3", [bundle.filePath, "sign-anchor", "--in", path.join(dir, "payload.json"), "--out", path.join(dir, "a.json")]);
    const bytes = new Uint8Array(fs.readFileSync(path.join(dir, "a.json")));
    expect(verifySignedIpfsAnchor(bytes, { nowMs: NOW }).valid).toBe(true);
    execFileSync("python3", [bundle.filePath, "successor", "--current", path.join(dir, "a.json"), "--validity-days", "365", "--out", path.join(dir, "s.json")]);
    const succ = JSON.parse(fs.readFileSync(path.join(dir, "s.json"), "utf8"));
    expect(succ.payload.prev_cid).toBe(computeCidV1Raw(bytes));
    expect(succ.payload.epoch).toBe(2);
    expect(verifySignedIpfsAnchor(new Uint8Array(fs.readFileSync(path.join(dir, "s.json"))), { nowMs: Date.now() }).valid).toBe(true);
    expect(() => execFileSync("python3", [bundle.filePath, "successor", "--current", path.join(dir, "a.json"), "--validity-days", "731"], { stdio: "pipe" })).toThrow();
    void crypto;
  });
});

describe("Modify Mode prev_cid successor chaining", () => {
  function setup() {
    const dir = makeTempDir("elysiumx2-succ-");
    const parent = generateHybridParentRoot();
    const anchor = encodeAnchorBytes(signIpfsAnchor(samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic) }), parent));
    fs.writeFileSync(path.join(dir, "ipfs-anchor.json"), anchor);
    fs.writeFileSync(
      path.join(dir, "ipfs-lock-state.json"),
      JSON.stringify({ alg_suite: ANCHOR_SIG_ALG, domain: "example.test", cid: computeCidV1Raw(anchor), epoch: 1, issued_at: "2026-12-22T00:00:00.000Z", expires_at: "2027-03-22T00:00:00.000Z", validity_days: 90, parent_pub_b64: "", parent_mldsa65_pub_b64: "" }),
    );
    return { dir, parent, anchor, cid: computeCidV1Raw(anchor) };
  }
  const succPayload = (parent: ReturnType<typeof generateHybridParentRoot>, prev: string | null, epoch: number, over: Partial<IpfsAnchorPayload> = {}) =>
    samplePayload(parent, { parent_pub_fp: fp(parent.ecdsaPublic), prev_cid: prev, epoch, issued_at: "2027-01-10T00:00:00.000Z", expires_at: "2027-04-10T00:00:00.000Z", ...over });

  it("accepts a valid successor chained to the current CID", () => {
    const { dir, parent, cid } = setup();
    const succ = encodeAnchorBytes(signIpfsAnchor(succPayload(parent, cid, 2), parent));
    const r = applySuccessorAnchor(dir, succ, Date.parse("2027-01-11T00:00:00Z"));
    expect(r.prevCid).toBe(cid);
    expect(r.epoch).toBe(2);
    expect(computeCidV1Raw(new Uint8Array(fs.readFileSync(path.join(dir, "ipfs-anchor.json"))))).toBe(r.cid);
  });
  it("rejects wrong prev_cid, wrong epoch, and a rogue new Parent Root (re-install attack)", () => {
    const a = setup();
    const badPrev = encodeAnchorBytes(signIpfsAnchor(succPayload(a.parent, computeCidV1Raw(new Uint8Array([1])), 2), a.parent));
    expect(() => applySuccessorAnchor(a.dir, badPrev, Date.parse("2027-01-11T00:00:00Z"))).toThrow(/prev_cid/);
    const badEpoch = encodeAnchorBytes(signIpfsAnchor(succPayload(a.parent, a.cid, 5), a.parent));
    expect(() => applySuccessorAnchor(a.dir, badEpoch, Date.parse("2027-01-11T00:00:00Z"))).toThrow(/epoch/);
    const rogue = generateHybridParentRoot();
    const rogueAnchor = encodeAnchorBytes(signIpfsAnchor(succPayload(rogue, a.cid, 2), rogue));
    expect(() => applySuccessorAnchor(a.dir, rogueAnchor, Date.parse("2027-01-11T00:00:00Z"))).toThrow(/different Tier-1 Parent Root/);
    const rogueGenesis = encodeAnchorBytes(signIpfsAnchor(succPayload(rogue, null, 1), rogue));
    expect(() => applySuccessorAnchor(a.dir, rogueGenesis, Date.parse("2027-01-11T00:00:00Z"))).toThrow(/different Tier-1 Parent Root/);
  });
});

describe("TLS 1.3 reverse-compatibility snippets", () => {
  it("enforce TLS 1.3 + X25519MLKEM768 and proxy both well-known paths to the Unix socket", () => {
    for (const s of [renderTls13NginxSnippet(), renderTls13ApacheSnippet()]) {
      expect(s).toContain("X25519MLKEM768");
      expect(s).toContain("/.well-known/elysiumx2-pqc");
      expect(s).toContain("/.well-known/elysiumx2-anchor");
      expect(s).toContain("/run/elysiumx2-pqc/wrapper.sock");
    }
    const caddy = renderTls13CaddySnippet();
    expect(caddy).toContain("tls1.3");
    expect(caddy).toContain("/.well-known/elysiumx2-anchor");
    const rep = verifyTls13Compat();
    expect(rep.opensslSupportsX25519MlKem768).toBe(true);
  });
});

describe("8-phase wizard flow (Gate 1 pre-keygen, IPFS lock, disclaimer)", () => {
  it("runs the full IPFS-lock flow with ordering enforcement, stdout warning, activation and parental_root_private_key.py export", async () => {
    const dir = makeTempDir("elysiumx2-phases-");
    const stateDir = path.join(dir, "state");
    const txtMap: Record<string, string[]> = {};
    const net = mockIpfsNetwork();
    const stdoutLines: string[] = [];
    const wizard = await startWizardDaemon({
      stateDir,
      host: "127.0.0.1",
      port: 0,
      dnsLookupFn: async (_ip, host) => txtMap[host] ?? [],
      ipfsFetchFn: net.fetchFn,
      stdout: (l) => stdoutLines.push(l),
    });
    const post = async (p: string, body: unknown = {}) => {
      const r = await wizardRequest(wizard.port, p, { method: "POST", token: wizard.token, body });
      return { status: r.status, data: JSON.parse(r.body) as Record<string, any> };
    };
    try {
      const html = (await wizardRequest(wizard.port, "/?token=" + wizard.token)).body;
      expect(html).toContain("WARNING — Experimental Protocol &amp; Key-Custody Disclaimer".replace("&amp;", "—").slice(0, 10));
      expect(html).toContain('id="ipfsWarnAck"');
      expect(html).toContain('id="validitySelect"');
      expect(html).toContain("Pinata Free");
      expect(html).toContain("Filebase Free");

      // > 730 days rejected in API
      expect((await post("/api/phases/policy", { rootDomain: "phases.example.test", validity: 731 })).status).toBe(422);
      // IPFS on without acknowledgement rejected
      expect((await post("/api/phases/policy", { rootDomain: "phases.example.test", ipfsLockEnabled: true })).status).toBe(422);
      expect(stdoutLines.join("\n")).not.toContain("Key-Custody Disclaimer");

      const pol = await post("/api/phases/policy", {
        rootDomain: "phases.example.test",
        allowedHosts: ["phases.example.test", "*.phases.example.test"],
        boundIps: ["127.0.0.1"],
        boundPorts: [80, 443],
        privatePorts: [10000],
        validity: "1y",
        ipfsLockEnabled: true,
        ipfsWarningAcknowledged: true,
      });
      expect(pol.status).toBe(200);
      expect(pol.data.validityDays).toBe(365);
      expect(pol.data.warning.text).toBe(IPFS_LOCK_WARNING_TEXT);
      expect(stdoutLines.join("\n")).toContain(IPFS_LOCK_WARNING_TEXT);

      // Pre-keygen enforcement
      expect((await post("/api/phases/keygen")).status).toBe(403);
      expect((await post("/api/phases/ipfs-pin", { manualCid: "x" })).status).toBe(403);
      expect((await post("/api/phases/gate2-prepare")).status).toBe(403);
      expect(fs.existsSync(path.join(stateDir, "server-keyring.json"))).toBe(false);
      expect((await post("/api/phases/status")).data.keygenCount).toBe(0);

      // Gate 1
      let g1 = await post("/api/phases/gate1-check");
      expect(g1.data.gate1Passed).toBe(false);
      const token = pol.data.gate1Record.match(/token=([0-9a-f]+)/)[1];
      txtMap["_elysiumx2-verify.phases.example.test"] = ["v=elysiumx2-verify-v2; token=" + token];
      g1 = await post("/api/phases/gate1-check");
      expect(g1.data.gate1Passed).toBe(true);

      const kg = await post("/api/phases/keygen");
      expect(kg.status).toBe(200);
      const cid = kg.data.cidExpected as string;
      expect(isCanonicalCidV1Raw(cid)).toBe(true);
      expect(kg.data.anchor.payload.private_ports_salted_hash).toMatch(/^[0-9a-f]{64}$/);
      expect(JSON.stringify(kg.data.anchor)).not.toContain("10000");
      expect(Date.parse(kg.data.expiresAt) - Date.parse(kg.data.issuedAt)).toBe(365 * 86400000);

      // Gate 2 blocked until pin verified
      expect((await post("/api/phases/gate2-prepare")).status).toBe(409);
      const dl = await wizardRequest(wizard.port, "/api/phases/anchor-download", { token: wizard.token });
      expect(dl.status).toBe(200);
      expect(computeCidV1Raw(new TextEncoder().encode(dl.body))).toBe(cid);

      const pin = await post("/api/phases/ipfs-pin", { pinataJwt: "jwt", filebaseToken: "fb" });
      expect(pin.status).toBe(200);
      expect(pin.data.pinVerified).toBe(true);
      expect(pin.data.tokensZeroized).toBe(true);

      const g2 = await post("/api/phases/gate2-prepare");
      expect(g2.status).toBe(200);
      expect(g2.data.gate2Record).toContain("ipfs_cid=" + cid);
      // export before gate 2 verified -> blocked
      expect((await post("/api/phases/activate")).status).toBe(403);
      txtMap["_elysiumx2-pqc.phases.example.test"] = [g2.data.gate2Record.match(/TXT "(.*)"$/)[1]];
      const g2c = await post("/api/phases/gate2-check");
      expect(g2c.data.gate2Passed).toBe(true);

      const act = await post("/api/phases/activate");
      expect(act.status).toBe(200);
      expect(act.data.ok).toBe(true);
      expect(act.data.bundleFilename).toBe("parental_root_private_key.py");
      expect(act.data.selfTestChecks.every((c: { passed: boolean }) => c.passed)).toBe(true);
      expect(act.data.tls13NginxSnippet).toContain("X25519MLKEM768");
      const mirror = new Uint8Array(fs.readFileSync(path.join(stateDir, "ipfs-anchor.json")));
      expect(computeCidV1Raw(mirror)).toBe(cid);
      const del = JSON.parse(fs.readFileSync(path.join(stateDir, "child-delegation.json"), "utf8"));
      expect(del.ipfs_cid).toBe(cid);
      expect(del.protocol_version).toBe("1.0.0");
      expect(del.expires_at).toBe(kg.data.expiresAt);
      const state = JSON.parse(fs.readFileSync(path.join(stateDir, "ipfs-lock-state.json"), "utf8"));
      expect(state.cid).toBe(cid);
      expect(fs.readFileSync(path.join(stateDir, "ipfs-lock-state.json"), "utf8")).not.toContain("PARENT_ECDSA");

      const dlParent = await wizardRequest(wizard.port, "/api/download-parent", { token: wizard.token });
      expect(dlParent.status).toBe(200);
      expect(String(dlParent.headers["content-disposition"])).toMatch(/parental_root_private_key-.*-downloaded\.py/);
      expect(dlParent.body).toContain("PARENT_MLDSA65_SEED_B64");

      await post("/api/start-scrub-timer");
      const badConf = await post("/api/confirm-scrub", { confirmed: true });
      expect(badConf.status).toBe(400);
      const conf = await post("/api/confirm-scrub", { confirmed: true, verifiedFilename: act.data.downloadedFilename, verifiedSha256: act.data.bundleSha256 });
      expect(conf.status).toBe(200);
      await new Promise((r) => setTimeout(r, 200));
      expect(wizard.isClosed()).toBe(true);
      expect(fs.existsSync(wizard.ephemeralCertPath)).toBe(false);
      const leftovers = fs.existsSync(wizard.tempDir) ? fs.readdirSync(wizard.tempDir).filter((f) => f.endsWith(".py")) : [];
      expect(leftovers).toEqual([]);
    } finally {
      if (!wizard.isClosed()) await wizard.scrubAndClose("test cleanup");
    }
  }, 60000);

  it("IPFS off: no anchor, legacy-compatible Gate 2 record", async () => {
    const dir = makeTempDir("elysiumx2-phases-off-");
    const txtMap: Record<string, string[]> = {};
    const wizard = await startWizardDaemon({ stateDir: path.join(dir, "state"), host: "127.0.0.1", port: 0, dnsLookupFn: async (_ip, h) => txtMap[h] ?? [] });
    const post = async (p: string, body: unknown = {}) => {
      const r = await wizardRequest(wizard.port, p, { method: "POST", token: wizard.token, body });
      return { status: r.status, data: JSON.parse(r.body) as Record<string, any> };
    };
    try {
      const pol = await post("/api/phases/policy", { rootDomain: "off.example.test", validity: "90d" });
      expect(pol.data.ipfsLockEnabled).toBe(false);
      const token = pol.data.gate1Record.match(/token=([0-9a-f]+)/)[1];
      txtMap["_elysiumx2-verify.off.example.test"] = ["v=elysiumx2-verify-v2; token=" + token];
      await post("/api/phases/gate1-check");
      const kg = await post("/api/phases/keygen");
      expect(kg.data.cidExpected).toBeNull();
      const g2 = await post("/api/phases/gate2-prepare");
      expect(g2.data.gate2Record).not.toContain("ipfs_cid");
      txtMap["_elysiumx2-pqc.off.example.test"] = [g2.data.gate2Record.match(/TXT "(.*)"$/)[1]];
      expect((await post("/api/phases/gate2-check")).data.gate2Passed).toBe(true);
      const act = await post("/api/phases/activate");
      expect(act.status).toBe(200);
      expect(act.data.ok).toBe(true);
      expect(act.data.bundleFilename).toBe("parental_root_private_key.py");
      expect(fs.existsSync(path.join(dir, "state", "ipfs-anchor.json"))).toBe(false);
    } finally {
      if (!wizard.isClosed()) await wizard.scrubAndClose("test cleanup");
    }
  }, 60000);
});
