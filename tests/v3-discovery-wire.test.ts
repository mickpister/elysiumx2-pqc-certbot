import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { persistServerKeyring } from "../src/crypto.js";
import { signChildDelegation } from "../src/delegation.js";
import { computeCidV1Raw, encodeAnchorBytes, signIpfsAnchor, type SignedIpfsAnchor } from "../src/ipfs-anchor.js";
import { applySuccessorAnchor, PhaseEngine } from "../src/wizard/phases.js";
import { startWrapperServer } from "../src/wrapper.js";

const tmpDirs: string[] = [];
const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  while (cleanups.length) await cleanups.pop()!();
  while (tmpDirs.length) fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
});

function txtBody(rec: string): string {
  return rec.replace(/^.*? IN TXT /, "").replace(/^"|"$/g, "");
}

/** Drive the 8-phase engine exactly like the live interop audit (no manual persistRuntimeState call). */
async function issueViaEngine(ipfs: boolean) {
  const domain = ipfs ? "wire-on.example.test" : "wire-off.example.test";
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "elysiumx2-wire-"));
  tmpDirs.push(dir);
  const stateDir = path.join(dir, "state");
  const dns = new Map<string, string[]>();
  const store = new Map<string, Uint8Array>();
  const eng = new PhaseEngine({
    stateDir,
    workDir: dir,
    dnsQuorumRequired: 1,
    dnsLookupFn: async (_ip, host) => dns.get(host) ?? [],
    fetchFn: async (u: string) => {
      const cid = u.split("/ipfs/")[1];
      const b = store.get(cid);
      return new Response(b ? Buffer.from(b) : null, { status: b ? 200 : 404 });
    },
  });
  const pol = eng.setPolicy({
    rootDomain: domain,
    boundIps: ["203.0.113.10"],
    boundPorts: [443],
    validity: "90d",
    ipfsLockEnabled: ipfs,
    ipfsWarningAcknowledged: ipfs,
  }) as Record<string, any>;
  dns.set("_elysiumx2-verify." + domain, [txtBody(pol.gate1Record)]);
  expect((await eng.checkGate1()).gate1Passed).toBe(true);
  eng.keygen();
  let cid: string | null = null;
  if (ipfs) {
    const dl = eng.anchorDownload();
    cid = dl.cid;
    store.set(cid, dl.bytes);
    const pin = (await eng.pin({ manualCid: cid })) as Record<string, any>;
    expect(pin.pinVerified).toBe(true);
  }
  eng.prepareGate2();
  dns.set("_elysiumx2-pqc." + domain, [txtBody(eng.gate2Record!)]);
  await eng.checkGate2();
  expect(eng.gate2Passed).toBe(true);

  const certPath = path.join(dir, "server.crt");
  const keyPath = path.join(dir, "server.key");
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-keyout", keyPath, "-out", certPath, "-days", "30", "-nodes", "-subj", "/CN=" + domain, "-addext", "subjectAltName=DNS:" + domain], { stdio: "pipe" });
  fs.mkdirSync(stateDir, { recursive: true });
  persistServerKeyring(stateDir, eng.childKeyring!);
  const fw = eng.policy!.endpointFirewall;
  const d = signChildDelegation({ leafCertPem: fs.readFileSync(certPath, "utf8"), parentKeyPem: fs.readFileSync(keyPath, "utf8"), keyring: eng.childKeyring!, domain, endpointFirewall: fw });
  fs.writeFileSync(path.join(stateDir, "child-delegation.json"), JSON.stringify(d));

  const socketPath = path.join(dir, "wrapper.sock");
  const w = await startWrapperServer({ certPath, keyPath, upstreamUrl: "http://127.0.0.1:9", stateDir, domain, endpointFirewall: fw, socketPath, tlsMode: false });
  cleanups.push(() => w.close());
  const getDoc = () => new Promise<Record<string, any>>((resolve, reject) => {
    const req = http.request({ socketPath, path: "/.well-known/elysiumx2-pqc", method: "GET" }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () => resolve(JSON.parse(Buffer.concat(chunks).toString("utf8"))));
    });
    req.on("error", reject);
    req.end();
  });
  return { eng, dir, stateDir, domain, cid, doc: await getDoc(), getDoc };
}

describe("Discovery wire format (/.well-known/elysiumx2-pqc) — audit fixes", () => {
  it("IPFS on: dns_anchor_record is the clean hostname, parent keys present, successor works without manual persist", async () => {
    const s = await issueViaEngine(true);
    expect(s.doc.dns_anchor_record).toBe("_elysiumx2-pqc." + s.domain);
    expect(s.doc.dns_anchor_record).not.toContain("IN TXT");
    expect(s.doc.dns_anchor_zone_line).toMatch(new RegExp("^_elysiumx2-pqc\\." + s.domain + ' IN TXT "v=elysiumx2-pqc-v2; '));
    expect(Buffer.from(s.doc.parent_pub_b64, "base64").length).toBe(33);
    expect(Buffer.from(s.doc.parent_mldsa65_pub_b64, "base64").length).toBe(1952);
    const anchor = JSON.parse(fs.readFileSync(path.join(s.stateDir, "ipfs-anchor.json"), "utf8")) as SignedIpfsAnchor;
    expect(s.doc.parent_pub_b64).toBe(anchor.payload.parent_pub_b64);
    expect(s.doc.parent_mldsa65_pub_b64).toBe(anchor.payload.parent_mldsa65_pub_b64);

    // Phase 4 completion persisted lock state
    const state = JSON.parse(fs.readFileSync(path.join(s.stateDir, "ipfs-lock-state.json"), "utf8"));
    expect(state.cid).toBe(s.cid);

    const g = anchor.payload;
    const nowMs = Date.now();
    const succ = encodeAnchorBytes(
      signIpfsAnchor({ ...g, epoch: 2, prev_cid: s.cid, issued_at: new Date(nowMs + 1000).toISOString(), expires_at: new Date(nowMs + 1000 + 90 * 86400000).toISOString() }, s.eng.parent!),
    );
    const r = applySuccessorAnchor(s.stateDir, succ, nowMs + 2000);
    expect(r.epoch).toBe(2);
    expect(r.prevCid).toBe(s.cid);
    expect(computeCidV1Raw(new Uint8Array(fs.readFileSync(path.join(s.stateDir, "ipfs-anchor.json"))))).toBe(r.cid);
  }, 60000);

  it("IPFS off: clean hostname; Phase 7 activation persists public hybrid parent keys for discovery", async () => {
    const s = await issueViaEngine(false);
    expect(s.doc.dns_anchor_record).toBe("_elysiumx2-pqc." + s.domain);
    expect(s.doc.dns_anchor_zone_line).toContain(" IN TXT ");
    expect(s.doc.dns_anchor_zone_line).not.toContain("ipfs_cid");
    s.eng.exportParent();
    s.eng.markActivated();
    expect(fs.existsSync(path.join(s.stateDir, "hybrid-parent-pub.json"))).toBe(true);
    expect(fs.existsSync(path.join(s.stateDir, "ipfs-lock-state.json"))).toBe(false);
    const pub = JSON.parse(fs.readFileSync(path.join(s.stateDir, "hybrid-parent-pub.json"), "utf8"));
    expect(Buffer.from(pub.parent_pub_b64, "base64").length).toBe(33);
    expect(Buffer.from(pub.parent_mldsa65_pub_b64, "base64").length).toBe(1952);
    expect(pub.parent_pub_b64).toBe(Buffer.from(s.eng.parent!.ecdsaPublic).toString("base64"));
    const after = await s.getDoc();
    expect(after.dns_anchor_record).toBe("_elysiumx2-pqc." + s.domain);
    expect(after.parent_pub_b64).toBe(pub.parent_pub_b64);
    expect(after.parent_mldsa65_pub_b64).toBe(pub.parent_mldsa65_pub_b64);
  }, 60000);
});
