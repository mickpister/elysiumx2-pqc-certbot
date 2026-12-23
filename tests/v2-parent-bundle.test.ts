import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import { spkiFromCertificate } from "../src/bytes.js";
import { loadOrCreateServerKeyring } from "../src/crypto.js";
import {
  buildUnsignedDelegationPayload,
  verifyChildDelegation,
  type ChildDelegation,
  type EndpointFirewallPolicy,
} from "../src/delegation.js";
import {
  generateParentBundle,
  parseParentBundleContent,
  searchParentBundles,
  shredFile,
} from "../src/parent-bundle.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("v2.0.0 Portable .py Parent Certificate Bundle & Multi-Pass Secure Shredder", () => {
  it("generates a standalone .py bundle, executes real python3 offline Ed25519 signing, verifies in Node, and shreds cleanly", () => {
    const dir = makeTempDir("elysiumx2-pybundle-");
    const certPath = path.join(dir, "leaf.crt");
    const keyPath = path.join(dir, "leaf.key");
    execFileSync(
      "openssl",
      [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:prime256v1",
        "-nodes",
        "-days",
        "30",
        "-subj",
        "/CN=usb.example.test",
        "-keyout",
        keyPath,
        "-out",
        certPath,
      ],
      { stdio: "ignore" },
    );

    const leafPem = fs.readFileSync(certPath, "utf8");
    const pkTls = spkiFromCertificate(leafPem);
    const { keyring } = loadOrCreateServerKeyring(path.join(dir, "state"), "ML-KEM-1024");

    const policy: EndpointFirewallPolicy = {
      root_domain: "usb.example.test",
      allowed_hosts: ["usb.example.test", "*.usb.example.test"],
      bound_ips: ["203.0.113.50"],
      bound_ports: [80, 443, 8545],
      scope: "SESSION_AUTH_ONLY",
    };

    const bundle = generateParentBundle({
      rootDomain: "usb.example.test",
      endpointFirewall: policy,
      outputDir: dir,
    });

    expect(bundle.filename).toMatch(/^elysiumx2-parent-usb\.example\.test-[a-f0-9]{10}\.py$/);
    expect(fs.existsSync(bundle.filePath)).toBe(true);
    expect(searchParentBundles([dir])).toContain(bundle.filePath);

    // 1. Run python3 <bundle>.py info
    const infoOut = execFileSync("python3", [bundle.filePath, "info"], { encoding: "utf8" });
    const infoJson = JSON.parse(infoOut) as { root_domain: string; parent_root_spki: string };
    expect(infoJson.root_domain).toBe("usb.example.test");
    expect(infoJson.parent_root_spki).toBe(bundle.parentPublicSpkiBase64);

    // 2. Build unsigned delegation request with a newly added IP & RPC port, sign offline via python3
    const updatedPolicy: EndpointFirewallPolicy = {
      ...policy,
      bound_ips: ["203.0.113.50", "203.0.113.51"],
      bound_ports: [80, 443, 8545, 50051],
    };
    const unsigned = buildUnsignedDelegationPayload({
      leafCertPem: leafPem,
      keyring,
      domain: "usb.example.test",
      endpointFirewall: updatedPolicy,
      parentRootSpkiBase64: bundle.parentPublicSpkiBase64,
    });

    const signedOut = execFileSync("python3", [bundle.filePath, "sign"], {
      input: JSON.stringify(unsigned),
      encoding: "utf8",
    });
    const signedDelegation = JSON.parse(signedOut) as ChildDelegation;

    // 3. Verify the pure-Python RFC 8032 Ed25519 signature natively with Node OpenSSL crypto.verify!
    const check = verifyChildDelegation(signedDelegation, pkTls, Date.now(), {
      trustedParentSpki: bundle.parentPublicSpkiDer,
    });
    expect(check.valid).toBe(true);
    expect(signedDelegation.endpoint_firewall?.bound_ports).toContain(50051);
    expect(signedDelegation.endpoint_firewall?.bound_ips).toContain("203.0.113.51");

    // 4. Parse bundle back in TypeScript (used by Modify Mode upload)
    const parsed = parseParentBundleContent(bundle.content);
    expect(parsed.metadata.parent_root_spki).toBe(bundle.parentPublicSpkiBase64);

    // 5. Multi-pass secure shred removes file completely
    expect(shredFile(bundle.filePath, 3)).toBe(true);
    expect(fs.existsSync(bundle.filePath)).toBe(false);
  });
});
