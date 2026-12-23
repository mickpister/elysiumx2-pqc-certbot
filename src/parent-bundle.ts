import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { hex, sha3, toBase64, utf8, zeroize } from "./bytes.js";
import {
  LABEL_CHILD_DELEGATION,
  LABEL_ENDPOINT_FIREWALL,
  LABEL_ENDPOINT_FIREWALL_V6,
  endpointFirewallHash,
  normalizeEndpointFirewallPolicy,
  type EndpointFirewallPolicy,
} from "./delegation.js";

export interface ParentBundleResult {
  filename: string;
  downloadedFilename?: string;
  filePath: string;
  content: string;
  contentBuffer?: Buffer;
  sha256: string;
  shortId: string;
  parentPublicSpkiBase64: string;
  parentPublicPem: string;
  parentKeyPem: string;
  parentPublicSpkiDer: Uint8Array;
}

/**
 * Multi-pass secure file shredder:
 * Overwrites file contents with zeros, random bytes, 0xFF, and zeros with fsync,
 * truncates to 0 bytes, and unlinks the file.
 */

/** Default server-side upload staging folder for Modify Mode sign-in copies. */
export const PARENT_UPLOAD_STAGING_DIR = "/tmp/elysiumx2-parent-upload";

/**
 * Hard scrub-exclusion guard: returns true for any protected downloaded backup file
 * matching `*-downloaded.py` or browser duplicate downloads like `*-downloaded (1).py`.
 * Outside the dedicated upload staging folder, NO Certbot scrub or shred routine may overwrite or delete it.
 */
export function isProtectedBackupFilename(filePath: string): boolean {
  if (!filePath || typeof filePath !== "string") return false;
  return /-downloaded(?:\s*\(\d+\))?\.py$/i.test(path.basename(filePath));
}

/**
 * Check whether a supplied filename matches the expected `*-downloaded.py` custody filename,
 * allowing standard browser duplicate-download suffixes such as `...-downloaded (1).py`.
 */
export function matchesExpectedBackupFilename(suppliedName: string, expectedName: string): boolean {
  if (!suppliedName || !expectedName) return false;
  const sup = path.basename(suppliedName.trim());
  const exp = path.basename(expectedName.trim());
  if (sup === exp) return true;
  if (!exp.toLowerCase().endsWith(".py") || !sup.toLowerCase().endsWith(".py")) return false;
  const expStem = exp.slice(0, -3).toLowerCase();
  const supStem = sup.slice(0, -3).toLowerCase();
  if (!supStem.startsWith(expStem)) return false;
  const tail = supStem.slice(expStem.length);
  return /^\s*\(\d+\)$/.test(tail);
}

/**
 * Returns true strictly when filePath resides inside the dedicated upload staging directory.
 */
export function isInsideUploadStagingDir(
  filePath: string,
  uploadStagingDir: string = PARENT_UPLOAD_STAGING_DIR,
): boolean {
  if (!filePath || typeof filePath !== "string") return false;
  let resolvedFile = path.resolve(filePath);
  let resolvedDir = path.resolve(uploadStagingDir);
  try {
    if (fs.existsSync(resolvedFile)) resolvedFile = fs.realpathSync(resolvedFile);
  } catch {
    // keep path.resolve fallback
  }
  try {
    if (fs.existsSync(resolvedDir)) resolvedDir = fs.realpathSync(resolvedDir);
  } catch {
    // keep path.resolve fallback
  }
  const rel = path.relative(resolvedDir, resolvedFile);
  return Boolean(rel) && !rel.startsWith("..") && !path.isAbsolute(rel);
}

/**
 * Format the unique custody-stamped download filename assigned automatically on download:
 *   parental_root_private_key-<safeDomain>-<fp8>-downloaded.py
 */
export function formatDownloadedParentFilename(domain: string, fingerprintHex: string): string {
  const safeDomain = sanitizeDomainForFilename(domain);
  const cleanHex = String(fingerprintHex ?? "").toLowerCase().replace(/[^a-f0-9]/g, "");
  const fp8 = (cleanHex.slice(0, 8) || "00000000").padEnd(8, "0");
  return `parental_root_private_key-${safeDomain}-${fp8}-downloaded.py`;
}

/**
 * Zeroize any in-memory parent bundle buffers and shred ephemeral non-protected files.
 * Refuses to touch any file matching `*-downloaded.py`.
 */
export function zeroizeParentBundle(bundle: ParentBundleResult | null | undefined): void {
  if (!bundle) return;
  if (bundle.contentBuffer) {
    bundle.contentBuffer.fill(0);
  }
  if (bundle.filePath && !isProtectedBackupFilename(bundle.filePath)) {
    shredFile(bundle.filePath, 3);
  }
  bundle.content = "";
  bundle.parentKeyPem = "";
}

export interface ShredFileOptions {
  /** Allow shredding a *-downloaded.py copy ONLY when it resides inside the dedicated upload staging directory. */
  allowUploadStagingDir?: boolean;
  /** Override the upload staging directory path (defaults to PARENT_UPLOAD_STAGING_DIR). */
  uploadStagingDir?: string;
}

export function shredFile(filePath: string, passes = 3, options?: ShredFileOptions): boolean {
  if (!filePath || !fs.existsSync(filePath)) return false;
  if (isProtectedBackupFilename(filePath)) {
    const allowedStaging =
      options?.allowUploadStagingDir === true &&
      isInsideUploadStagingDir(filePath, options.uploadStagingDir ?? PARENT_UPLOAD_STAGING_DIR);
    if (!allowedStaging) return false;
  }
  let fd: number | null = null;
  try {
    const stat = fs.statSync(filePath);
    if (!stat.isFile()) return false;
    const size = Math.max(stat.size, 4096);
    fd = fs.openSync(filePath, "r+");

    const patterns: Array<() => Buffer> = [
      () => Buffer.alloc(size, 0x00),
      () => crypto.randomBytes(size),
      () => Buffer.alloc(size, 0xff),
      () => Buffer.alloc(size, 0x00),
    ];
    const totalPasses = Math.max(passes, 1);
    for (let i = 0; i < totalPasses; i++) {
      const buf = patterns[i % patterns.length]();
      fs.writeSync(fd, buf, 0, buf.length, 0);
      fs.fsyncSync(fd);
      buf.fill(0);
    }
    fs.ftruncateSync(fd, 0);
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    fd = null;
    fs.unlinkSync(filePath);
    return true;
  } catch {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
    try {
      if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
    } catch {
      // ignore
    }
    return false;
  }
}

/**
 * Extract the 32-byte raw Ed25519 private seed from a PKCS#8 DER key.
 * Standard Ed25519 PKCS#8 DER is 48 bytes; the last 32 bytes are the seed.
 */
function extractEd25519Seed(privKey: crypto.KeyObject): Uint8Array {
  const pkcs8 = new Uint8Array(privKey.export({ type: "pkcs8", format: "der" }));
  if (pkcs8.length < 32) {
    throw new Error("Invalid Ed25519 PKCS#8 key length");
  }
  const seed = new Uint8Array(pkcs8.slice(pkcs8.length - 32));
  zeroize(pkcs8);
  return seed;
}

function sanitizeDomainForFilename(domain: string): string {
  return domain
    .trim()
    .toLowerCase()
    .replace(/^\*\./, "wildcard-")
    .replace(/[^a-z0-9.-]+/g, "-")
    .replace(/^-+|-+$/g, "") || "domain";
}

/**
 * Generate a self-contained portable Python 3 parent certificate bundle:
 *   elysiumx2-parent-<root_domain>-<short_id>.py
 *
 * Zero external pip dependencies: embeds a pure-Python RFC 8032 Ed25519 signer
 * so admins can keep the file on a USB drive and sign Tier-2 child delegation
 * updates 100% air-gapped on any laptop with Python 3.
 */
export function generateParentBundle(input: {
  rootDomain: string;
  endpointFirewall?: EndpointFirewallPolicy;
  outputDir: string;
  existingParentKeyPem?: string;
  inMemory?: boolean;
}): ParentBundleResult {
  const keyPair = input.existingParentKeyPem
    ? (() => {
        const privateKey = crypto.createPrivateKey(input.existingParentKeyPem);
        if (privateKey.asymmetricKeyType !== "ed25519") {
          throw new Error("Parent bundle requires an Ed25519 Tier-1 parent root key");
        }
        const publicKey = crypto.createPublicKey(privateKey);
        return { privateKey, publicKey };
      })()
    : crypto.generateKeyPairSync("ed25519");

  const parentPublicSpkiDer = new Uint8Array(
    keyPair.publicKey.export({ type: "spki", format: "der" }),
  );
  const parentPublicSpkiBase64 = toBase64(parentPublicSpkiDer);
  const parentPublicPem = keyPair.publicKey.export({ type: "spki", format: "pem" }).toString();
  const parentKeyPem = keyPair.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const seed = extractEd25519Seed(keyPair.privateKey);
  const seedBase64 = toBase64(seed);
  zeroize(seed);

  const pubFingerprint = hex(sha3(parentPublicSpkiDer));
  const shortId = pubFingerprint.slice(0, 10);
  const cleanDomain = input.rootDomain.trim().toLowerCase().replace(/^\*\./, "");
  const filename = `elysiumx2-parent-${sanitizeDomainForFilename(cleanDomain)}-${shortId}.py`;

  const normFirewall = input.endpointFirewall
    ? normalizeEndpointFirewallPolicy(input.endpointFirewall)
    : null;
  const epSha3 = normFirewall ? endpointFirewallHash(normFirewall) : null;

  const metadataJson = JSON.stringify(
    {
      bundle_version: "elysiumx2-parent-bundle-v2",
      root_domain: cleanDomain,
      short_id: shortId,
      created_at: new Date().toISOString(),
      parent_alg: "Ed25519",
      parent_root_spki: parentPublicSpkiBase64,
      parent_public_sha3_256: pubFingerprint,
      endpoint_firewall: normFirewall,
      ep_sha3: epSha3,
    },
    null,
    2,
  );

  const pyContent = `#!/usr/bin/env python3
"""
ElysiumX2 Tier-1 Parent Root Security Certificate Bundle (USB-Portable / Air-Gapped)
====================================================================================
Domain:             ${cleanDomain}
Parent Root ID:     ${shortId}
Parent Root SHA3:   ${pubFingerprint}
Algorithm:          Ed25519 (RFC 8032, pure Python 3 stdlib — zero pip dependencies)

SECURITY WARNING:
  - Store this file OFFLINE on a USB drive or air-gapped workstation.
  - NEVER keep or rename this file on the live web server.
  - The Tier-2 child certificate on your server is cryptographically locked to its
    bound IPs, ports, and domains/subdomains. You MUST keep this parent .py file
    to authorize future IP, port, or subdomain changes.

Usage (Offline Air-Gapped Signing):
  python3 ${filename} info
  python3 ${filename} sign            # interactive paste of unsigned JSON request
  python3 ${filename} sign --in req.json
"""

import argparse
import base64
import hashlib
import json
import sys

LABEL_CHILD_DELEGATION = "${LABEL_CHILD_DELEGATION}"
LABEL_ENDPOINT_FIREWALL = "${LABEL_ENDPOINT_FIREWALL}"
LABEL_ENDPOINT_FIREWALL_V6 = "${LABEL_ENDPOINT_FIREWALL_V6}"

PARENT_METADATA = json.loads(r'''${metadataJson}''')
PARENT_PUBLIC_PEM = """${parentPublicPem.trim()}"""
PARENT_SEED_B64 = "${seedBase64}"

# --- Pure-Python RFC 8032 Ed25519 (zero external dependencies) ---
_B = 256
_Q = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _Q - 2, _Q) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)

def _inv(x):
    return pow(x, _Q - 2, _Q)

def _xrecover(y):
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x

_BY = 4 * _inv(5) % _Q
_BX = _xrecover(_BY)
_BP = (_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q)

def _edwards_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    A = ((y1 - x1) * (y2 - x2)) % _Q
    B = ((y1 + x1) * (y2 + x2)) % _Q
    C = (t1 * 2 * _D * t2) % _Q
    D = (z1 * 2 * z2) % _Q
    E = (B - A) % _Q
    F = (D - C) % _Q
    G = (D + C) % _Q
    H = (B + A) % _Q
    return ((E * F) % _Q, (G * H) % _Q, (F * G) % _Q, (E * H) % _Q)

def _scalarmult(P, e):
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            Q = _edwards_add(Q, P)
        P = _edwards_add(P, P)
        e >>= 1
    return Q

def _encodepoint(P):
    x, y, z, _ = P
    zi = _inv(z)
    x = (x * zi) % _Q
    y = (y * zi) % _Q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")

def _ed25519_public_key(seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return _encodepoint(_scalarmult(_BP, a))

def _ed25519_sign(message: bytes, seed: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    prefix = h[32:]
    pk = _encodepoint(_scalarmult(_BP, a))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _L
    R = _encodepoint(_scalarmult(_BP, r))
    k = int.from_bytes(hashlib.sha512(R + pk + message).digest(), "little") % _L
    S = (r + k * a) % _L
    return R + S.to_bytes(32, "little")

def _normalize_ipv6(address: str) -> str:
    import ipaddress
    raw = address.strip().lower()
    prefix = ""
    if "/" in raw:
        raw, pfx = raw.split("/", 1)
        prefix = "/" + pfx.strip()
    raw = raw.strip("[]").split("%")[0]
    try:
        return ipaddress.IPv6Address(raw).exploded + prefix
    except ValueError:
        return address.strip().lower()

def normalize_endpoint_firewall(policy: dict) -> dict:
    root_domain = str(policy.get("root_domain", "")).strip().lower()
    if root_domain.startswith("*."):
        root_domain = root_domain[2:]
    allowed_hosts = sorted({str(h).strip().lower() for h in policy.get("allowed_hosts", []) if str(h).strip()})
    if not allowed_hosts and root_domain:
        allowed_hosts = [root_domain]
    bound_ips = sorted({str(ip).strip().lower() for ip in policy.get("bound_ips", []) if str(ip).strip()})
    bound_ports = sorted({int(p) for p in policy.get("bound_ports", []) if 1 <= int(p) <= 65535})
    out = {
        "root_domain": root_domain,
        "allowed_hosts": allowed_hosts,
        "bound_ips": bound_ips,
        "bound_ports": bound_ports,
        "scope": "SESSION_AUTH_ONLY",
    }
    # v2.0.1 parallel IPv6 authorization (only present when IPv6 is authorized)
    bound_ipv6 = sorted({_normalize_ipv6(str(ip)) for ip in (policy.get("bound_ipv6") or []) if str(ip).strip()})
    if bound_ipv6:
        src_ports = policy.get("bound_tcp6_ports")
        if src_ports is None:
            src_ports = policy.get("bound_ports", [])
        bound_tcp6 = sorted({int(p) for p in src_ports if 1 <= int(p) <= 65535})
        out["bound_ipv6"] = bound_ipv6
        out["bound_tcp6_ports"] = bound_tcp6
        v6_canonical = json.dumps({
            "root_domain": root_domain,
            "bound_ipv6": bound_ipv6,
            "bound_tcp6_ports": bound_tcp6,
        }, separators=(",", ":"))
        out["ep_v6_sha3"] = hashlib.sha3_256((LABEL_ENDPOINT_FIREWALL_V6 + "\\n" + v6_canonical).encode("utf-8")).hexdigest()
    return out

def compute_ep_sha3(policy: dict) -> str:
    norm = normalize_endpoint_firewall(policy)
    canonical = json.dumps(norm, separators=(",", ":"))
    return hashlib.sha3_256((LABEL_ENDPOINT_FIREWALL + "\\n" + canonical).encode("utf-8")).hexdigest()

def canonical_delegation_bytes(payload: dict) -> bytes:
    ordered = {
        "version": payload["version"],
        "domain": payload["domain"],
        "pk_tls_sha3_256": payload["pk_tls_sha3_256"],
        "pk_child_dsa_sha3_256": payload["pk_child_dsa_sha3_256"],
        "ml_kem_suite": payload["ml_kem_suite"],
        "ml_kem_pk": payload["ml_kem_pk"],
        "ml_dsa_pk": payload["ml_dsa_pk"],
        "zk_pub_y": payload["zk_pub_y"],
        "issued_at": payload["issued_at"],
        "valid_until": payload["valid_until"],
        "parent_alg": payload["parent_alg"],
    }
    if payload.get("endpoint_firewall"):
        ordered["endpoint_firewall"] = normalize_endpoint_firewall(payload["endpoint_firewall"])
    if payload.get("ep_sha3"):
        ordered["ep_sha3"] = payload["ep_sha3"]
    if payload.get("parent_root_spki"):
        ordered["parent_root_spki"] = payload["parent_root_spki"]
    return (LABEL_CHILD_DELEGATION + "\\n" + json.dumps(ordered, separators=(",", ":"))).encode("utf-8")

def sign_delegation_request(req: dict) -> dict:
    payload = dict(req)
    payload["parent_alg"] = "Ed25519"
    payload["parent_root_spki"] = PARENT_METADATA["parent_root_spki"]
    if payload.get("endpoint_firewall"):
        norm = normalize_endpoint_firewall(payload["endpoint_firewall"])
        payload["endpoint_firewall"] = norm
        payload["ep_sha3"] = compute_ep_sha3(norm)
    seed = base64.b64decode(PARENT_SEED_B64)
    canonical = canonical_delegation_bytes(payload)
    sig = _ed25519_sign(canonical, seed)
    signed = dict(payload)
    signed["parent_delegation_sig"] = base64.b64encode(sig).decode("ascii")
    return signed

def cmd_info() -> None:
    seed = base64.b64decode(PARENT_SEED_B64)
    pub_raw = _ed25519_public_key(seed)
    info = dict(PARENT_METADATA)
    info["ed25519_pub_hex"] = pub_raw.hex()
    print(json.dumps(info, indent=2))

def cmd_sign(in_path: str | None) -> None:
    if in_path:
        with open(in_path, "r", encoding="utf-8") as fh:
            raw = fh.read()
    else:
        if sys.stdin.isatty():
            print("Paste the unsigned ElysiumX2 Child Delegation JSON request, then press Ctrl-D:", file=sys.stderr)
        raw = sys.stdin.read()
    req = json.loads(raw.strip())
    signed = sign_delegation_request(req)
    print(json.dumps(signed, indent=2))

def main() -> None:
    parser = argparse.ArgumentParser(description="ElysiumX2 Tier-1 Parent Root Offline Signer")
    sub = parser.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info", help="Print embedded parent root certificate metadata")
    p_sign = sub.add_parser("sign", help="Sign an unsigned Tier-2 child delegation JSON request")
    p_sign.add_argument("--in", dest="in_path", default=None, help="Path to unsigned request JSON (defaults to stdin)")
    args = parser.parse_args()
    if args.cmd == "info":
        cmd_info()
    elif args.cmd == "sign":
        cmd_sign(args.in_path)

if __name__ == "__main__":
    main()
`;

  let filePath = "";
  if (!input.inMemory) {
    fs.mkdirSync(input.outputDir, { recursive: true, mode: 0o700 });
    filePath = path.join(input.outputDir, filename);
    fs.writeFileSync(filePath, pyContent, { mode: 0o600 });
  }
  const contentBuffer = Buffer.from(pyContent, "utf8");
  const downloadedFilename = formatDownloadedParentFilename(input.rootDomain, shortId);
  const sha256 = crypto.createHash("sha256").update(pyContent, "utf8").digest("hex");

  return {
    filename,
    downloadedFilename,
    filePath,
    content: pyContent,
    contentBuffer,
    sha256,
    shortId,
    parentPublicSpkiBase64,
    parentPublicPem,
    parentKeyPem,
    parentPublicSpkiDer,
  };
}

/**
 * Extract parent root metadata and Ed25519 seed from an uploaded .py parent bundle
 * so Modify Mode can verify ownership and sign updated Tier-2 child delegations.
 */
export function parseParentBundleContent(pyContent: string): {
  metadata: {
    bundle_version: string;
    root_domain: string;
    short_id: string;
    parent_alg: "Ed25519";
    parent_root_spki: string;
    parent_public_sha3_256: string;
    endpoint_firewall?: EndpointFirewallPolicy | null;
    ep_sha3?: string | null;
  };
  parentKeyPem: string;
  parentPublicSpkiDer: Uint8Array;
} {
  const metaMatch = pyContent.match(/PARENT_METADATA\s*=\s*json\.loads\(r'''([\s\S]+?)'''\)/);
  const seedMatch = pyContent.match(/PARENT_SEED_B64\s*=\s*"([A-Za-z0-9+/=]+)"/);
  if (!metaMatch || !seedMatch) {
    throw new Error("Invalid ElysiumX2 parent .py bundle: missing embedded parent certificate metadata or key seed");
  }
  const metadata = JSON.parse(metaMatch[1]) as {
    bundle_version: string;
    root_domain: string;
    short_id: string;
    parent_alg: "Ed25519";
    parent_root_spki: string;
    parent_public_sha3_256: string;
    endpoint_firewall?: EndpointFirewallPolicy | null;
    ep_sha3?: string | null;
  };
  if (metadata.bundle_version !== "elysiumx2-parent-bundle-v2") {
    throw new Error("Unsupported parent bundle version: " + String(metadata.bundle_version));
  }

  const seedBuf = Buffer.from(seedMatch[1], "base64");
  if (seedBuf.length !== 32) {
    throw new Error("Invalid embedded Ed25519 parent seed length");
  }

  // Wrap 32-byte raw Ed25519 seed in standard PKCS#8 DER prefix (RFC 8410)
  const pkcs8Prefix = Buffer.from("302e020100300506032b657004220420", "hex");
  const pkcs8Der = Buffer.concat([pkcs8Prefix, seedBuf]);
  const privKey = crypto.createPrivateKey({ key: pkcs8Der, format: "der", type: "pkcs8" });
  const pubKey = crypto.createPublicKey(privKey);
  const derivedSpki = new Uint8Array(pubKey.export({ type: "spki", format: "der" }));
  const derivedB64 = toBase64(derivedSpki);
  seedBuf.fill(0);
  pkcs8Der.fill(0);

  if (derivedB64 !== metadata.parent_root_spki) {
    throw new Error("Parent bundle integrity check failed: embedded seed does not match parent_root_spki");
  }

  const parentKeyPem = privKey.export({ type: "pkcs8", format: "pem" }).toString();
  return {
    metadata,
    parentKeyPem,
    parentPublicSpkiDer: derivedSpki,
  };
}

/**
 * Search directories for uploaded ElysiumX2 parent .py bundle files (elysiumx2-parent-*.py).
 */
export function searchParentBundles(searchDirs: string[]): string[] {
  const found: string[] = [];
  const seen = new Set<string>();
  for (const dir of searchDirs) {
    if (!dir || !fs.existsSync(dir)) continue;
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (entry.isFile() && (/^elysiumx2-parent-.+\.py$/.test(entry.name) || entry.name === "parental_root_private_key.py" || /^parental_root_private_key.*-downloaded\.py$/i.test(entry.name))) {
        const full = path.resolve(dir, entry.name);
        if (!seen.has(full)) {
          seen.add(full);
          found.push(full);
        }
      }
    }
  }
  return found.sort();
}
