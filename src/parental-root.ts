/**
 * parental_root_private_key.py — offline Tier-1 Parent Root custody bundle (exact filename).
 *
 * Embeds:
 *  - the legacy Ed25519 Tier-1 parent root (signs Tier-2 child delegations, backward compatible), and
 *  - the hybrid ECDSA P-256 + NIST FIPS 204 ML-DSA-65 parent root used by the IPFS Cybersecurity Lock,
 * plus pure-Python (stdlib-only) offline signers and Modify Mode prev_cid successor chaining.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { hex, toBase64 } from "./bytes.js";
import { formatDownloadedParentFilename, generateParentBundle, type ParentBundleResult } from "./parent-bundle.js";
import type { EndpointFirewallPolicy } from "./delegation.js";
import { PARENTAL_ROOT_PY_APPENDIX } from "./parental-python-appendix.js";
import {
  ANCHOR_SIG_ALG,
  parentPubFingerprint,
  type HybridParentRoot,
} from "./ipfs-anchor.js";

export const PARENTAL_ROOT_FILENAME = "parental_root_private_key.py";

export interface ParentalRootBundleResult extends ParentBundleResult {
  hybridParentPubB64: string;
  hybridParentPubFp: string;
  hybridParentMldsaPubB64: string;
}

export interface IpfsLockCustodyInfo {
  ipfsLockEnabled: boolean;
  currentCid: string | null;
  epoch: number;
  issuedAt: string;
  expiresAt: string;
  validityDays: number;
  privatePortsSaltHex?: string | null;
}

/** Build parental_root_private_key.py from an already generated legacy Ed25519 bundle + hybrid parent root. */
export function buildParentalRootBundleContent(
  legacyPyContent: string,
  hybrid: HybridParentRoot,
  custody: IpfsLockCustodyInfo,
): string {
  const marker = '\nif __name__ == "__main__":\n    main()\n';
  const idx = legacyPyContent.lastIndexOf(marker);
  if (idx === -1) throw new Error("Unexpected legacy parent bundle layout");
  let base = legacyPyContent.slice(0, idx) + "\n";
  // Keep the legacy Ed25519 dispatcher callable from the combined dispatcher in the appendix.
  base = base.replace(/\ndef main\(\) -> None:\n/, "\ndef legacy_main() -> None:\n");
  const hybridMeta = {
    hybrid_parent: {
      alg_suite: ANCHOR_SIG_ALG,
      parent_pub_b64: toBase64(hybrid.ecdsaPublic),
      parent_pub_fp: parentPubFingerprint(hybrid.ecdsaPublic),
      parent_mldsa65_pub_b64: toBase64(hybrid.mldsaPublic),
    },
    ipfs_lock: {
      enabled: custody.ipfsLockEnabled,
      current_cid: custody.currentCid,
      epoch: custody.epoch,
      issued_at: custody.issuedAt,
      expires_at: custody.expiresAt,
      validity_days: custody.validityDays,
      max_validity_days: 730,
      private_ports_salt_hex: custody.privatePortsSaltHex ?? null,
    },
  };
  const secrets =
    "\n# === Hybrid Tier-1 Parent Root key material (keep OFFLINE) ===\n" +
    'PARENT_ECDSA_P256_SECRET_HEX = "' + hex(hybrid.ecdsaSecret) + '"\n' +
    'PARENT_MLDSA65_SEED_B64 = "' + toBase64(hybrid.mldsaSeed) + '"\n' +
    "HYBRID_PARENT_METADATA = json.loads(r'''" + JSON.stringify(hybridMeta, null, 2) + "''')\n" +
    "PARENT_METADATA.update(HYBRID_PARENT_METADATA)\n";
  const banner =
    "\n# ======================================================================================\n" +
    "# OFFLINE CUSTODY WARNING: DO NOT RENAME THIS `*-downloaded.py` FILE!\n" +
    "# Its `-downloaded.py` suffix marks it as a protected backup that Certbot will NEVER scrub,\n" +
    "# and Certbot verifies this exact filename + SHA-256 to confirm custody handover.\n" +
    "# Keep this file offline / air-gapped (e.g. encrypted USB drive).\n" +
    "#\n" +
    "# IPFS-FIRST CUTOVER WARNING: When changing IPs, ports, or domains on an IPFS-locked site,\n" +
    "# NEVER activate live or update DNS before pinning the signed successor anchor to IPFS first.\n" +
    "# Use `stage-cutover` to sign a matched pair (staged delegation + epoch+1 IPFS successor).\n" +
    "# Commands: info | sign | anchor-info | sign-anchor | successor | stage-cutover | verify-anchor\n" +
    "# ======================================================================================\n";
  return base + banner + secrets + PARENTAL_ROOT_PY_APPENDIX;
}

export function generateParentalRootBundle(input: {
  rootDomain: string;
  endpointFirewall?: EndpointFirewallPolicy;
  outputDir: string;
  hybridParent: HybridParentRoot;
  custody: IpfsLockCustodyInfo;
  existingParentKeyPem?: string;
  inMemory?: boolean;
}): ParentalRootBundleResult {
  const legacy = generateParentBundle({
    rootDomain: input.rootDomain,
    endpointFirewall: input.endpointFirewall,
    outputDir: input.outputDir,
    existingParentKeyPem: input.existingParentKeyPem,
    inMemory: input.inMemory,
  });
  const content = buildParentalRootBundleContent(legacy.content, input.hybridParent, input.custody);
  const contentBuffer = Buffer.from(content, "utf8");
  const hybridParentPubFp = parentPubFingerprint(input.hybridParent.ecdsaPublic);
  const downloadedFilename = formatDownloadedParentFilename(input.rootDomain, hybridParentPubFp);
  let filePath = "";
  if (!input.inMemory) {
    fs.mkdirSync(input.outputDir, { recursive: true, mode: 0o700 });
    filePath = path.join(input.outputDir, PARENTAL_ROOT_FILENAME);
    fs.writeFileSync(filePath, content, { mode: 0o600 });
    if (legacy.filePath && path.resolve(legacy.filePath) !== path.resolve(filePath)) {
      try {
        fs.unlinkSync(legacy.filePath);
      } catch {
        // ignore
      }
    }
  }
  if (legacy.contentBuffer) legacy.contentBuffer.fill(0);
  return {
    ...legacy,
    filename: PARENTAL_ROOT_FILENAME,
    downloadedFilename,
    filePath,
    content,
    contentBuffer,
    sha256: crypto.createHash("sha256").update(content, "utf8").digest("hex"),
    hybridParentPubB64: toBase64(input.hybridParent.ecdsaPublic),
    hybridParentPubFp,
    hybridParentMldsaPubB64: toBase64(input.hybridParent.mldsaPublic),
  };
}

/**
 * Extract the embedded hybrid ECDSA P-256 + ML-DSA-65 Tier-1 parent root secrets from an
 * uploaded parental_root_private_key-*.py bundle (held strictly in RAM; caller MUST zeroize).
 */
export function extractHybridParentSecretsFromBundle(
  pyContent: string,
): { ecdsaSecret: Uint8Array; mldsaSeed: Uint8Array } | null {
  const ecMatch = pyContent.match(/PARENT_ECDSA_P256_SECRET_HEX\s*=\s*"([0-9a-fA-F]{64})"/);
  const mlMatch = pyContent.match(/PARENT_MLDSA65_SEED_B64\s*=\s*"([A-Za-z0-9+/=]+)"/);
  if (!ecMatch || !mlMatch) return null;
  const ecdsaSecret = new Uint8Array(Buffer.from(ecMatch[1], "hex"));
  const mldsaSeed = new Uint8Array(Buffer.from(mlMatch[1], "base64"));
  if (ecdsaSecret.length !== 32 || mldsaSeed.length !== 32) {
    ecdsaSecret.fill(0);
    mldsaSeed.fill(0);
    return null;
  }
  return { ecdsaSecret, mldsaSeed };
}
