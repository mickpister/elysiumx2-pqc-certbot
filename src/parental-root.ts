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
import { generateParentBundle, type ParentBundleResult } from "./parent-bundle.js";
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
    "\n# OFFLINE CUSTODY: this file MUST be named parental_root_private_key.py and stored offline (USB / air-gapped).\n" +
    "# If the IPFS Cybersecurity Lock is enabled and this file is lost, the domain stays locked to this\n" +
    "# Parent Root until the anchor expires_at passes. Commands: info | sign | anchor-info | sign-anchor |\n" +
    "# successor --current <anchor.json> --validity-days <1..730> [--ep-sha3 <hex>] [--child-pub-fp <hex>] | verify-anchor --in <anchor.json>\n";
  return base + banner + secrets + PARENTAL_ROOT_PY_APPENDIX;
}

export function generateParentalRootBundle(input: {
  rootDomain: string;
  endpointFirewall?: EndpointFirewallPolicy;
  outputDir: string;
  hybridParent: HybridParentRoot;
  custody: IpfsLockCustodyInfo;
  existingParentKeyPem?: string;
}): ParentalRootBundleResult {
  const legacy = generateParentBundle({
    rootDomain: input.rootDomain,
    endpointFirewall: input.endpointFirewall,
    outputDir: input.outputDir,
    existingParentKeyPem: input.existingParentKeyPem,
  });
  const content = buildParentalRootBundleContent(legacy.content, input.hybridParent, input.custody);
  const filePath = path.join(input.outputDir, PARENTAL_ROOT_FILENAME);
  fs.writeFileSync(filePath, content, { mode: 0o600 });
  if (path.resolve(legacy.filePath) !== path.resolve(filePath)) {
    // Remove the legacy-named copy so only parental_root_private_key.py exists in the ephemeral dir.
    try {
      fs.unlinkSync(legacy.filePath);
    } catch {
      // ignore
    }
  }
  return {
    ...legacy,
    filename: PARENTAL_ROOT_FILENAME,
    filePath,
    content,
    sha256: crypto.createHash("sha256").update(content, "utf8").digest("hex"),
    hybridParentPubB64: toBase64(input.hybridParent.ecdsaPublic),
    hybridParentPubFp: parentPubFingerprint(input.hybridParent.ecdsaPublic),
    hybridParentMldsaPubB64: toBase64(input.hybridParent.mldsaPublic),
  };
}
