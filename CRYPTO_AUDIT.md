# ElysiumX² Certbot — Cryptographic Engineering Audit (Hybrid PQC + optional IPFS Cybersecurity Lock)

Status: released as the single v1.0.0 release.

## 1. Three-tier verification model (shared wire spec)

| Tier | What is verified | Where |
|---|---|---|
| 1 | Live TLS 1.3 transport (`X25519MLKEM768`, NIST FIPS 203 / RFC 10024) + ElysiumX² ML-KEM / ML-DSA-65 handshake, Schnorr ZK-PoK | `/.well-known/elysiumx2-pqc` via Unix socket |
| 2 | Tier-2 endpoint-bound Child delegation signed by the Tier-1 Parent Root (`endpoint_firewall`, `ep_sha3`, IPv6 `ep_v6_sha3`) + 15-resolver DNS TXT quorum `_elysiumx2-pqc.<domain>` | discovery document + DNS |
| 3 (optional) | IPFS Cybersecurity Lock: `ipfs_cid` in DNS TXT → Signed IPFS Anchor → hybrid Parent Root signatures → `now <= expires_at` | IPFS gateways, local mirror `/.well-known/elysiumx2-anchor` |

### Signed IPFS Anchor (canonical)
- Canonical bytes = JSON with recursively sorted keys, no whitespace, UTF-8, no trailing newline.
- Envelope: `{"ecdsa_sig_b64","mldsa65_sig_b64","payload","sig_alg"}` (sorted), `sig_alg = "ECDSA-P256-SHA256+ML-DSA-65"`.
- `payload` keys (all always present, unused = `null`): `alg_suite, child_pub_fp, domain, ep_sha3, ep_v6_sha3, epoch, expires_at, issued_at, parent_mldsa65_pub_b64, parent_pub_b64, parent_pub_fp, prev_cid, private_ports_salted_hash, protocol_version, subdomains`.
- Signed message = canonical(`payload`) bytes, signed independently by both parent keys.
- `ecdsa_sig_b64` = base64(IEEE-P1363 `r||s`, 64 bytes, low-S, SHA-256 prehash). Verifiers MUST require low-S.
- `mldsa65_sig_b64` = base64(3309-byte FIPS 204 ML-DSA-65 signature, pure mode, empty context). Real FIPS 204 via `@noble/post-quantum`.
- `parent_pub_b64` = base64(SEC1 **compressed** P-256 point, 33 bytes). `parent_mldsa65_pub_b64` = base64(1952-byte ML-DSA-65 public key).
- `parent_pub_fp` = SHA3-256(compressed P-256 point) hex. `child_pub_fp` = SHA3-256(child ML-DSA-65 public key) hex (= `child_dsa_sha3`).
- Timestamps: `YYYY-MM-DDTHH:MM:SS.sssZ`. `protocol_version = "1.0.0"`. Genesis: `epoch = 1`, `prev_cid = null`.
- CID = CIDv1, raw codec `0x55`, sha2-256 multihash `0x12 0x20`, lowercase RFC 4648 base32, `b` prefix; computed locally over the exact envelope bytes (no IPFS daemon). CIDv1 strings are 59 chars (`b` + 58).
- Size note: because ML-DSA-65 public key + signature are large, a canonical anchor is ~7.8 KB (still far below the 1 MB pinning threshold).

### Gate 2 DNS TXT
`_elysiumx2-pqc.<domain> IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=<hex>; ep_sha3=<hex>[; alg=ECDSA-P256-SHA256+ML-DSA-65; ipfs_cid=<cid>; ipfs_exp=<expires_at>; ipfs_epoch=<n>]"`
IPFS fields are appended only when the lock is enabled; legacy fields keep their order, and the browser's existing `child_dsa_sha3=` regex still matches. The same suffix is appended to `_elysiumx2-pqc-v6` when IPv6 is authorized.

### Child delegation (additive)
Optional signed fields appended in sorted order only when present: `alg_suite, bound_ips, bound_ipv6, bound_ports, bound_tcp6_ports, expires_at, ipfs_cid, ipfs_epoch, protocol_version`. When absent, canonical bytes are byte-identical to v2.0.1.

## 2. 8-phase ordering (enforced server-side)
0 Bootstrap (port 9598; Modify Mode on distinct 9599–9699 with 150 s `.py` gate) → 1 Policy (validity 90d/1y/2y, 730-day hard cap rejected with 422; IPFS toggle OFF by default, requires warning acknowledgement, warning printed to stdout) → 2 Gate 1 (`_elysiumx2-verify`) → 3 in-RAM keygen (hybrid parent root + child key) & anchor assembly → 4 outbound-only pinning (Pinata upload, Filebase PSA re-pin, ≥2 gateway read-backs verifying CID + both signatures; tokens zeroized in `finally`) → 5 Gate 2 atomic TXT (2-hour window) → 6 `parental_root_private_key.py` export (450 s scrub) → 7 activation on Unix socket, shred, RAM zeroize, shutdown.
Keygen, anchor download, pinning and Gate 2 all return 403 before Gate 1 passes; no child keyring is written to `stateDir` before Gate 1.

Note: the legacy v2.0.x endpoints (`/api/prepare-dns` → `/api/issue`) are retained for backward compatibility and still create the child keyring at prepare time so the legacy combined Gate 1+2 screen can show `child_dsa_sha3`. The new GUI path ("Start 8-Phase Hybrid PQC Flow") uses the strict ordering above.

## 3. Reverse-compatibility guarantee
The site's WebPKI TLS is untouched in kind: TLS 1.3 with hybrid `X25519MLKEM768` key exchange and a standard ECDSA P-384 certificate (future-proof past Chrome's 2027-03-15 P-256 CA deprecation). No PQC X.509 certificate is served, so Chrome, Safari, Firefox and Edge load the site normally; the ElysiumX² layer is additive on `/.well-known/` paths. Snippets: `elysiumx2-pqc-certbot tls13-compat`.

## 4. Threat-model checks (covered by tests)
- Tampered payload / ECDSA signature / ML-DSA signature / non-canonical encoding / wrong CID → rejected.
- Validity span > 730 days → signing refused; API rejects.
- Rogue re-install: successor signed by a different Parent Root → 403; wrong `prev_cid` or epoch → 422.
- Expired anchor → not valid (`expired: true`).
- Private/admin ports → only `private_ports_salted_hash` = SHA3-256(`ELYSIUMX2-PRIVATE-PORTS-V1
salt_hex
ports`) is public; salt kept in server state and in the offline bundle.
- Pinata CID mismatch or tampered gateway bytes → Phase 4 not verified; Gate 2 blocked.
- Pinner tokens zeroized after Phase 4 (success or failure).

## 5. Offline bundle
`parental_root_private_key.py` embeds the legacy Ed25519 parent (delegation signing, unchanged) plus the hybrid ECDSA P-256 scalar and ML-DSA-65 seed, with stdlib-only pure-Python signers. Cross-checked: Python deterministic ML-DSA-65 signatures are byte-identical to `@noble/post-quantum`; Python ECDSA (RFC 6979, low-S) is byte-identical to noble. Commands: `info | sign | anchor-info | sign-anchor | successor | verify-anchor`. ML-DSA signing in the TS issuer is hedged (randomized), so re-signing the same payload offline yields a different but valid signature and therefore a different CID; the CID is always computed over the exact bytes that are pinned.

## 6. Discovery document wire format (`/.well-known/elysiumx2-pqc`) — cross-repo audit fixes
- `dns_anchor_record` = clean DNS lookup hostname `_elysiumx2-pqc.<root_domain>` (browsers query TXT at this name). It is NOT the zone line.
- `dns_anchor_zone_line` = full human-readable zone line `_elysiumx2-pqc.<root_domain> IN TXT "v=elysiumx2-pqc-v2; child_dsa_sha3=...[; ep_sha3=...]"`. Both fields are refreshed when Modify Mode rewrites the Tier-2 delegation.
- `parent_pub_b64` = base64(SEC1 compressed P-256 Tier-1 Parent Root public key, 33 bytes) and `parent_mldsa65_pub_b64` = base64(1952-byte FIPS 204 ML-DSA-65 Tier-1 Parent Root public key) are included whenever hybrid parent state exists. Sources (public material only, read per request): `ipfs-lock-state.json` (IPFS lock active) → `hybrid-parent-pub.json` (hybrid parent, lock off) → the signed anchor mirror `ipfs-anchor.json`. Legacy installs without a hybrid parent omit both fields.
- The 8-phase engine persists public runtime state automatically: on Phase 4 completion (pin verified) it writes `ipfs-anchor.json` + `ipfs-lock-state.json`, and on Phase 7 (`markActivated`) it writes `hybrid-parent-pub.json` (plus the lock state when enabled). Modify Mode `applySuccessorAnchor` therefore works right after 8-phase issuance without a separate manual `persistRuntimeState()` call. No parent secret is ever written.
- Covered by `tests/v3-discovery-wire.test.ts`.
