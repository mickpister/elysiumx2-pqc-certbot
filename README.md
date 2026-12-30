# ElysiumX² Post-Quantum Certbot (`v1.0.0`)

**ElysiumX² Domain Verification & Cryptographic Certificate-Firewall**: a free, open-source, non-destructive Linux post-quantum (`ML-KEM-1024` / `ML-KEM-768` + `ML-DSA-65` + Schnorr ZK-PoK) TLS wrapper with a friendly ephemeral HTTPS setup wizard, made for [ElysiumX² Browser](https://github.com/mickpister/elysiumx2-browser).

> **New here? Start with the [GitHub Wiki](https://github.com/mickpister/elysiumx2-pqc-certbot/tree/main/docs/wiki).** It explains everything in plain English, like talking to a curious beginner, and it includes **150 Questions & Answers**.

---

## Table of Contents

- [What is this, in plain English?](#what-is-this-in-plain-english)
- [The GitHub Wiki (read this for the full story)](#the-github-wiki-read-this-for-the-full-story)
- [Built-in Help: `--help` and the GUI Help drawer](#built-in-help---help-and-the-gui-help-drawer)
- [Taproot-Style Single-Key ECDSA P-384 Merge (`ELYSIUMX2-MERGE-V1`)](#taproot-style-single-key-ecdsa-p-384-merge-elysiumx2-merge-v1)
- [Cryptographic Certificate-Firewall](#cryptographic-certificate-firewall)
- [Zero-Port Unix Domain Socket Runtime](#zero-port-unix-domain-socket-runtime-zero-plesk--cpanel-conflicts)
- [Ephemeral HTTPS Setup & Modify Wizard](#ephemeral-https-setup--modify-wizard)
- [No Existing TLS Certificate? Automatic ECDSA P-384 Bootstrap](#no-existing-tls-certificate-automatic-ecdsa-p-384-bootstrap)
- [Parallel IPv6 Authorization & Strict IPv6 Auto-Detection Gate](#parallel-ipv6-authorization--strict-ipv6-auto-detection-gate-v201)
- [Hybrid PQC + optional IPFS Cybersecurity Lock](#hybrid-pqc--optional-ipfs-cybersecurity-lock-8-phase-flow)
- [Optional ElysiumX² Port Shield](#optional-elysiumx-port-shield)
- [100% v1 & v2 Reverse Compatibility](#100-v1--v2-reverse-compatibility)
- [CLI Reference](#cli-reference)
- [Development & Testing](#development--testing)

---

## What is this, in plain English?

Imagine your website is a house, and its HTTPS certificate is the lock on the front door. A normal lock proves the house has the right name on it. But if someone copies the key, they could pretend to be your house from somewhere else.

**ElysiumX² Certbot adds a smarter lock.** It writes down *which addresses* and *which doors (ports)* your website is allowed to live at, and it signs that list with strong math called **post-quantum cryptography**. Post-quantum means the math is designed to stay safe even when very powerful quantum computers arrive in the future.

Here is what that means for you:

- **It is free.** There is no monthly plan, no paid tier, and no account to sign up for.
- **It is open source.** Anyone can read the code and check that it does what it says.
- **It does not break anything.** Your existing certificate stays exactly where it is. Normal browsers like Chrome, Safari, Firefox and Edge keep working as before.
- **It does not sit in the middle.** Your visitors talk to *your* server. No outside company needs to open and read your visitors' traffic.
- **It can stop bot floods politely.** The optional **ElysiumX² Port Shield** slows down strangers who knock too many times, without ever asking real people to click "Are you a human?" pictures.

You do not need to be a cryptography expert. The setup wizard walks you through every step on screen, and the built-in Help explains every word.

In short, ElysiumX² Certbot is a piece of **open-source cybersecurity** tooling for **Linux server security**: a **free SSL/TLS certificate wrapper** built on **post-quantum cryptography**, using **NIST FIPS 203 ML-KEM** key establishment and **NIST FIPS 204 ML-DSA-65** signatures, with **TLS 1.3 hybrid PQC** (**X25519MLKEM768**) and **ECDSA P-384** certificates for **reverse-compatible HTTPS**. Its **endpoint certificate firewall** ties protection to your real IP addresses and ports, the optional **IPFS cybersecurity lock** adds a public anchor, and the optional **ElysiumX² Port Shield** is a **DDoS handshake rate limiter** that delivers **zero-CAPTCHA bot protection**. Many site owners use it as a self-hosted **Cloudflare alternative** that never decrypts visitor traffic. Its cross-distro **Ubuntu / RHEL / Fedora / Debian / Alpine TLS automation** detects your system, finds any existing certificate, and can create a new ECDSA P-384 certificate when none exists.

---

## The GitHub Wiki (read this for the full story)

The exhaustive documentation lives in the **[ElysiumX² Certbot Wiki](https://github.com/mickpister/elysiumx2-pqc-certbot/tree/main/docs/wiki)**:

| Wiki page | What you will find there |
| --- | --- |
| [Home](https://github.com/mickpister/elysiumx2-pqc-certbot/tree/main/docs/wiki) | A welcoming plain-English overview and a map of every Wiki page. |
| [Editorial: Ending Cybersecurity Gatekeeping](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/Editorial-Ending-Cybersecurity-Gatekeeping.md) | A 15-paragraph plain-English editorial on why strong cybersecurity should be free and open, and how ElysiumX² Port Shield stops bots without "Are you a human?" puzzles. |
| [Port Shield vs. Cloudflare Comparison](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/Port-Shield-vs-Cloudflare-Comparison.md) | An exhaustive, honest feature-by-feature table comparing ElysiumX² Certbot + Port Shield with Cloudflare Free, Pro, Business and Enterprise. |
| [Commercial Certificate Authorities Comparison](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/Certificate-Authorities-Comparison.md) | A short plain-English look at VeriSign (now part of DigiCert) and other top commercial Certificate Authorities, their typical yearly prices, and what ElysiumX² Certbot adds for $0 forever. |
| [150 Questions and Answers](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/150-Questions-and-Answers.md) | 150 numbered, plain-English questions and answers in seven chapters. |
| [CLI and GUI Reference](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/CLI-and-GUI-Reference.md) | Every command, flag, wizard screen and generated file explained. |

---

## Built-in Help: `--help` and the GUI Help drawer

You do not need internet access to get help. ElysiumX² Certbot carries its own guide.

**In the terminal:**

```bash
elysiumx2-pqc-certbot --help              # the full plain-English reference
elysiumx2-pqc-certbot -h                  # the same thing, shorter to type
elysiumx2-pqc-certbot help port-shield    # help about one topic
elysiumx2-pqc-certbot --help ipfs         # topics also work after --help
elysiumx2-pqc-certbot verify --help       # asking a command for help shows its topic
```

Help topics: `setup`, `modify`, `wrapper`, `status`, `shred`, `port-shield`, `ipfs`, `firewall`, `tls`, `leaf-cert`, `ipv6`, `keys`, `troubleshooting`.

**In the wizard:** click the **"? Help & Plain-English Guide"** button in the bottom-right corner. A drawer slides open with a search box and tabs for *Quick Start*, *ElysiumX² Port Shield*, *IPFS Cybersecurity Lock*, *IPv6 & Endpoint Firewall*, *TLS 1.3 Reverse Compatibility* and *Offline Key Custody*, plus links to the Wiki. Wiki links open in a new tab, so your wizard session stays open.

---

## No Existing TLS Certificate? Automatic ECDSA P-384 Bootstrap

Think of an HTTPS certificate as the ID card your website shows to visitors. Until now, ElysiumX² Certbot wrapped the certificate a server already had. But what if a brand-new server has **no certificate at all**? Then there is nothing to wrap.

**Now ElysiumX² Certbot builds one for you, and then wraps it.**

**Step 1 — Look everywhere, on every kind of Linux.** Before asking you anything, Certbot reads `/etc/os-release` to learn which Linux you run: **Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux, CentOS, Fedora, SUSE / openSUSE, Arch Linux or Alpine Linux**. It knows each family's package manager (`apt`, `dnf`, `yum`, `zypper`, `pacman`, `apk`) and each family's favourite certificate folders. Then it scans all of them:

- `/etc/letsencrypt/live/<domain>/fullchain.pem`
- `/etc/ssl/certs/` and `/etc/ssl/private/` (Debian / Ubuntu / SUSE / Arch / Alpine)
- `/etc/pki/tls/certs/` and `/etc/pki/tls/private/` (RHEL / Rocky / AlmaLinux / CentOS / Fedora)
- `/etc/nginx/ssl/`, `/etc/apache2/ssl/`, `/etc/httpd/ssl/`
- Caddy's certificate storage (`/var/lib/caddy/.local/share/caddy/certificates/`)
- `/etc/elysiumx2-pqc/tls/<domain>/fullchain.pem` (certificates Certbot built earlier)
- The Nginx (`ssl_certificate`) and Apache / httpd (`SSLCertificateFile`) configuration files themselves

It matches certificates to your domain by the names written inside them (SANs), including wildcards. This scan only reads; it changes nothing.

**Step 2 — If no certificate is found for your domain**, Screen 2 of the setup wizard shows the **"No Existing TLS Certificate Detected"** panel with two one-click paths:

1. **Free Publicly Trusted ECDSA P-384 + ElysiumX² PQC Wrap** — *recommended for public websites.* Certbot uses its **built-in ElysiumX² native free public-CA issuance (Let's Encrypt)** to get a real, maximum-strength, publicly trusted ECDSA P-384 certificate. It works out of the box on every Linux distribution: there is **no external `certbot` package to install** and no third-party library, because the issuer is written with Node.js built-in modules only. Chrome, Safari, Firefox and Edge show **no warnings**, and ElysiumX² Browser shows the **Green Lock**. You tick a box to agree to the Let's Encrypt Terms of Service (email optional). **Let's Encrypt free HTTP-01 domain verification** runs either in zero-downtime *webroot* mode (the check file is placed in your website folder, auto-detected from Nginx, Apache or Caddy) or with a temporary built-in responder on port 80. An optional *staging / dry-run* mode is available for testing. The certificate is saved to `/etc/elysiumx2-pqc/certs/<domain>/` and **renews automatically in a lifetime-synchronized window** (14 days before expiry for a 90-day Let's Encrypt certificate, 30 days for 180-day certificates, and 45 days for 365-day+ certificates). From the terminal: `sudo elysiumx2-pqc-certbot issue-public --domain example.com --agree-tos`.
2. **Standalone Self-Signed ECDSA P-384 + ElysiumX² PQC Wrap** — *offline / localhost / LAN-only fallback, zero external CA.* Certbot creates the certificate locally in about one second, with names for your domain, subdomains and IP addresses (IPv4 and IPv6), and saves the private key with `0600` permissions. It is valid for 365 days by default (730 days maximum). **ElysiumX² Browser shows the full Green Lock**, because it checks the certificate against your DNS / IPFS anchor instead of a CA list. Ordinary browsers show their standard self-signed warning, so this path is ideal for sovereign or ElysiumX²-native servers, private services and testing.

If free public issuance cannot run (the server is offline, or port 80 is blocked), the wizard explains why and offers the standalone path as a fallback. If you skip the panel, activation still creates a standalone **ECDSA P-384** certificate automatically, never a weaker one.

The wizard does all of this through `POST /api/bootstrap-leaf` with `{ mode: 'self-signed' | 'public-free', domain, allowedHosts, boundIpv4, boundIpv6, email?, agreeTos?, staging?, webroot?, challengeMode? }`, so you never have to leave the page. Run `elysiumx2-pqc-certbot help leaf-cert` for the terminal guide.

---

## Taproot-Style Single-Key ECDSA P-384 Merge (`ELYSIUMX2-MERGE-V1`)

A normal HTTPS private key only proves *which name* a website has. The optional **Taproot-style single-key merge** goes further: it mathematically welds your **domain + IP address + port + post-quantum keys** into **ONE single ECDSA P-384 private key** *before* the certificate is signed. The idea comes from elliptic-curve key "tweaking", the same math Bitcoin Taproot uses.

**How it works, step by step:**

1. Certbot picks a random base key `d0` and computes its public point `Q0 = d0·G` on NIST P-384.
2. It hashes everything you want to lock in into one *tweak* number `t = SHA-384("ELYSIUMX2-MERGE-V1" | Q0 | domain | IPv4 | IPv6 | port | SHA-256(ML-DSA-65 public key) | SHA-256(ML-KEM-768 public key)) mod n`.
3. It merges them into **one single private key** `d_merged = (d0 + t) mod n`, whose public key is `Q_merged = d_merged·G = Q0 + t·G`.
4. It **immediately zeroizes and deletes the unfettered base key `d0`**. `d0` is never written to disk and never returned. Only the one merged key remains, saved as a standard PKCS#8 `privkey.pem`.
5. **Let's Encrypt signs `Q_merged` directly** (or the standalone generator signs it for offline use). The result is a completely ordinary, publicly trusted ECDSA P-384 certificate.
6. The public merge metadata is saved as `taproot-merge.json` and published as the additive `taproot_merge` object in `/.well-known/elysiumx2-pqc`. **ElysiumX² Browser** reads the live TLS leaf public key `Q_TLS` from the handshake, recomputes `t` from the **actual** domain, IP, port and post-quantum keys it sees, and checks the curve equation `Q0 + t·G == Q_TLS`. If the certificate was copied to another IP or port, or the domain or a post-quantum key was swapped, the equation fails and the browser fails closed (Red Lock).

**100% reverse compatible.** Chrome, Safari, Firefox and Edge see a normal ECDSA P-384 certificate and need no changes. Existing servers and certificates without `taproot_merge` keep working exactly as before, because the field is only added when a merged key is used. Earlier ElysiumX² browsers simply ignore the extra field. No IPFS is required; IPFS anchoring stays optional.

**Threat-model note — what Taproot merge stops, and what requires hardware key sealing.** The merged certificate carries your domain, IP, port and post-quantum identity *inside* its public key, so the curve check `Q0 + t·G == Q_TLS` **blocks relocation and re-binding cold**: even if an attacker steals `privkey.pem` and `fullchain.pem`, they cannot use the certificate on any other IP address, port, domain, or with substituted post-quantum keys — ElysiumX² Browser fails closed immediately (Red Lock). What if an attacker gains root access on the live server itself *and* simultaneously hijacks your Wi-Fi or routing to impersonate the server's exact legitimate IP and port with the stolen merged key (`d_merged`) and active child keys? Because `t` is computed from public parameters, deleting `d0` prevents accidental misuse of an unbound base key rather than stopping someone who already holds `d_merged` on the real IP and port; defending against local root key extraction requires sealing private keys in hardware (HSM / TPM 2.0) and revoking/rotating compromised keys. Ordinary browsers still rely on the domain name and the CA signature, which is why the domain stays part of the merge and why DNS anchoring remains valuable.

From the terminal: `sudo elysiumx2-pqc-certbot issue-public --domain example.com --agree-tos --taproot-merge --ipv4 203.0.113.10 --port 443`, and `elysiumx2-pqc-certbot taproot-merge --domain example.com --cert <fullchain.pem> --ipv4 203.0.113.10 --port 443` to re-check the curve equation. In the wizard, tick **Taproot-style single-key ECDSA P-384 merge** in the "No Existing TLS Certificate Detected" panel.

---

## Cryptographic Certificate-Firewall

Standard X.509 certificates only bind a domain name. If a traditional key is stolen, an attacker can serve it from **any** IP address on **any** TCP port.

**ElysiumX² Certbot turns your certificate itself into a cryptographic endpoint firewall:**
- Embeds `(root_domain, allowed_hosts/subdomains, bound_ips/CIDRs, bound_ports, scope: SESSION_AUTH_ONLY)` directly inside the signed **Tier-2 Child Certificate** (`ep_sha3`) and exposes it in `/.well-known/elysiumx2-pqc`.
- Mixes `SHA3-256(root_domain || url_host || peer_ip || peer_port || pk_TLS || nonce)` into both the live Fiat-Shamir Schnorr `zk-challenge` proof and the per-session `K_sess` hybrid key derivation.
- **Auto-detects** server IPv4/IPv6 addresses, web ports (`80`, `443`), control panel ports (**Plesk** `8443`/`8880`, **cPanel/WHM** `2082`/`2083`/`2086`/`2087`, **DirectAdmin** `2222`, **Webmin** `10000`), and offers preset/custom encrypted **RPC & API ports** (`8444`, `9443`, `8545`, `8546`, `50051`, `3000`, `8000`, `8080`, `465`, `587`, `993`, `995`).
- Any handshake arriving on an unauthorized host, unauthorized port, or unauthorized IP (when `endpoint_ip` is supplied by the client, alongside the ElysiumX² Browser's client-side peer-IP and Taproot verification) fails closed immediately (**Red Lock** + session key zeroization).

In plain English: even if somebody stole a copy of your certificate, it would not work from the wrong address or the wrong door.

---

## Zero-Port Unix Domain Socket Runtime (Zero Plesk / cPanel Conflicts)

By default, the unprivileged runtime responder listens on a **Unix Domain Socket** (`/run/elysiumx2-pqc/wrapper.sock`). A Unix socket is like a private pipe inside your server. It occupies **zero TCP ports**, which eliminates all port `8443` Plesk or control-panel collisions. Ready-to-include reverse-proxy snippets are generated automatically for **Nginx**, **Apache / httpd**, and **Caddy**, alongside a hardened `systemd` unit running as a dedicated static unprivileged user/group (`User=elysiumx2-pqc`, `Group=elysiumx2-pqc`, `SupplementaryGroups=` auto-detected for `www-data`/`nginx`/`apache`/`httpd`/`caddy`, `ReadWritePaths=` including `/var/log/elysiumx2-pqc` for Port Shield logs, `InaccessiblePaths=/etc/letsencrypt/live ...`) plus `elysiumx2-pqc.sysusers.conf` and `elysiumx2-pqc.tmpfiles.conf` templates (`elysiumx2-pqc-certbot provision-user`).

If a TCP localhost port is explicitly requested, it defaults to non-Plesk high port `127.0.0.1:41943`.

---

## Ephemeral HTTPS Setup & Modify Wizard

"Ephemeral" means temporary. The wizard only runs while you are setting things up, and then it cleans up after itself and shuts down.

### First-Run Setup (Port `9598`)
```bash
npx elysiumx2-pqc-certbot wizard
```
1. Launches a **single-session HTTPS wizard daemon on port `9598`** (auto-stepping `9598–9608` if busy) with a **throwaway self-signed TLS certificate** (completely separate from the Tier-1 Parent Root key) and a **256-bit one-time session token** printed only in your SSH terminal (plus a 1-line `ssh -L` tunnel command).
2. **Screen 1 — Auto-Discovery:** Select deployment mode (`Wrap Existing TLS`, `Standalone Self-Certified PQC`, or `Dual Mode`), verify detected IPv4/IPv6 addresses (with CDN proxy detection), and choose authorized web, control-panel, and encrypted RPC ports.
3. **Screen 2 — Domains, Subdomains & Transport:** Configure root domain, subdomain/wildcard policy, Unix Domain Socket vs. custom localhost port, `ML-KEM-1024` / `ML-KEM-768`, and optional Linux **TPM 2.0** (`/dev/tpmrm0`) hardware key protection.
4. **Screen 3 — Consolidated Two-Gate ElysiumX² DNS Verification (2-Hour Window):**
   - Displays **Gate 1** (`_elysiumx2-verify.<root_domain>`) and **Gate 2** (`_elysiumx2-pqc.<root_domain>`) side-by-side with one-click Copy buttons.
   - Polls **15 independent external DNS resolvers** every 15 seconds and provides pre-filled verification links to **MXToolbox TXT Lookup**, **DNSChecker**, and **Google Admin Toolbox Dig**.
   - Pinned session lock warning (**do not close, refresh, or navigate away**; leaving or letting the 2-hour timer expire immediately terminates the daemon and wipes temporary keys).
   - The **Next** button remains strictly locked until **both Gate 1 and Gate 2** achieve resolver quorum.
5. **Screen 4 — Tier-2 Issuance & Live Green-Lock Self-Test:** Signs the Endpoint-Bound Tier-2 Child Certificate, writes zero-parent-key runtime configs & web-server snippets, and runs a live local Green-Lock + v1 backward-compatibility self-test.
6. **Screen 5 — USB-Portable `.py` Parent Bundle & 450-Second Auto-Scrub:**
   - Warns that the issued Tier-2 child certificate is **cryptographically locked** to its bound IPs, ports, and domains. You must download `elysiumx2-parent-<domain>-<id>.py` now to authorize future modifications.
   - Includes a **Download** button, SHA-256 checksum, **Auto-Copy Toggle** for headless/CLI admins, anti-rename security warning, and required confirmation checkbox.
   - Upon confirmation, or when the **450-second timer hits `0`**, the daemon multi-pass shreds the `.py` file, zeroes Tier-1 parent root keys in RAM, shreds the temporary port `9598` TLS certificate, and shuts down.

### Modify Mode (Auto-Detected Existing Child Cert — Distinct Port `9599–9699`)
Re-running `elysiumx2-pqc-certbot wizard` on a server with an active Tier-2 child certificate automatically launches **Modify Mode** on a **fresh, distinct random ephemeral port in `9599–9699`** (never reusing `9598`) with a strict **10-minute (600-second) upload/authentication timeout**:
- **Method A — Air-Gapped Copy-Paste (Recommended):** Generate an unsigned change request, sign it offline from your USB drive with `python3 elysiumx2-parent-<domain>-<id>.py sign` (pure Python 3 stdlib, zero pip dependencies), and paste the signed response back. Your parent `.py` file never touches the server again.
- **Method B — Temporary Upload → Modify Actions Panel:** Upload your `.py` file (or search `/tmp/elysiumx2-parent-upload/` and authenticate with a found file). The uploaded `.py` is multi-pass shredded from disk immediately after authentication; the parent key is held only in RAM for this ephemeral session. The wizard then opens the interactive **Modify Actions Panel** (never leaving you hanging after authentication):
  - **Add / Edit IPv4 Addresses**
  - **Add / Edit Subdomains / URLs**
  - **Add / Edit IPv6 Authorization** (gated by live IPv6 detection, see below)
  - **Add / Edit Authorized Ports (incl. RPC)**
  - **Rotate Tier-2 Child Certificate**

  Each action re-signs the updated Endpoint-Bound Tier-2 Child Certificate with your parent `.py` root key, writes the new delegation (the live Unix-socket responder picks it up automatically on its next request), writes the updated DNS TXT anchor(s) to `dns-anchor.txt`, and lets you apply further actions. **Finish & Zeroize Parent Key** zeroes the parent key in RAM, wipes the temporary daemon TLS certificate and shuts the modify daemon down.
- If no valid parent authentication completes within **600 seconds**, the daemon immediately scrubs its temporary TLS cert, wipes any partial upload, and terminates.

---

## Parallel IPv6 Authorization & Strict IPv6 Auto-Detection Gate (v2.0.1)

IPv6 is the newer kind of internet address. ElysiumX² only lets you protect IPv6 addresses if your server and your domain really use IPv6.

**Auto-detection (`ipv6Status`)** inspects, on both First-Run and Modify Mode:
- **Global routable IPv6 addresses** on host interfaces (excluding `::1` loopback and link-local `fe80::/10`),
- the root domain's **`AAAA`** DNS records,
- active **`tcp6`** listening ports bound on IPv6 (`/proc/net/tcp6` + `ss -6 -tulpn`).

It returns `ipv6Status: { detected, globalAddresses, aaaaRecords, tcp6Ports, reason }`. `detected` is `true` only when the host has a global IPv6 address **and** the root domain publishes an `AAAA` record.

**If IPv6 is NOT detected**, the First-Run and Modify Mode GUIs display:

> No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.

and adding IPv6 addresses / IPv6 authorization is **strictly barred**: the IPv6 toggle, inputs and the Modify Actions "Add / Edit IPv6 Authorization" button are disabled in the UI, and the wizard API rejects any IPv6 authorization request server-side with **HTTP `400`**.

**If IPv6 IS detected**, you can enable **Parallel IPv6 Authorization**:
- Detected global IPv6 addresses and `tcp6` listening ports are auto-selected.
- Gate 2 gains a parallel IPv6 check inside the same 2-hour DNS verification screen: the domain's **`AAAA`** record must match the bound IPv6 address(es), and the IPv6-specific TXT binding must propagate:
  ```
  _elysiumx2-pqc-v6.<root_domain> IN TXT "v=elysiumx2-pqc-v2-ipv6; ipv6_sha3=<ep_v6_sha3>; tcp6_ports=<csv>; child_dsa_sha3=<hash>"
  ```
  Both are checked across the 15 external DNS resolvers, with Copy buttons and MXToolbox / DNSChecker / Google Dig links. **Next stays locked until Gate 1, Gate 2, the AAAA match and the `_elysiumx2-pqc-v6` TXT all verify.**
- The verified IPv6 addresses and `tcp6` ports are signed into the Endpoint-Bound Tier-2 Child Certificate as `endpoint_firewall.bound_ipv6`, `endpoint_firewall.bound_tcp6_ports` and `endpoint_firewall.ep_v6_sha3`, so IPv6 connections get the same cryptographic certificate-firewall in parallel with IPv4 (unauthorized IPv6 addresses or tcp6 ports fail closed).
- IPv4-only policies keep the exact v2.0.0 canonical form and `ep_sha3`, so existing v1/v2 deployments remain 100% compatible. The offline `.py` parent signer preserves the IPv6 fields when signing air-gapped change requests.

---

## Hybrid PQC + optional IPFS Cybersecurity Lock (8-phase flow)

The first-run wizard offers **Start 8-Phase Hybrid PQC Flow (Gate 1 first)** on Screen 2:

1. Policy: Certificate-Firewall scope, validity lifetime (90 days / 1 year / 2 years hard cap), optional private-port salted hashing, optional IPFS Cybersecurity Lock (OFF by default, requires acknowledging the experimental key-custody warning), and optional **ElysiumX² Port Shield**.
2. Gate 1 `_elysiumx2-verify.<domain>` ownership proof. No keys are generated before it passes.
3. In-RAM hybrid Tier-1 Parent Root (ECDSA P-256 + NIST FIPS 204 ML-DSA-65), Tier-2 child key, canonical Signed IPFS Anchor and local CIDv1.
4. Outbound-only pinning (Pinata + Filebase, or manual upload) with independent gateway read-back; pinner tokens zeroized afterwards.
5. Gate 2 `_elysiumx2-pqc.<domain>` atomic TXT (adds `ipfs_cid`, `ipfs_exp`, `ipfs_epoch` when the lock is enabled).
6. Export `parental_root_private_key.py` (offline hybrid signer, `successor` command for `prev_cid` chaining) with the 450-second auto-scrub.
7. Activate the Unix-socket responder (`/.well-known/elysiumx2-anchor` mirror), shred, zeroize, shut down.

`elysiumx2-pqc-certbot tls13-compat` prints TLS 1.3 `X25519MLKEM768` + ECDSA P-384 reverse-proxy snippets for Nginx, Apache and Caddy. See `CRYPTO_AUDIT.md` for the wire spec.

---

## Optional ElysiumX² Port Shield

**ElysiumX² Port Shield** is an optional server-side handshake rate limiter (OFF by default) that protects the post-quantum handshake endpoints from CPU-exhaustion floods. It needs no browser changes.

**Plain English:** think of a doorman who counts how many *new* strangers knock on each door every minute. If one stranger knocks too many times, the doorman stops answering that stranger for a little while. Visitors who are already inside are not bothered, and nobody is asked to solve a puzzle.

- **Wizard toggle:** Phase 1 shows *Enable ElysiumX² Port Shield* next to the IPFS Cybersecurity Lock toggle, with a **Max handshakes / port / min** input (default `15`, range 1–600) and the auto-detected host firewall (`ufw` / `firewalld` / `nftables`). The choice is saved as `port_shield` in `wrapper.json` and loaded by `serve`.
- **What is counted:** only *new* unauthenticated `POST /.well-known/elysiumx2-pqc/handshake` and `POST /.well-known/elysiumx2-pqc/zk-challenge` inquiries, keyed on `(canonical client IP, target port)`. Requests carrying an active verified `sid` use a fast path and do not consume the budget, so fast-clicking users are not delayed. Lower limits mean tighter security; higher limits suit heavy shared-NAT traffic.
- **Bound ports:** a target port outside the signed `bound_ports` set is rejected with `403 port_not_bound` before any ML-KEM / ML-DSA / P-256 math runs. Blocked inquiries get `429` with a `Retry-After` header and `{ error, retry_after_sec, shield: "elysiumx2-port-shield" }`.
- **Strikes & bans:** exceeding the limit, or sending malformed or invalid cryptographic requests, adds a strike. After `strikeThreshold` (default 3) the `(IP, port)` pair is banned in memory for `banMinutes` (default 10), and one fail2ban-parseable line (`<ISO> ELYSIUMX2-PORT-SHIELD-BAN ip=<ip> port=<port> reason=<reason> ttl=<sec>`) is appended to the ban log. The limiter is a bounded LRU (10,000 keys by default), so rotating botnet IPs cannot exhaust memory. IPv4 and IPv6 addresses are canonicalized (full RFC 4291 form, `::ffff:` mapped addresses unwrapped).
- **Firewall snippets:** when enabled, the completion screen shows an isolated `table inet elysiumx2_port_shield` nftables snippet scoped to the bound ports, a fail2ban filter + jail (`banaction` chosen from the detected firewall), and Nginx/Caddy `limit_req` snippets for `/.well-known/elysiumx2-pqc/`. These are generated for review only: they never touch SSH port 22, never flush the ruleset, and never disable `ufw` or `firewalld`.
- **Discovery:** `GET /.well-known/elysiumx2-pqc` reports the non-sensitive `port_shield: { enabled, max_handshakes_per_min }`.

Want the full story, including how Port Shield compares with paid services? See the Wiki pages [Editorial: Ending Cybersecurity Gatekeeping](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/Editorial-Ending-Cybersecurity-Gatekeeping.md) and [Port Shield vs. Cloudflare Comparison](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/Port-Shield-vs-Cloudflare-Comparison.md).

---

## 100% v1 & v2 Reverse Compatibility

- **Non-ElysiumX² browsers (Chrome, Safari, Firefox, Edge):** Standard HTTPS passthrough remains completely untouched.
- **ElysiumX² v1 browsers:** Full `elysiumx2-pqc-v1` Maroon Lock / Green Lock wire compatibility.
- **ElysiumX² v2 browsers:** Full `elysiumx2-pqc-v2` Green Lock with Endpoint-Bound Tier-2 Child Delegation, Schnorr ZK-PoK, 15-DNS anchor verification, and AEAD tunnel.

---

## CLI Reference

```bash
# Show the built-in plain-English help (or: -h, help <topic>, --help <topic>)
elysiumx2-pqc-certbot --help

# Launch the interactive ephemeral HTTPS Setup / Modify Wizard
elysiumx2-pqc-certbot wizard [--port 9598] [--state-dir /etc/elysiumx2-pqc]

# Auto-detect OS, web servers, control panels, IPs, listening ports, TPM 2.0 & certificates
elysiumx2-pqc-certbot detect [--json]

# Non-interactive wrap with Unix Domain Socket & Endpoint Firewall policy
elysiumx2-pqc-certbot wrap \
  --cert /etc/ssl/certs/example.pem \
  --key /etc/ssl/private/example.key \
  --domain example.com \
  --ips 203.0.113.10 \
  --ports 80,443,8443,8545 \
  --subdomains www.example.com,api.example.com \
  --upstream http://127.0.0.1:80 \
  --socket /run/elysiumx2-pqc/wrapper.sock

# Run the unprivileged zero-parent-key PQC responder
elysiumx2-pqc-certbot serve --config /etc/elysiumx2-pqc/wrapper.json

# Verify live endpoint (directly over HTTPS or behind Nginx/Apache/Caddy TLS termination)
elysiumx2-pqc-certbot verify --url https://example.com

# Print TLS 1.3 reverse-compatibility snippets
elysiumx2-pqc-certbot tls13-compat
```

Every command and flag is explained in the [CLI and GUI Reference](https://github.com/mickpister/elysiumx2-pqc-certbot/blob/main/docs/wiki/CLI-and-GUI-Reference.md).

---

## Development & Testing

```bash
npm install
npm run typecheck
npm test
npm run build
```

## License

See [LICENSE](LICENSE).

---

## Protected Backup Custody, Staged Air-Gapped IPFS Cutover & Synchronized Renewal

- **RAM-Only Zero-Retention Parent Key & Protected `*-downloaded.py` Filename:** During first-run activation, the Tier-1 parent bundle is held **only in a mutable RAM `Buffer`** (never written to disk-backed `/tmp`), and the hard **450-second** auto-scrub timer starts immediately upon activation (with download-in-flight protection up to 15s grace). Clicking **Download** automatically assigns the protected filename `parental_root_private_key-<domain>-<fp8>-downloaded.py` and opens a GUI modal warning not to rename it. Every Certbot shred/scrub helper enforces a hard scrub-exclusion guard (`isProtectedBackupFilename`) that refuses to overwrite or delete any `*-downloaded.py` file, and `POST /api/confirm-scrub` requires a 3-part proof gate (completed download + exact `-downloaded.py` filename + exact SHA-256). Modify Mode likewise enforces a strict 450-second post-auth hard timer in RAM.
- **Staged Air-Gapped & Upload IPFS Cutover (with Crash-Recoverable Promotion Journal):** When modifying IPs, ports, or hostnames on an IPFS-locked domain, lower your `_elysiumx2-pqc` DNS TXT TTL beforehand (e.g. 60–300 seconds) to minimize any brief DNS propagation overlap window between visitors seeing new DNS and cached DNS. Run `python3 parental_root_private_key-<domain>-<fp8>-downloaded.py stage-cutover --request unsigned.json --current ipfs-anchor.json --validity-days 90` offline to sign a matched pair (staged delegation + `epoch + 1` IPFS successor anchor carrying the updated `ep_sha3`, `ep_v6_sha3`, and `subdomains`), then paste the full bundle into the wizard (or use Method B upload, which stages both files together). Live files stay untouched while you pin to IPFS and publish DNS; Gate B (`/api/modify/promote-staged`, resumable on a later run without the parent key) re-verifies every shared field and executes a journaled rename sequence with automatic startup crash recovery.
- **Complete Auto-Detecting Re-Run Wizard:** Re-running Certbot on an existing server reads `leaf-cert.pem`, `wrapper.json`, `child-delegation.json`, `renewal.json`, `taproot-merge.json`, `ipfs-lock-state.json`, Port Shield config, and any pending staged cutover — auto-populating every previous selection and prompting for the expected `*-downloaded.py` backup (or air-gapped JSON).
- **Taproot `ML-KEM-1024` Coherence Lock:** Taproot single-key merge defaults to `ML-KEM-1024` (matching the policy default), refuses to silently overwrite an existing `server-keyring.json` on KEM suite mismatch, verifies `taproot-merge.json` hashes against `server-keyring.json` before activation, and warns when signed subdomains (such as `www.`) differ from the Taproot bound hostname.
- **Lifetime-Synchronized Renewal, Automatic Reloads & Server Notifications:** `renew-public` checks daily and renews inside a lifetime-synchronized window (**14 days** before expiry for 90-day Let's Encrypt certs, **30 days** for 180-day, **45 days** for 365-day+), atomically refreshes `stateDir/leaf-cert.pem`, reloads the active web server (`nginx`, `apache2`, `httpd`, `caddy`, `haproxy`) plus `elysiumx2-pqc.service`, and emits structured renewal & offline-signing alerts to `/var/log/elysiumx2-pqc/renewal-alerts.log`, syslog/journald (`logger`), and local server mail (`sendmail`/`mail`).

---

## DNIS High-Level ZK-TLS Padlock Integration

ElysiumX² PQC Certbot natively issues, renews, and verifies **DNIS High-Level ZK-TLS v2** certificates for distributed ElysiumX² nodes (`elysium://label.nodeId.elysium`, `dnis://label.nodeId`, `elysium-irc://label.nodeId.elysium`, `gopher://label.nodeId`, `elysium:label.nodeId`, and bare `label.nodeId`), completely independent of external CAs or ICANN domains.

- **Canonical Address Normalization:** Normalizes every address variant to `<label>.<14-char-base58>` (preserving exact Base58 `nodeId` case and excluding `.elysium` from all signed transcripts).
- **Identity & Signed Container Role Binding:** Signs the normative `ElysiumX2/HighLevelZkTLS/TBS/v2` transcript with both an ECDSA P-384 leaf key and the node's hybrid Ed25519 + FIPS 204 ML-DSA-65 identity key, committing to the 512-bit IC fingerprint, dual-matched 8×32-bit PCH, genesis-anchored Merkle/Fiat-Shamir ZK Acceptance Proof, and the container's signed `ContainerRoleRecord` (`web-server`, `private-desktop`, or `irc-forum`; `public` or `private`).
- **Per-Target Fail-Closed Verification:** Any verification failure affects only that single target node (`failClosedScope: "target-only"`). The green padlock and favicon require every check (`ecdsaP384Valid`, `hybridBindingValid`, `dualMatchValid`, `icPinValid`, `timeWindowValid`, `zkRollupSettled`, `roleBindingValid`) to pass and the role digest to be pinned against the target's verified current role record.

```bash
# Issue a role-bound DNIS ZK-TLS v2 certificate against a live local dnis-container
elysiumx2-pqc-certbot dnis-issue \
  --container-url http://127.0.0.1:17777 \
  --address elysium://maxim.KUz9JL2g3AFo1F.elysium \
  --state-dir ~/.elysiumx2-dnis/maxim \
  --out ~/.elysiumx2-dnis/maxim/zktls-cert.json \
  --key-out ~/.elysiumx2-dnis/maxim/zktls-leaf.key.pem \
  --json

# Renew with ECDSA P-384 leaf key rotation and sequence chaining
elysiumx2-pqc-certbot dnis-renew \
  --cert ~/.elysiumx2-dnis/maxim/zktls-cert.json \
  --state-dir ~/.elysiumx2-dnis/maxim \
  --json

# Verify for browser green padlock / favicon (exit 0 = green, 2 = amber, 1 = red)
elysiumx2-pqc-certbot dnis-verify \
  --container-url http://127.0.0.1:17777 \
  --address elysium://maxim.KUz9JL2g3AFo1F.elysium \
  --role-record ~/.elysiumx2-dnis/maxim/container-role.json \
  --json
```
