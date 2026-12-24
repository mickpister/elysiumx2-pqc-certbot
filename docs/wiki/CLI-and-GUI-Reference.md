# CLI and GUI Reference

This page lists every command, flag, help topic, wizard screen, Help drawer tab and generated file in **ElysiumX² Post-Quantum Certbot v1.0.0**, explained in plain English first and with exact commands for administrators.

The command name is `elysiumx2-pqc-certbot` (also available as `elysiumx2-certbot`).

## 1. Getting help

| Command | What it does |
| --- | --- |
| `elysiumx2-pqc-certbot --help` | Shows the full plain-English help: commands, flags, topics, examples and the Wiki link. |
| `elysiumx2-pqc-certbot -h` | Same as `--help`. |
| `elysiumx2-pqc-certbot help` | Same as `--help`. |
| `elysiumx2-pqc-certbot help <topic>` | Shows help for one topic. |
| `elysiumx2-pqc-certbot --help <topic>` | Same as `help <topic>`. |
| `elysiumx2-pqc-certbot <command> --help` | Shows the help topic for that command, for example `verify --help` shows `status`. |

### Help topics

| Topic | Aliases | Explains |
| --- | --- | --- |
| `setup` | `first-run`, `wizard`, `install` | First-run setup, step by step. |
| `modify` | `modify-mode` | Changing IPs, ports, subdomains or IPv6 later. |
| `wrapper` | `wrap`, `serve`, `runtime` | The runtime responder, Unix socket and proxy snippets. |
| `status` | `detect`, `verify` | Checking your server and live endpoint. |
| `shred` | `scrub` | How temporary keys and files are destroyed safely. |
| `port-shield` | `portshield`, `shield`, `bots` | ElysiumX² Port Shield. |
| `ipfs` | `ipfs-lock`, `lock` | Optional IPFS Cybersecurity Lock. |
| `firewall` | `certificate-firewall`, `ufw`, `nftables`, `fail2ban` | Endpoint Certificate-Firewall and host firewalls. |
| `tls` | `tls13`, `tls-1.3`, `tls13-compat` | TLS 1.3 reverse compatibility. |
| `ipv6` | `aaaa` | IPv6 detection gate and parallel IPv6 authorization. |
| `keys` | `key`, `custody`, `parent` | Offline key custody and the parent `.py` bundle. |
| `troubleshooting` | `troubleshoot`, `errors` | Common problems and fixes. |

"Setup" and "Modify" are modes of the `wizard` command, and "shred" happens automatically; they are help topics rather than separate commands.

## 2. Commands

### `wizard`

Opens the ephemeral HTTPS Setup / Modify Wizard.

```bash
elysiumx2-pqc-certbot wizard [--port 9598] [--host 0.0.0.0] [--state-dir <dir>] [--root <dir>] [--cert <path>] [--upstream <url>]
```

- First run: Setup Mode on port `9598` (auto-steps `9598–9608` if busy).
- Existing Tier-2 child certificate: Modify Mode on a fresh random port `9599–9699`.
- With no command in an interactive terminal, the wizard starts automatically.

### `detect`

Reports the OS, web servers, control panels, IPv4/IPv6 addresses, listening ports, TPM 2.0 and certificates. Read-only.

```bash
elysiumx2-pqc-certbot detect [--root <dir>] [--state-dir <dir>] [--json]
```

### `wrap`

Non-interactive generation of the wrapper files for an existing certificate.

```bash
elysiumx2-pqc-certbot wrap --cert <path> --upstream <url> [--socket <path> | --listen <host:port>] \
  [--key <privkey.pem>] [--domain <fqdn>] [--ips <ip1,ip2>] [--ports <80,443,8443>] \
  [--subdomains <a,b>] [--valid-days <N>] [--state-dir <dir>] \
  [--kem ML-KEM-768|ML-KEM-1024] [--aead AES-256-GCM|ChaCha20-Poly1305] [--json]
```

`--key` is used once to sign the child delegation and is never stored by the runtime.

### `serve`

Runs the unprivileged, zero-parent-key responder (normally started by systemd).

```bash
elysiumx2-pqc-certbot serve --config /etc/elysiumx2-pqc/wrapper.json
```

### `verify`

Checks a live endpoint and reports TLS protocol, discovery status, `X-ElysiumX2-PQC` header, pk_TLS match, ML-DSA-65 binding, v2 support, child delegation, ZK-PoK challenge, DNS anchor record, ML-KEM handshake and Green-Lock readiness. Exits with code 1 if not Green-Lock ready.

```bash
elysiumx2-pqc-certbot verify --url https://example.com [--insecure] [--json]
```

### `tls13-compat`

Prints TLS 1.3 (`X25519MLKEM768` + ECDSA P-384) snippets for Nginx, Apache and Caddy, plus CSR commands, and optionally checks a certificate or endpoint.

```bash
elysiumx2-pqc-certbot tls13-compat [--socket <path>] [--domain <fqdn>] [--cert <leaf.pem>] [--connect <host:443>]
```

### `issue-public`

Uses the **built-in ElysiumX² native free public-CA issuance (Let's Encrypt)** to obtain a real, publicly trusted **ECDSA P-384** certificate. No external `certbot` package or other dependency is needed on any Linux distribution. Output goes to `<state-dir>/certs/<domain>/fullchain.pem` and `privkey.pem` (`0600`).

```bash
sudo elysiumx2-pqc-certbot issue-public --domain example.com --agree-tos [--san www.example.com] [--email admin@example.com] \
  [--webroot /var/www/html | --standalone] [--staging] [--dry-run] [--http-port 80] [--cert-dir <dir>] [--state-dir <dir>] [--json]
```

| Flag | Meaning |
| --- | --- |
| `--agree-tos` | Required. Confirms you agree to the Let's Encrypt Terms of Service. |
| `--san <names>` | Extra domain names (comma-separated) to include. |
| `--email <email>` | Optional contact email for expiry notices. |
| `--webroot <dir>` | Zero-downtime webroot mode. Without it, the webroot is auto-detected from Nginx / Apache / Caddy configs when possible. |
| `--standalone` | Force the temporary built-in responder on port 80. |
| `--staging` | Use the Let's Encrypt staging service for testing (staging certificates are not trusted by browsers). |
| `--dry-run` | Only print the plan; do not contact Let's Encrypt. |
| `--http-port <port>` | Port for the built-in standalone responder (default 80). |

### `renew-check`

Shows how many days a certificate has left and whether renewal is due using a lifetime-synchronized window (**14 days** before expiry on 90-day Let's Encrypt certificates, **30 days** on 180-day, **45 days** on 365-day+).

```bash
elysiumx2-pqc-certbot renew-check --cert /etc/elysiumx2-pqc/certs/example.com/fullchain.pem [--renew-before-days 30] [--json] [--exit-code]
```

### `help leaf-cert`

Explains what happens when a server has **no existing TLS certificate**, and how cross-distro Linux auto-detection works.

## 2a. Cross-distro TLS auto-detection and zero-certificate bootstrap

- **Distro detection:** `/etc/os-release` is parsed to classify `debian-ubuntu` (apt), `rhel-fedora` (dnf / yum: RHEL, Rocky, AlmaLinux, CentOS, Fedora, Oracle Linux), `suse` (zypper), `arch` (pacman), `alpine` (apk) or `other`.
- **Certificate scan:** `/etc/letsencrypt/live/<domain>/`, `/etc/ssl/certs/` + `/etc/ssl/private/`, `/etc/pki/tls/certs/` + `/etc/pki/tls/private/`, `/etc/nginx/ssl/`, `/etc/apache2/ssl/`, `/etc/httpd/ssl/`, Caddy storage, `/etc/elysiumx2-pqc/tls/<domain>/`, plus Nginx `ssl_certificate` and Apache / httpd `SSLCertificateFile` directives.
- **Wizard panel:** when nothing is found for the domain, Screen 2 shows **"No Existing TLS Certificate Detected"** with:
  1. **Free Publicly Trusted ECDSA P-384 + ElysiumX² PQC Wrap** (built-in ElysiumX² native free public-CA issuance (Let's Encrypt); no external `certbot` package needed; Let's Encrypt free HTTP-01 domain verification via webroot or the built-in port 80 responder; requires agreeing to the Let's Encrypt Terms of Service; optional staging / dry-run; automatic renewal 14 days before expiry with web server + wrapper reload and server mail/syslog alerts).
  2. **Standalone Self-Signed ECDSA P-384 + ElysiumX² PQC Wrap** (offline / localhost / LAN-only fallback; local, instant, 365 days by default, 730 maximum).
- **Public issuance output:** `<state-dir>/certs/<domain>/fullchain.pem` and `privkey.pem` (private key `0600`), by default `/etc/elysiumx2-pqc/certs/<domain>/`. The Let's Encrypt account key is kept in `<state-dir>/account/letsencrypt-account.pem` (`0600`).
- **Standalone output:** `<state-dir>/tls/<domain>/fullchain.pem` and `privkey.pem` (private key `0600`), by default `/etc/elysiumx2-pqc/tls/<domain>/`.

| Wizard endpoint | Purpose |
| --- | --- |
| `GET /api/leaf-detect?domain=<domain>` | Reports whether a TLS certificate exists for the domain, the detected distro, scanned folders, and the free public issuance plan if none exists. |
| `POST /api/bootstrap-leaf` | Body `{ mode: 'self-signed' \| 'public-free', domain, allowedHosts, boundIpv4, boundIpv6, email?, agreeTos?, staging?, webroot?, challengeMode?: 'auto' \| 'webroot' \| 'standalone' }`. Creates the ECDSA P-384 leaf (or runs free public issuance) so it is wrapped at activation. |

## 3. Flags

| Flag | Used by | Meaning | Default |
| --- | --- | --- | --- |
| `--port <n>` | `wizard` | Wizard HTTPS port | `9598` first run |
| `--host <addr>` | `wizard` | Wizard bind address | `0.0.0.0` |
| `--state-dir <dir>` | `wizard`, `detect`, `wrap` | ElysiumX² state folder | `/etc/elysiumx2-pqc` |
| `--root <dir>` | `wizard`, `detect` | Root folder to scan | `/` |
| `--cert <path>` | `wizard`, `wrap`, `tls13-compat` | Existing TLS certificate (PEM) | none |
| `--key <path>` | `wrap` | Certificate private key, used once to sign | none |
| `--domain <fqdn>` | `wrap`, `tls13-compat` | Root domain | from certificate |
| `--upstream <url>` | `wizard`, `wrap` | Where your real website listens | none (required for `wrap`) |
| `--socket <path>` | `wrap`, `tls13-compat` | Unix socket path | `/run/elysiumx2-pqc/wrapper.sock` |
| `--listen <host:port>` | `wrap` | Localhost TCP port instead of socket | socket is default; TCP fallback `127.0.0.1:41943` |
| `--ips <a,b>` | `wrap` | Bound IPs for the Certificate-Firewall | none |
| `--ports <p1,p2>` | `wrap` | Bound TCP ports | `80,443` when a policy is given |
| `--subdomains <a,b>` | `wrap` | Extra allowed hosts | none |
| `--valid-days <N>` | `wrap` | Lifetime in days (max 730) | built-in default |
| `--kem <suite>` | `wrap` | `ML-KEM-768` or `ML-KEM-1024` | `ML-KEM-768` |
| `--aead <suite>` | `wrap` | `AES-256-GCM` or `ChaCha20-Poly1305` | `AES-256-GCM` |
| `--config <path>` | `serve` | `wrapper.json` path | required |
| `--url <https://...>` | `verify` | Endpoint to check | required |
| `--insecure` | `verify` | Accept self-signed TLS while checking | off |
| `--connect <host:443>` | `tls13-compat` | Live endpoint to probe | none |
| `--json` | `detect`, `wrap`, `verify` | Machine-readable output | off |
| `--help`, `-h` | all | Show help (optionally with a topic) | — |

## 4. Setup Wizard screens (first run)

1. **Screen 1 — Network & Ports:** deployment mode (`Wrap Existing TLS`, `Standalone Self-Certified PQC`, `Dual Mode`), detected IPv4/IPv6 addresses, authorized web, control-panel and RPC ports.
2. **Screen 2 — Domains & Socket:** root domain, subdomain/wildcard policy, Unix socket vs localhost port, ML-KEM suite, optional TPM 2.0. Also offers **Start 8-Phase Hybrid PQC Flow (Gate 1 first)**.
3. **Screen 3 — Two-Gate DNS (2 hours):** Gate 1 `_elysiumx2-verify.<domain>` and Gate 2 `_elysiumx2-pqc.<domain>`, checked by 15 resolvers every 15 seconds, with Copy buttons and external lookup links. **Next** unlocks only when both gates pass (plus IPv6 checks if enabled).
4. **Screen 4 — Issuance & Self-Test:** signs the Endpoint-Bound Tier-2 Child Certificate, writes runtime config and snippets, runs a live Green-Lock self-test.
5. **Screen 5 — Parent Bundle & Auto-Scrub:** download the parent `.py` bundle; confirm, or wait for the 450-second timer; temporary keys are shredded and the daemon stops.

### 8-phase hybrid PQC flow

1. Policy: scope, validity (90 days / 1 year / 2 years cap), optional private-port salted hashing, optional IPFS Cybersecurity Lock, optional ElysiumX² Port Shield (with limit and detected firewall).
2. Gate 1 ownership proof (no keys before it passes).
3. In-RAM hybrid parent root, child key, signed IPFS anchor and CIDv1.
4. Outbound-only IPFS pinning and gateway read-back (if enabled).
5. Gate 2 TXT (with `ipfs_cid`, `ipfs_exp`, `ipfs_epoch` if enabled).
6. Export of the parent `.py` signer with the 450-second auto-scrub.
7. Activation of the Unix-socket responder.
8. Shred, zeroize and shut down.

## 5. Modify Mode

- Starts automatically when an existing child certificate is found, on a random port `9599–9699`.
- 600-second authentication window.
- **Method A (air-gapped):** unsigned change request → offline `python3 elysiumx2-parent-<domain>-<id>.py sign` → paste signed response.
- **Method B (temporary upload):** upload the `.py`; it is shredded right after authentication.
- **Modify Actions Panel:** Add / Edit IPv4 Addresses; Add / Edit Subdomains / URLs; Add / Edit IPv6 Authorization (only if IPv6 detected); Add / Edit Authorized Ports (incl. RPC); Rotate Tier-2 Child Certificate.
- **Finish & Zeroize Parent Key** ends the session safely.

## 6. GUI Help drawer

Click **"? Help & Plain-English Guide"** at the bottom-right of the wizard.

- **Search box:** type a word such as "port shield" or "IPv6" to filter sections.
- **Tabs:** Quick Start; ElysiumX² Port Shield; IPFS Cybersecurity Lock; IPv6 & Endpoint Firewall; TLS 1.3 Reverse Compatibility; No Existing TLS Certificate; Offline Key Custody.
- **Footer links:** the Wiki home, [150 Questions and Answers](150-Questions-and-Answers.md) and [Port Shield vs. Cloudflare Comparison](Port-Shield-vs-Cloudflare-Comparison.md). Links open in a new tab so the wizard session stays open.
- Press **Esc**, click **Close**, or click outside the drawer to close it.

## 7. Generated files (default state folder `/etc/elysiumx2-pqc`)

| File | Purpose |
| --- | --- |
| `wrapper.json` | Runtime configuration read by `serve`, including `port_shield`. |
| `leaf-cert.pem` | Copy of the leaf TLS certificate for binding checks. |
| `child-delegation.json` | Parent-signed Tier-2 child delegation with the endpoint firewall policy. |
| `server-keyring.json` | Tier-2 child keys used by the runtime (no parent key). |
| `dns-anchor.txt` | DNS TXT anchor value(s) to publish. |
| `elysiumx2-pqc-wrapper.service` | Hardened systemd unit (`User=elysiumx2-pqc`, `Group=elysiumx2-pqc`, `SupplementaryGroups=` for web server, `ReadWritePaths=` incl. `/var/log/elysiumx2-pqc`). |
| `elysiumx2-pqc.sysusers.conf` | Systemd `sysusers.d` drop-in for static `elysiumx2-pqc` user/group creation. |
| `elysiumx2-pqc.tmpfiles.conf` | Systemd `tmpfiles.d` drop-in for `stateDir` and `/var/log/elysiumx2-pqc` ownership (`0750`). |
| `nginx-elysiumx2-pqc.conf` | Nginx reverse-proxy snippet. |
| `apache-elysiumx2-pqc.conf` | Apache reverse-proxy snippet. |
| `caddy-elysiumx2-pqc.conf` | Caddy reverse-proxy snippet. |
| Port Shield snippets | Isolated nftables table, fail2ban filter + jail, Nginx/Caddy `limit_req` (shown when Port Shield is enabled). |
| `/run/elysiumx2-pqc/wrapper.sock` | Default Unix socket for the responder. |

## 8. HTTP endpoints

| Endpoint | Purpose |
| --- | --- |
| `GET /.well-known/elysiumx2-pqc` | Discovery document for browsers. |
| `POST /.well-known/elysiumx2-pqc/handshake` | Starts an ElysiumX² post-quantum session. |
| `POST /.well-known/elysiumx2-pqc/zk-challenge` | Schnorr zero-knowledge proof challenge. |
| `GET /.well-known/elysiumx2-anchor` | Anchor mirror used with the IPFS Lock. |

---

Back to [Home](Home.md).

### Protected Download, Staged IPFS Cutover & Provisioning Commands

- `elysiumx2-pqc-certbot provision-user --state-dir /etc/elysiumx2-pqc` — Idempotently creates the `elysiumx2-pqc` system user/group and chowns `stateDir` and `/var/log/elysiumx2-pqc`.
- `python3 parental_root_private_key-<domain>-<fp8>-downloaded.py stage-cutover --request <unsigned.json> --current <ipfs-anchor.json> --validity-days 90` — Offline air-gapped signer producing a matched `staged-child-delegation.json` + `epoch + 1` IPFS successor anchor.
- Wizard download automatically assigns `parental_root_private_key-<domain>-<fp8>-downloaded.py`, shows a GUI modal warning not to rename it, enforces a hard scrub-exclusion guard on `*-downloaded.py`, and requires 3-part confirmation (download complete + exact filename + SHA-256) on `/api/confirm-scrub`.
- Modify Mode auto-detects all existing certificate, Taproot (`ML-KEM-1024`), IPFS Lock, renewal, and Port Shield metadata and walks through Gate A (`/api/modify/ipfs-successor`) and Gate B (`/api/modify/promote-staged`).
