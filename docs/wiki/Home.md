# Welcome to the ElysiumX² Post-Quantum Certbot Wiki

Hello, and welcome! This Wiki explains **ElysiumX² Certbot** in plain, friendly English. You do not need to be a security expert or a programmer to follow along. If a curious third grader can follow a clear explanation, so can you, and real system administrators will still find every exact command they need.

## What is ElysiumX² Certbot?

Think of your website as a house. Its HTTPS certificate is the lock on the front door. A normal lock proves that the house has the right name on it. **ElysiumX² Certbot adds a smarter lock** that also proves *where* the house is allowed to stand (which IP addresses) and *which doors* may be used (which ports).

The smarter lock uses **post-quantum cryptography**. That is a kind of math designed to stay strong even when powerful quantum computers exist in the future. The algorithms used here are NIST standards: **ML-KEM** for agreeing on secret keys and **ML-DSA-65** for digital signatures, combined with classic **ECDSA P-256** in a hybrid design.

## Why does it matter to you?

- **It is free and open source.** No monthly fees, no paid tiers, no account.
- **It is non-destructive.** Your existing HTTPS certificate stays exactly as it is.
- **It works with normal browsers.** Chrome, Safari, Firefox and Edge keep working as before.
- **It keeps your visitors' traffic private.** No outside company has to sit in the middle and open your visitors' connections.
- **It can stop bot floods without puzzles.** The optional **ElysiumX² Port Shield** slows down strangers who knock too often, and never asks real people to click "Are you a human?" pictures.

## A five-step picture of setup

1. **Look around.** The wizard checks your server: operating system, web server, IP addresses and ports.
2. **Choose your doors.** You pick which ports and addresses to protect.
3. **Prove you own the domain.** You add two DNS TXT records, and 15 public DNS resolvers check them.
4. **Get your smarter lock.** The Tier-2 child certificate is signed and tested live.
5. **Keep your master key safe.** You download the parent `.py` key bundle and store it offline. Temporary keys on the server are shredded.

## No certificate yet? No problem

If your server has **no HTTPS certificate**, ElysiumX² Certbot can build one. It first checks every common certificate folder on Ubuntu, Debian, RHEL, Rocky, AlmaLinux, CentOS, Fedora, SUSE, Arch and Alpine. If none is found for your domain, the wizard shows **"No Existing TLS Certificate Detected"** and offers two one-click paths: a **free publicly trusted ECDSA P-384** certificate from the **built-in ElysiumX² native free public-CA issuance (Let's Encrypt)** (no extra packages to install, no warnings in ordinary browsers, tier-synchronized automatic renewal (14 days before expiry on 90-day certs) with web server reload and server alerts) or a **standalone self-signed ECDSA P-384** certificate (offline / localhost / LAN-only fallback, full Green Lock in ElysiumX² Browser). Either one is then wrapped with ElysiumX² post-quantum protection. See the [CLI and GUI Reference](CLI-and-GUI-Reference.md) and [Q14](150-Questions-and-Answers.md).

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

**Threat-model note — Wi-Fi, IP and port spoofing together.** Could an attacker hack your Wi-Fi, *and* break into your server from the inside to pose as its IP, *and* also gain port-delegation ability, all at the same time? In practice this is a very slim possibility: it needs several independent compromises at once (your local network or DNS path, root access to the server, and control of port routing). Even then, it does not help against ElysiumX² Browser. The merged certificate carries your domain, IP, port and post-quantum identity *inside* its public key, so the curve check `Q0 + t·G == Q_TLS` fails on any other IP, port, domain or key, and ElysiumX² Browser blocks even that combined attack cold. Ordinary browsers still rely on the domain name and the CA signature, which is why the domain stays part of the merge and why DNS anchoring remains valuable.

From the terminal: `sudo elysiumx2-pqc-certbot issue-public --domain example.com --agree-tos --taproot-merge --ipv4 203.0.113.10 --port 443`, and `elysiumx2-pqc-certbot taproot-merge --domain example.com --cert <fullchain.pem> --ipv4 203.0.113.10 --port 443` to re-check the curve equation. In the wizard, tick **Taproot-style single-key ECDSA P-384 merge** in the "No Existing TLS Certificate Detected" panel.

## Map of this Wiki

| Page | What it covers |
| --- | --- |
| [Editorial: Ending Cybersecurity Gatekeeping](Editorial-Ending-Cybersecurity-Gatekeeping.md) | A 15-paragraph plain-English editorial on why strong cybersecurity should be free and open to everyone, introducing ElysiumX² Port Shield and explaining how it stops bots without CAPTCHA puzzles. |
| [Port Shield vs. Cloudflare Comparison](Port-Shield-vs-Cloudflare-Comparison.md) | An exhaustive, honest feature-by-feature comparison table: ElysiumX² Certbot + Port Shield (free forever) versus Cloudflare Free, Pro, Business and Enterprise. |
| [Commercial Certificate Authorities Comparison](Certificate-Authorities-Comparison.md) | A short plain-English look at VeriSign (now part of DigiCert) and the other top commercial CAs, their typical yearly prices, and what ElysiumX² Certbot adds for $0 forever. |
| [150 Questions and Answers](150-Questions-and-Answers.md) | 150 numbered questions and answers in seven chapters, from basics to troubleshooting. |
| [Bonus Q&A: Public Trust, the Post-Quantum Wrapper & Port-Level Security](150-Questions-and-Answers.md#bonus-public-trust-the-post-quantum-wrapper--port-level-security-b1b14) | 14 plain-English questions on the built-in publicly trusted Let's Encrypt certificate, how the post-quantum wrapper binds it, and how port-level security works. |
| [Bonus Q&A: Taproot-Style Single-Key ECDSA P-384 Merge](150-Questions-and-Answers.md#bonus-taproot-style-single-key-ecdsa-p-384-merge-t1t6) | 6 plain-English questions on welding domain, IP, port and post-quantum keys into one merged ECDSA P-384 key. |
| [CLI and GUI Reference](CLI-and-GUI-Reference.md) | Every command, flag, help topic, wizard screen, Help drawer tab and generated file. |

## Getting help any time

- In a terminal: `elysiumx2-pqc-certbot --help` or `elysiumx2-pqc-certbot help port-shield`.
- In the setup wizard: click **"? Help & Plain-English Guide"** in the bottom-right corner.
- Online: this Wiki, starting with [150 Questions and Answers](150-Questions-and-Answers.md).

## Project links

- Source code and README: [mickpister/elysiumx2-pqc-certbot](https://github.com/mickpister/elysiumx2-pqc-certbot)
- ElysiumX² Browser: [mickpister/elysiumx2-browser](https://github.com/mickpister/elysiumx2-browser)
