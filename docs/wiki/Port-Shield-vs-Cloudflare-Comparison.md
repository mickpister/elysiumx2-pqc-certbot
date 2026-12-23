# ElysiumX² Port Shield vs. Cloudflare: Exhaustive Comparison

This page compares **ElysiumX² Certbot + optional ElysiumX² Port Shield** (free, open source, self-hosted) with **Cloudflare** on its Free, Pro, Business and Enterprise plans.

We tried to be **100% honest**. Cloudflare is a large, capable network with real strengths, and we say so where it is true. For example, Cloudflare supports post-quantum key agreement, and it offers unmetered DDoS protection on every plan, including Free. Where ElysiumX² is different, we explain why in plain English. Prices and plan details below were checked against Cloudflare's public pricing and documentation pages in December 2026 and may change.

**Plain-English summary:** ElysiumX² gives every server owner post-quantum, endpoint-bound protection and bot-flood limiting for free, on their own server, without putting a third party in the middle of visitors' traffic and without "Are you a human?" puzzles. Cloudflare's biggest physical advantage is its global Anycast network, which can absorb enormous floods upstream before they reach your server.

## The comparison table

| # | Feature | ElysiumX² Certbot + Port Shield (Free Forever) | Cloudflare Free | Cloudflare Pro | Cloudflare Business | Cloudflare Enterprise |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | **Price** | $0, free forever | $0 | $20/month billed annually, or $25/month billed monthly | $200/month billed annually, or $250/month billed monthly | Custom contract, billed annually |
| 2 | **Paid tiers to unlock security features** | None; every feature is in the same free release | Some features reserved for paid plans | Some features reserved for higher plans | Some features reserved for Enterprise | Full feature set, custom pricing |
| 3 | **Open-source code you can audit** | Yes, public source on GitHub | No, proprietary service | No | No | No |
| 4 | **Where it runs** | On your own Linux server | Cloudflare's global network (plus your origin) | Same | Same | Same |
| 5 | **Account required** | No | Yes, Cloudflare account and DNS change | Yes | Yes | Yes, with sales contract |
| 6 | **Third party in the middle of visitor TLS (proxied mode)** | No; visitors connect directly to your server | Yes, when proxied (orange cloud): visitor TLS ends at Cloudflare, which opens a second connection to your origin | Yes, when proxied | Yes, when proxied | Yes, when proxied |
| 7 | **Keeping your TLS private key off the provider** | Yes; keys are generated and kept on your server, parent key kept offline | Proxied mode normally uses Cloudflare-managed edge certificates | Same | Same | Keyless SSL available as a paid Enterprise add-on; the edge still terminates visitor TLS |
| 8 | **Post-quantum key agreement (ML-KEM)** | Yes: ML-KEM-768 or ML-KEM-1024 in the ElysiumX² handshake, plus TLS 1.3 `X25519MLKEM768` snippets | Yes: Cloudflare has deployed hybrid `X25519MLKEM768` for TLS 1.3 | Yes | Yes | Yes |
| 9 | **Post-quantum signatures (ML-DSA)** | Yes: ML-DSA-65 signs the ElysiumX² Tier-2 child certificate and bindings | Cloudflare states it is beginning to deploy post-quantum signatures | Same | Same | Same |
| 10 | **Hybrid classic + post-quantum design** | Yes: ECDSA P-256 + ML-DSA-65 parent root | Yes: X25519 + ML-KEM hybrid key agreement | Yes | Yes | Yes |
| 11 | **Zero-knowledge proof of key possession** | Yes: Schnorr ZK-PoK `zk-challenge` | Not a Cloudflare website feature | Not a Cloudflare website feature | Not a Cloudflare website feature | Not a Cloudflare website feature |
| 12 | **Certificate bound to IP addresses and ports (Endpoint Certificate-Firewall)** | Yes: signed `bound_ips`, `bound_ipv6`, `bound_ports`, allowed hosts | No; standard certificates bind names | No | No | No |
| 13 | **IPv6-specific signed binding** | Yes: parallel `bound_ipv6` + `bound_tcp6_ports` with `_elysiumx2-pqc-v6` TXT check | IPv6 traffic supported at the network level; no signed IPv6 endpoint binding | Same | Same | Same |
| 14 | **Optional public IPFS anchor (CID) for independent checking** | Yes: optional IPFS Cybersecurity Lock | No | No | No | No |
| 15 | **"Are you a human?" CAPTCHA / challenge pages for visitors** | Never; Port Shield uses cryptographic and rate checks only | Bot Fight Mode "issues a computationally expensive challenge" to detected bots | Super Bot Fight Mode can allow, block or challenge | Bot controls with challenges available | Bot Management with challenges available |
| 16 | **Bot protection available** | Optional Port Shield handshake limiter (off by default) | Bot Fight Mode | Super Bot Fight Mode | Super Bot Fight Mode | Bot Management |
| 17 | **Per-IP and per-port handshake rate limit** | Yes: default 15 new handshakes per (client IP, bound port) per minute, configurable 1–600 | Rate limiting rules exist with plan-dependent limits; not a per-port post-quantum handshake gate on your own server | Same | Same | Same |
| 18 | **Active-session fast path (returning visitors not counted)** | Yes: requests with an active verified `sid` skip the handshake budget | Not applicable in the same way; Cloudflare evaluates requests at its edge | Same | Same | Same |
| 19 | **Reject requests on unauthorized ports before crypto work** | Yes: `403 port_not_bound` before any ML-KEM / ML-DSA / P-256 math | Cloudflare accepts traffic on its supported proxy ports | Same | Same | Same |
| 20 | **Strike-based temporary bans** | Yes: 3 strikes, 10-minute ban by default, configurable | Edge-side blocking and challenges based on Cloudflare rules | Same | Same | Same |
| 21 | **Kernel / host firewall integration (ufw, firewalld, nftables, fail2ban)** | Yes: review-only isolated nftables table, fail2ban filter + jail matched to detected firewall | Not applicable; protection happens in Cloudflare's network | Same | Same | Same |
| 22 | **Memory-bounded limiter** | Yes: bounded LRU of 10,000 keys by default | Managed by Cloudflare | Managed by Cloudflare | Managed by Cloudflare | Managed by Cloudflare |
| 23 | **Works with existing ufw / firewalld without disabling them** | Yes; snippets are isolated and never disable ufw or firewalld, never touch SSH port 22 | Not applicable | Not applicable | Not applicable | Not applicable |
| 24 | **Normal browser compatibility (Chrome, Safari, Firefox, Edge)** | Yes: standard HTTPS passthrough untouched, no browser changes needed for Port Shield | Yes | Yes | Yes | Yes |
| 25 | **Changes to your existing certificate** | None: non-destructive wrapper around your existing TLS certificate | Proxied mode serves Cloudflare edge certificates to visitors | Same | Same | Same |
| 26 | **Offline key custody** | Yes: parent `.py` bundle kept offline; server copy shredded after download | Edge private keys managed by Cloudflare in proxied mode | Same | Same | Keyless SSL add-on keeps origin certificate key on customer side |
| 27 | **Vendor lock-in** | None: open source, runs on your server, standard Nginx/Apache/Caddy snippets | Requires moving DNS to Cloudflare for full proxy features | Same | Same | Same |
| 28 | **DNS changes required** | Only adding ElysiumX² TXT records; your DNS provider can stay | Nameservers usually moved to Cloudflare | Same | Same | Same |
| 29 | **Privacy of visitor traffic from third parties** | Visitors connect to your server; no third-party proxy sees plaintext | Proxied traffic is decrypted at Cloudflare's edge | Same | Same | Same |
| 30 | **Logging of visitor traffic by a third party** | None; logs stay on your own server | Cloudflare processes and logs traffic at its edge under its policies | Same | Same | Same, with enterprise log options |
| 31 | **CDN caching of static content** | No; ElysiumX² is not a CDN | Yes | Yes | Yes | Yes |
| 32 | **Web Application Firewall (WAF) rules for HTTP attacks** | No; ElysiumX² focuses on certificate binding and handshake protection | Free Managed Ruleset and WAF features | More WAF features | More WAF features | Full WAF features |
| 33 | **Built-in plain-English help** | Yes: CLI `--help` / `-h` with topics, GUI Help drawer, this Wiki with 150 Q&As | Cloudflare documentation and dashboard | Same | Same | Same, plus account support |
| 34 | **Upstream multi-terabit Anycast bandwidth scrubbing** | **No.** A single origin server cannot absorb a flood bigger than its own internet connection; pair with an upstream provider if you face volumetric attacks | Yes: global Anycast network, unmetered DDoS protection on all plans | Yes | Yes | Yes |
| 35 | **Uptime SLA** | None (self-hosted; depends on your server and host) | None listed | None listed | 100% uptime SLA | 100% uptime SLA |
| 36 | **Cost to a small site for post-quantum + bot-flood handshake protection** | $0 | $0 for Cloudflare's own PQC key agreement and Bot Fight Mode, within Cloudflare's proxy model | Paid | Paid | Paid |

## How to read this table fairly

**What ElysiumX² gives you for free:** post-quantum ML-KEM and ML-DSA-65 protection, a certificate bound to your real IP addresses and ports, optional IPFS anchoring, port-specific handshake limiting without CAPTCHAs, offline key custody, and no third party decrypting your visitors' connections.

**What Cloudflare gives you:** a global network, CDN caching, WAF rules, and unmetered DDoS protection on all plans, including the ability to absorb very large volumetric floods upstream. Cloudflare has also deployed post-quantum hybrid key agreement (`X25519MLKEM768`). The trade-offs are that proxied traffic is decrypted at Cloudflare's edge, several advanced features sit on paid tiers, and bot defenses can involve challenges.

**Can they be used together?** Yes. Some operators put a CDN or upstream scrubbing provider in front of a server. Note that the ElysiumX² Endpoint Certificate-Firewall checks the address and port the browser actually connects to, and Port Shield keys its limits on the client IP it sees. If a proxy sits in front, review your bound IPs and how client IPs are forwarded before enabling these features.

## Sources

- Cloudflare plans and pricing: https://www.cloudflare.com/plans/
- Cloudflare post-quantum cryptography: https://developers.cloudflare.com/ssl/post-quantum-cryptography/
- Cloudflare bot solutions on the Free plan: https://developers.cloudflare.com/bots/plans/free/
- Cloudflare bot solutions on the Pro plan: https://developers.cloudflare.com/bots/plans/pro/
- Cloudflare Keyless SSL availability: https://developers.cloudflare.com/ssl/keyless-ssl/
- Cloudflare DDoS protection: https://developers.cloudflare.com/ddos-protection/about/
- Cloudflare SSL/TLS encryption modes: https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/

---

See also: [Editorial: Ending Cybersecurity Gatekeeping](Editorial-Ending-Cybersecurity-Gatekeeping.md) and [150 Questions and Answers](150-Questions-and-Answers.md).
