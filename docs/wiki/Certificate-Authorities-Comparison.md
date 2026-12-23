# Commercial Certificate Authorities Comparison

This short page explains, in plain English, what commercial Certificate Authorities (CAs) sell, what they typically charge, and what **ElysiumX² Certbot** adds for **$0 forever**.

## Who are the commercial Certificate Authorities?

A Certificate Authority is a company that checks who controls a domain (and sometimes who the organization is) and then issues an HTTPS certificate that browsers trust.

**VeriSign** was one of the best-known early SSL/TLS certificate brands. Its authentication (certificate) business was sold to **Symantec** in 2010, and **DigiCert** acquired Symantec's website security business in 2017. So certificates that once carried the VeriSign name are part of DigiCert today.

The other top commercial CAs and certificate brands include:

| CA / brand | Notes |
| --- | --- |
| **DigiCert** | Major CA; now includes the former VeriSign/Symantec certificate business and the GeoTrust, Thawte and RapidSSL brands. |
| **Sectigo** | Formerly Comodo CA. |
| **GlobalSign** | Long-established international CA. |
| **Entrust** | CA serving businesses and governments. |
| **GoDaddy** | Registrar and hosting company that also sells SSL certificates. |
| **GeoTrust** | DigiCert brand. |
| **Thawte** | DigiCert brand. |
| **RapidSSL** | DigiCert brand, known for lower-cost certificates. |
| **Certum** | European CA (Asseco Data Systems, Poland). |
| **SSL.com** | CA selling DV, OV, EV, wildcard and multi-domain certificates. |

## What do commercial CAs typically charge?

Prices vary by CA, reseller, validation level and number of domains, and they change over time. These are **typical retail pricing tiers**, not quotes for any specific product:

| Certificate type | What it checks | Typical yearly retail price |
| --- | --- | --- |
| Basic DV (Domain Validation) | Control of the domain | Often tens of dollars per year; published CA store prices commonly range from roughly $30 to $250, while some resellers charge less. |
| OV (Organization Validation) | Domain plus the organization's legal existence | Commonly around $100 to $350 per year. |
| EV (Extended Validation) | Domain plus extended organization checks | Commonly around $350 to $600+ per year. |
| Wildcard (`*.example.com`) | Domain; covers one level of subdomains | Commonly from under $100 to $850+ per year depending on CA and validation level. |
| Multi-Domain (SAN/UCC) | Several domains in one certificate | Usually priced by the number of domains; can reach hundreds of dollars per year. |
| Premium managed / enterprise products | Adds management, support or monitoring | Can exceed $1,000 per year (for example, some premium subscriptions are priced per month per domain). |

For reference, a November 2026 comparison of Certum, Sectigo and GlobalSign store prices found one-year prices of about $29–$249 for DV, $129–$349 for OV, $369–$599 for EV and $85–$849 for DV wildcard. There are also free, publicly trusted DV certificates from non-profit providers.

## What ElysiumX² Certbot does differently, for $0 forever

ElysiumX² Certbot is **not a paid Certificate Authority** and does not charge for certificates. It is a free, open-source layer that works alongside the HTTPS certificate your server already has. Here is what it adds at no cost:

| Capability | Commercial CA certificate | ElysiumX² Certbot ($0 forever) |
| --- | --- | --- |
| Cost | Yearly fees, as in the tiers above | $0, free forever, open source |
| Who holds the top-level key | The CA controls its own root keys and can issue or revoke certificates | **Self-sovereign offline root key custody:** your own Tier-1 parent root key is exported to a `.py` bundle that you keep offline, and the server copy is shredded |
| Post-quantum protection | Public TLS certificates still mostly use classic signatures; post-quantum migration is ongoing across the industry | **NIST post-quantum ML-DSA-65 signatures + ML-KEM key establishment** in the ElysiumX² sideband, hybrid with classic ECDSA P-256 |
| Binding to server location | Binds domain name(s) only | **Endpoint Certificate-Firewall** binds `(domain, host, IPv4/IPv6, port)` inside the signed Tier-2 child certificate |
| Independent public anchor | CA transparency logs | **Optional IPFS Cybersecurity Lock** publishes a signed anchor addressed by its CID |
| Bot-flood protection for handshakes | Not part of a certificate | **Optional ElysiumX² Port Shield**, default 15 new handshakes per IP per port per minute, no CAPTCHAs |
| Normal browsers (Chrome, Safari, Firefox, Edge) | Trusted by browsers | **100% reverse-compatible:** standard HTTPS passthrough stays untouched |

**Honest note:** a commercial CA certificate is what makes ordinary browsers trust your site's name. ElysiumX² Certbot is designed to wrap your existing TLS certificate without replacing it, and it adds post-quantum, endpoint-bound verification for ElysiumX² browsers on top. It does not ask you to pay yearly fees for that extra protection.


## What if my server has no certificate yet?

ElysiumX² Certbot now handles that too, for **$0**. It detects your Linux (Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux, CentOS, Fedora, SUSE, Arch or Alpine) and searches every common certificate folder and web server setting. If no certificate exists for your domain, the wizard offers two ways to create a maximum-strength **ECDSA P-384** TLS 1.3 certificate and then wraps it:

| Option | Who signs the certificate | Ordinary browsers (Chrome, Safari, Firefox, Edge) | ElysiumX² Browser | Cost |
| --- | --- | --- | --- | --- |
| **Free Publicly Trusted ECDSA P-384 + ElysiumX² PQC Wrap** (recommended for public websites) | Let's Encrypt, via the built-in ElysiumX² native free public-CA issuance (no external `certbot` package needed) | No warnings | Green Lock | $0 |
| **Standalone Self-Signed ECDSA P-384 + ElysiumX² PQC Wrap** (offline / localhost / LAN-only fallback) | Your own server, locally | Standard self-signed warning | Full Green Lock (checked against your DNS / IPFS anchor) | $0 |

Compared with the commercial CA prices above, both paths avoid yearly certificate fees for the ElysiumX² layer, and the first path also keeps ordinary browsers warning-free without paying a commercial CA.

---

See also: [Port Shield vs. Cloudflare Comparison](Port-Shield-vs-Cloudflare-Comparison.md), [Editorial: Ending Cybersecurity Gatekeeping](Editorial-Ending-Cybersecurity-Gatekeeping.md) and [150 Questions and Answers](150-Questions-and-Answers.md).
