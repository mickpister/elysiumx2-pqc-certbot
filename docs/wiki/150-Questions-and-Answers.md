# 150 Questions and Answers

Plain-English answers to 150 real questions about ElysiumX² Post-Quantum Certbot and the optional ElysiumX² Port Shield. Each chapter starts with the basics and moves toward details for administrators.

## Contents

- Chapter 1: Basics & Plain-English Concepts (Q1–Q20)
- Chapter 2: ElysiumX² Port Shield & Bot Blocking Without CAPTCHAs (Q21–Q45)
- Chapter 3: Post-Quantum Cryptography & TLS 1.3 Compatibility (Q46–Q65)
- Chapter 4: Endpoint Certificate-Firewall & IPv6 (Q66–Q85)
- Chapter 5: IPFS Cybersecurity Lock & Expiry (Q86–Q105)
- Chapter 6: Firewalls — ufw, firewalld, nftables & fail2ban (Q106–Q125)
- Chapter 7: Offline Key Custody, Modify Mode & Troubleshooting (Q126–Q150)
- [Bonus: Public Trust, the Post-Quantum Wrapper & Port-Level Security (B1–B14)](#bonus-public-trust-the-post-quantum-wrapper--port-level-security-b1b14)

## Chapter 1: Basics & Plain-English Concepts (Q1–Q20)

### Q1. What is ElysiumX² Certbot?

It is a free, open-source helper for Linux servers that adds a post-quantum security layer on top of the HTTPS certificate your website already has. It works like a locksmith who upgrades your lock without changing your door.

### Q2. Why is it called "Certbot"?

Because it plays a similar helper role to the well-known Certbot tool: it looks at your server, finds your certificates and web server, and sets things up for you with a guided wizard. It is a separate project with its own post-quantum design.

### Q3. What does "post-quantum" mean?

It means the math is designed to stay safe even if powerful quantum computers are built in the future. Some math used by older encryption could be broken by such computers, so newer standards were created.

### Q4. Is ElysiumX² Certbot free?

Yes. It is free forever and open source. There are no monthly plans, paid tiers or accounts.

### Q5. Will it break my current HTTPS certificate?

No. It is non-destructive. Your existing certificate stays where it is, and the ElysiumX² layer is added alongside it. And if your server has no certificate at all, Certbot can build a new maximum-strength ECDSA P-384 certificate for you (a free publicly trusted one from the built-in ElysiumX² native free public-CA issuance (Let's Encrypt), or a standalone self-signed one for offline / localhost / LAN-only use) and then wrap it.

### Q6. Will Chrome, Safari, Firefox or Edge still work on my site?

Yes. Normal browsers keep using standard HTTPS exactly as before. They simply ignore the extra ElysiumX² information. One exception to know about: if your server had no certificate and you chose the **standalone self-signed ECDSA P-384** option, ordinary browsers show their standard self-signed warning, while ElysiumX² Browser still shows the full Green Lock. Choose the **free publicly trusted ECDSA P-384** option for public websites so ordinary browsers show no warnings. It uses the built-in ElysiumX² native free public-CA issuance (Let's Encrypt), with no external `certbot` package to install.

### Q7. What is a Tier-1 Parent Root?

It is the master key pair created during setup. It signs the Tier-2 child certificate. You keep the parent key offline, like a master key in a safe.

### Q8. What is a Tier-2 Child Certificate?

It is the certificate used every day by the server. It is signed by the parent and contains the list of allowed domains, IP addresses and ports.

### Q9. What is ML-KEM?

ML-KEM is a NIST post-quantum standard for key encapsulation. It lets two computers agree on a shared secret key safely, even against future quantum attackers.

### Q10. What is ML-DSA-65?

ML-DSA-65 is a NIST post-quantum digital signature standard (FIPS 204). It is used to sign the ElysiumX² child certificate and bindings so browsers can check they are genuine.

### Q11. What is a Schnorr ZK-PoK?

ZK-PoK means zero-knowledge proof of knowledge. It lets the server prove it owns a secret key without revealing the secret key itself, like proving you know a password without saying it.

### Q12. What does the lock icon mean in ElysiumX² Browser?

It shows the verification result. A Green Lock means the ElysiumX² checks passed. A Maroon Lock appears for certain v1 or non-Certbot situations. Amber means expired, and Red means a mismatch or failure.

### Q13. Do I need to be a programmer to use it?

No. The setup wizard guides you screen by screen, and the built-in Help explains each step in plain English. You will need basic access to your server and your DNS settings.

### Q14. Which operating systems are supported?

Linux servers, including Debian/Ubuntu and RHEL/Fedora families. The `detect` command reports your OS family, package manager and service manager. Certificate auto-detection is cross-distro: it recognises Ubuntu, Debian, RHEL, Rocky Linux, AlmaLinux, CentOS, Fedora, SUSE / openSUSE, Arch Linux and Alpine Linux from `/etc/os-release`, and scans each family's certificate folders (`/etc/ssl/certs` on Debian-style systems, `/etc/pki/tls/certs` on RHEL-style systems), `/etc/letsencrypt/live`, Nginx, Apache / httpd and Caddy locations, plus the web server configuration files.

### Q15. Does it work with control panels like Plesk or cPanel?

Yes. It detects common control panels and their ports, and by default the responder uses a Unix socket instead of a TCP port, so it does not collide with panel ports such as Plesk 8443.

### Q16. What is a Unix Domain Socket?

It is a private communication pipe inside one computer. Programs on the same server can talk through it without using any network port.

### Q17. What is DNS, in simple words?

DNS is the internet's phone book. It turns names like example.com into numeric IP addresses, and it can also store small text notes called TXT records.

### Q18. Why does setup ask me to add TXT records?

TXT records prove that you control the domain. Only the domain owner can add them, so they show the setup is authorized.

### Q19. Where is the exhaustive documentation?

In the GitHub Wiki at https://github.com/mickpister/elysiumx2-pqc-certbot/tree/main/docs/wiki, including 150 Questions and Answers. You can also run `elysiumx2-pqc-certbot --help` offline.

### Q20. What license does the project use?

See the LICENSE file in the repository for the exact license terms.

## Chapter 2: ElysiumX² Port Shield & Bot Blocking Without CAPTCHAs (Q21–Q45)

### Q21. What is ElysiumX² Port Shield?

It is an optional, server-side handshake rate limiter inside ElysiumX² Certbot. It limits how many new cryptographic handshake inquiries one client IP may send to one bound port each minute.

### Q22. Is Port Shield on by default?

No. It is optional and off by default. You can turn it on in the wizard, next to the IPFS Cybersecurity Lock toggle.

### Q23. What is the default limit?

15 new handshakes per client IP per bound port per minute. You can set any value from 1 to 600.

### Q24. Should I set the limit lower or higher than 15?

Lower means tighter protection. Higher is better if many real users share one IP address, such as a large office or a mobile carrier network.

### Q25. Will fast-clicking visitors be slowed down?

No. Only new, unauthenticated handshake and zk-challenge inquiries are counted. A visitor who already has an active verified session uses a fast path and does not use up the budget.

### Q26. Which requests does Port Shield count?

Only new unauthenticated `POST /.well-known/elysiumx2-pqc/handshake` and `POST /.well-known/elysiumx2-pqc/zk-challenge` inquiries.

### Q27. What is the active-session fast path?

If a request carries an active verified session ID (`sid`), Port Shield lets it through without counting it against the per-minute limit.

### Q28. Does Port Shield show CAPTCHAs?

No. It never asks visitors to click pictures, solve puzzles or prove they are human. It uses rate checks, port checks and cryptographic verification.

### Q29. How does Port Shield stop bots without CAPTCHAs?

Bots that flood the handshake endpoints quickly exceed the per-IP, per-port limit and receive `429 Too Many Requests`. Invalid requests earn strikes that lead to temporary bans. Real visitors with normal behavior are unaffected.

### Q30. What happens when a port is not authorized?

The request is rejected with `403 port_not_bound` before any ML-KEM, ML-DSA or P-256 math runs, so attackers cannot force expensive work through unauthorized ports.

### Q31. What response does a blocked inquiry get?

HTTP `429` with a `Retry-After` header and a JSON body like `{ error, retry_after_sec, shield: "elysiumx2-port-shield" }`.

### Q32. What is a strike?

A strike is recorded when an IP goes over the limit or sends malformed or invalid cryptographic requests.

### Q33. How many strikes cause a ban?

By default 3 strikes (`strikeThreshold`). This is configurable.

### Q34. How long does a ban last?

By default 10 minutes (`banMinutes`). This is configurable.

### Q35. Where are bans logged?

If a ban log path is configured, one line per ban is appended, for example to `/var/log/elysiumx2-pqc/port-shield-bans.log`, in the form `<ISO> ELYSIUMX2-PORT-SHIELD-BAN ip=<ip> port=<port> reason=<reason> ttl=<sec>`.

### Q36. Can rotating botnet IP addresses fill up memory?

The limiter uses a bounded LRU table with 10,000 keys by default, so the number of tracked entries cannot grow without limit.

### Q37. How are IP addresses compared?

They are canonicalized. IPv6 addresses are expanded to full RFC 4291 form, and IPv4-mapped IPv6 addresses (`::ffff:`) are unwrapped, so the same client cannot dodge limits by writing its address differently.

### Q38. Does Port Shield need browser changes?

No. It is completely server-side.

### Q39. Where is the Port Shield setting saved?

As `port_shield` in `wrapper.json`, which the `serve` command loads.

### Q40. Can I see whether Port Shield is enabled from outside?

The discovery document at `GET /.well-known/elysiumx2-pqc` reports the non-sensitive fields `port_shield: { enabled, max_handshakes_per_min }`.

### Q41. Does Port Shield stop huge volumetric floods?

No single server can stop a flood larger than its own internet connection. Port Shield protects the server from handshake floods that reach it. For enormous upstream floods, large Anycast networks provide bandwidth scrubbing.

### Q42. Why is it called Port Shield?

Because it protects each authorized port individually: limits are counted per client IP and per bound port, and unauthorized ports are refused.

### Q43. Does Port Shield replace my firewall?

No. It works inside the ElysiumX² responder. It can optionally feed bans to fail2ban, which can then use your firewall.

### Q44. What happens if a real user shares an IP with a bot?

If the shared IP exceeds the limit for new handshakes, new handshakes from that IP are paused briefly. If this happens often, raise the limit.

### Q45. How do I learn more about Port Shield in the terminal?

Run `elysiumx2-pqc-certbot help port-shield`.

## Chapter 3: Post-Quantum Cryptography & TLS 1.3 Compatibility (Q46–Q65)

### Q46. Which post-quantum algorithms does ElysiumX² use?

ML-KEM-768 or ML-KEM-1024 for key establishment, and ML-DSA-65 for signatures.

### Q47. What is the difference between ML-KEM-768 and ML-KEM-1024?

ML-KEM-1024 is the higher security category with larger keys and ciphertexts. ML-KEM-768 is slightly lighter. You can choose in the wizard or with `--kem`.

### Q48. Why is the design called hybrid?

Because it combines classic cryptography (ECDSA P-256) with post-quantum cryptography (ML-DSA-65). An attacker would need to break both.

### Q49. What are AES-256-GCM and ChaCha20-Poly1305?

They are AEAD encryption methods that protect session data and detect tampering. You can choose with `--aead`.

### Q50. What is TLS 1.3?

TLS 1.3 is the modern version of the protocol that makes HTTPS secure. It is faster and removes older, weaker options.

### Q51. What is X25519MLKEM768?

It is a hybrid TLS 1.3 key exchange that combines classic X25519 with post-quantum ML-KEM-768.

### Q52. What does `tls13-compat` do?

It prints TLS 1.3 snippets for Nginx, Apache and Caddy using X25519MLKEM768 and ECDSA P-384, prints CSR commands, and can optionally check a certificate or live endpoint.

### Q53. Does ElysiumX² replace TLS?

No. It adds a post-quantum verification and session layer for ElysiumX² browsers while standard TLS continues to protect all visitors.

### Q54. What is pk_TLS?

It is a fingerprint of the public key in your live TLS certificate. ElysiumX² binds its post-quantum identity to this fingerprint so the two cannot be separated.

### Q55. How does `verify` check pk_TLS?

It compares the pk_TLS fingerprint published in discovery with the public key of the live TLS certificate and reports whether they match.

### Q56. What is the discovery endpoint?

`GET /.well-known/elysiumx2-pqc`. It publishes the ElysiumX² information browsers need, such as the DNS anchor record and Port Shield status.

### Q57. What is the zk-challenge endpoint?

`POST /.well-known/elysiumx2-pqc/zk-challenge`. The browser asks the server to prove it holds its key, and the server answers with a Schnorr zero-knowledge proof.

### Q58. What happens if a proof is tampered with?

Verification fails. A changed response or a replay using a different session ID is rejected.

### Q59. Are session keys reused?

No. Each session derives its own fresh session key (`K_sess`) using the hybrid handshake.

### Q60. What is a child delegation?

It is the parent-signed statement that authorizes the Tier-2 child key and its endpoint policy. Browsers check the delegation signature.

### Q61. What is v1 compatibility?

ElysiumX² v1 browsers can still use the `elysiumx2-pqc-v1` protocol with Maroon / Green lock results.

### Q62. What is v2?

The `elysiumx2-pqc-v2` protocol adds the Endpoint-Bound Tier-2 Child Delegation, Schnorr ZK-PoK, 15-DNS anchor verification and the AEAD tunnel.

### Q63. Where can I read the wire specification?

In `CRYPTO_AUDIT.md` in the repository.

### Q64. Does post-quantum protection make pages slower?

The handshake does some extra math once per session, and later requests reuse the session. For normal browsing the difference is very small.

### Q65. How long can a certificate be valid?

You can choose 90 days, 1 year, or up to the hard cap of 2 years (730 days).

## Chapter 4: Endpoint Certificate-Firewall & IPv6 (Q66–Q85)

### Q66. What is the Endpoint Certificate-Firewall?

It is the idea of putting allowed domains, IP addresses and ports inside the signed certificate, so the certificate itself enforces where it may be used.

### Q67. Why is a normal certificate not enough?

A normal certificate only binds a domain name. If its key is stolen, it could be served from any IP address on any port.

### Q68. What information is bound into the Tier-2 child certificate?

The root domain, allowed hosts/subdomains, bound IPs/CIDRs, bound IPv6 addresses, bound ports, and the scope `SESSION_AUTH_ONLY`.

### Q69. What happens if a handshake arrives on an unauthorized IP or port?

It fails closed: the browser shows a Red Lock and session keys are zeroized.

### Q70. What does fail closed mean?

When something cannot be verified, access is refused instead of allowed. It is safer to say no when unsure.

### Q71. Which ports are detected automatically?

Web ports 80 and 443, control panel ports such as Plesk 8443/8880, cPanel/WHM 2082/2083/2086/2087, DirectAdmin 2222 and Webmin 10000, plus listening ports found on the server.

### Q72. Can I authorize RPC or API ports?

Yes. Presets include 8444, 9443, 8545, 8546, 50051, 3000, 8000, 8080, 465, 587, 993 and 995, and you can add custom ports.

### Q73. How do I set bound IPs and ports from the command line?

Use `wrap` with `--ips`, `--ports` and `--subdomains`, for example `--ips 203.0.113.10 --ports 80,443,8443 --subdomains www.example.com`.

### Q74. What is ep_sha3?

It is a hash fingerprint of the canonical endpoint firewall policy, included in the signed child certificate.

### Q75. How does endpoint binding affect the session key?

The endpoint details (domain, host, peer IP, peer port, pk_TLS and a nonce) are mixed into the zk-challenge proof and the session key derivation, so a session is tied to the correct endpoint.

### Q76. What is IPv6?

IPv6 is the newer internet address format, written with hexadecimal groups separated by colons, such as `2001:db8::10`.

### Q77. What is an AAAA record?

It is the DNS record that maps a domain name to an IPv6 address.

### Q78. How does IPv6 detection work?

It checks for global IPv6 addresses on the server, the domain's AAAA records, and tcp6 listening ports. IPv6 counts as detected only if there is a global IPv6 address and an AAAA record.

### Q79. What happens if IPv6 is not detected?

The GUI shows a notice asking you to enable IPv6 and an AAAA record, IPv6 options are disabled, and the wizard API rejects IPv6 authorization with HTTP 400.

### Q80. What is parallel IPv6 authorization?

When IPv6 is detected, IPv6 addresses and tcp6 ports can be verified and signed alongside IPv4, giving IPv6 visitors the same certificate-firewall protection.

### Q81. What is the `_elysiumx2-pqc-v6` record?

An IPv6-specific DNS TXT record at `_elysiumx2-pqc-v6.<root_domain>` that binds the IPv6 policy, tcp6 ports and child key fingerprint.

### Q82. Are compressed and expanded IPv6 addresses treated as the same?

Yes. IPv6 addresses are compared in full canonical form, so `2001:db8::10` matches `2001:0db8:0000:0000:0000:0000:0000:0010`.

### Q83. Does enabling IPv6 break IPv4-only deployments?

No. IPv4-only policies keep their original canonical form and `ep_sha3`, so existing deployments stay compatible.

### Q84. Can I add IPv6 later?

Yes, in Modify Mode with "Add / Edit IPv6 Authorization", if IPv6 is detected at that time.

### Q85. Does the offline parent signer keep IPv6 fields?

Yes. The offline `.py` parent signer preserves the IPv6 fields when signing air-gapped change requests.

## Chapter 5: IPFS Cybersecurity Lock & Expiry (Q86–Q105)

### Q86. What is IPFS?

IPFS is a distributed storage network where content is addressed by a fingerprint called a CID. If the content changes, the CID changes.

### Q87. What is the IPFS Cybersecurity Lock?

An optional feature that publishes a signed ElysiumX² anchor on IPFS, so browsers can check the anchor's CID independently.

### Q88. Is the IPFS Lock on by default?

No. It is off by default and must be enabled deliberately.

### Q89. Why is there an experimental warning?

Because the IPFS Lock involves extra key-custody and pinning considerations. You must acknowledge the warning before enabling it.

### Q90. What is a CID?

A Content Identifier. ElysiumX² uses CIDv1, which is computed from the content, so it acts like a fingerprint.

### Q91. How is the anchor pinned?

Pinning is outbound-only, using Pinata and Filebase, or by manual upload. The CID is then read back from an independent gateway.

### Q92. What happens to pinning tokens afterwards?

They are zeroized after pinning.

### Q93. Which DNS fields are added when the IPFS Lock is enabled?

Gate 2 `_elysiumx2-pqc.<domain>` also carries `ipfs_cid`, `ipfs_exp` and `ipfs_epoch`.

### Q94. What is ipfs_exp?

The expiry time of the IPFS anchor.

### Q95. What is ipfs_epoch?

A counter that increases with each successor anchor, helping browsers recognize newer versions.

### Q96. What is prev_cid?

A link in a successor anchor that points to the previous anchor's CID, forming a chain.

### Q97. How do I create a successor anchor?

Use the `successor` command of the offline parent `.py` signer.

### Q98. What does a Green Lock with the IPFS Lock mean?

The 3-tier verification passed: DNS, the signed delegation and the IPFS anchor all agree.

### Q99. What does an Amber result mean?

The anchor or certificate has expired. It needs renewal.

### Q100. What does a Red result mean for IPFS?

A mismatch, such as a CID that does not match, or a rogue reinstall, so verification fails.

### Q101. What is the `/.well-known/elysiumx2-anchor` path?

A mirror served by the responder that lets browsers fetch the anchor from your own server.

### Q102. Does the IPFS Lock publish private keys?

No. It publishes the signed public anchor, not private keys.

### Q103. Can I use ElysiumX² without IPFS?

Yes. The IPFS Lock is optional; the 2-tier verification works without it.

### Q104. Where do I turn on the IPFS Lock?

In the 8-phase hybrid PQC flow, during the policy phase.

### Q105. How do I get terminal help about IPFS?

Run `elysiumx2-pqc-certbot help ipfs`.

## Chapter 6: Firewalls — ufw, firewalld, nftables & fail2ban (Q106–Q125)

### Q106. What is ufw?

The Uncomplicated Firewall, a friendly firewall tool commonly used on Ubuntu and Debian.

### Q107. What is firewalld?

A firewall manager commonly used on RHEL, Fedora and similar systems.

### Q108. What is nftables?

The modern Linux kernel firewall framework that ufw and firewalld can use underneath.

### Q109. What is fail2ban?

A tool that reads log files, spots repeated bad behavior, and bans the responsible IP addresses using your firewall.

### Q110. Will Port Shield disable my firewall?

No. It never disables ufw or firewalld and never flushes your rules.

### Q111. Could Port Shield lock me out of SSH?

No. Its snippets never touch SSH port 22 and only concern the signed bound ports.

### Q112. Are firewall snippets applied automatically?

No. They are generated for you to review and apply yourself.

### Q113. How does Port Shield avoid conflicts with ufw?

Its nftables snippet uses its own isolated table, `table inet elysiumx2_port_shield`, and only creates or replaces that table.

### Q114. Which firewall does the wizard detect?

It auto-detects ufw, firewalld, nftables or none, and shows the result next to the Port Shield toggle.

### Q115. How does fail2ban fit in?

Port Shield writes ban lines to a log. A fail2ban filter matches those lines, and a jail bans the IP using an action suited to your firewall.

### Q116. How does fail2ban choose its ban action?

The generated jail picks a `banaction` based on the detected firewall, so it works with ufw, firewalld or nftables.

### Q117. What proxy snippets are generated for rate limiting?

Nginx and Caddy `limit_req` snippets for `/.well-known/elysiumx2-pqc/`.

### Q118. What is SYN flood protection?

A kernel defense (SYN cookies) that helps a server cope with floods of half-open TCP connections. It is configured at the operating-system level, separately from ElysiumX².

### Q119. Do I need to open new TCP ports for ElysiumX²?

Usually no. The responder uses a Unix socket by default. You only need the wizard port temporarily during setup, or you can use the SSH tunnel.

### Q120. How do I reach the wizard if its port is blocked?

Use the `ssh -L` tunnel command printed in your terminal to reach the wizard through SSH.

### Q121. Does the Certificate-Firewall replace a packet firewall?

No. They work at different layers. A packet firewall filters network traffic; the Certificate-Firewall cryptographically binds certificates to endpoints.

### Q122. Can I use Port Shield without fail2ban?

Yes. The in-memory limiter and bans work on their own. fail2ban is an optional extra layer.

### Q123. Where can I read firewall help in the terminal?

Run `elysiumx2-pqc-certbot help firewall`.

### Q124. What happens if I already have custom nftables rules?

The Port Shield table is separate, so your existing tables are not modified by the snippet. Review it before applying, as with any firewall change.

### Q125. Does Port Shield block ICMP ping?

No. Port Shield works on ElysiumX² handshake requests. ICMP handling is up to your own firewall policy.

## Chapter 7: Offline Key Custody, Modify Mode & Troubleshooting (Q126–Q150)

### Q126. What is the parent .py bundle?

A USB-portable Python file containing the parent root key material and an offline signer, named like `elysiumx2-parent-<domain>-<id>.py` or `parental_root_private_key.py`.

### Q127. Does the parent .py need pip packages?

No. It uses only the Python 3 standard library.

### Q128. Where should I keep the parent .py?

Offline, for example on a USB drive stored safely, with backups.

### Q129. Why is the server copy shredded?

So the master key does not remain on an internet-facing server where it could be stolen.

### Q130. What is the 450-second auto-scrub?

After the download screen appears on first run, a 450-second timer counts down. When it reaches zero, temporary files and keys are shredded and the daemon shuts down.

### Q131. What does shredding mean?

Overwriting a file multiple times before deleting it, making recovery much harder.

### Q132. May I rename the parent .py file?

No. The wizard warns against renaming it.

### Q133. How do I start Modify Mode?

Run `elysiumx2-pqc-certbot wizard` again on a server that already has a Tier-2 child certificate.

### Q134. Which port does Modify Mode use?

A fresh random ephemeral port between 9599 and 9699, never 9598.

### Q135. How long do I have to authenticate in Modify Mode?

150 seconds (2.5 minutes). If authentication does not complete, the daemon scrubs and shuts down.

### Q136. What is air-gapped signing?

Creating an unsigned change request on the server, signing it on an offline computer with the parent .py, and pasting the signed response back. The parent key never touches the server.

### Q137. What happens to an uploaded parent .py?

It is multi-pass shredded right after authentication, and the parent key stays only in RAM for that session.

### Q138. What can I change in the Modify Actions Panel?

IPv4 addresses, subdomains/URLs, IPv6 authorization (if detected), authorized ports including RPC ports, and you can rotate the Tier-2 child certificate.

### Q139. Does the live responder need a restart after a modification?

No. It picks up the new delegation automatically on its next request.

### Q140. What does "Finish & Zeroize Parent Key" do?

It zeroes the parent key in RAM, wipes the temporary daemon TLS certificate and shuts down the modify daemon.

### Q141. What if I lose the parent .py?

Modify Mode cannot authenticate without it. Keep offline backups from the start.

### Q142. Why do the DNS gates stay locked?

The TXT records may be missing, mistyped, or not yet propagated. Check them with the MXToolbox, DNSChecker or Google Dig links in the wizard and wait for DNS caches to expire.

### Q143. How many DNS resolvers check my records?

15 independent external DNS resolvers, polled every 15 seconds.

### Q144. What if port 9598 is busy?

The wizard automatically tries ports 9598 to 9608, or you can choose one with `--port`.

### Q145. Why does `verify` exit with an error?

It exits with code 1 when the endpoint is not Green-Lock ready. Run it with `--json` and read the `errors` list.

### Q146. Why do I get 403 port_not_bound?

The request reached a port that is not in the signed `bound_ports`. Add the port through Modify Mode if it should be allowed.

### Q147. Why do real users get 429 responses?

Many users may share one IP address. Raise the Port Shield limit above 15 if needed.

### Q148. How do I check the responder service?

Run `systemctl status elysiumx2-pqc-wrapper` and check that your web server forwards `/.well-known/elysiumx2-pqc` to the Unix socket.

### Q149. How do I run the tests?

Run `npm install`, then `npm test`, `npm run typecheck` and `npm run build`.

### Q150. Where can I get more help?

Run `elysiumx2-pqc-certbot help troubleshooting`, open the Help drawer in the wizard, or read this Wiki.

## Bonus: Public Trust, the Post-Quantum Wrapper & Port-Level Security (B1–B14)

These extra plain-English questions focus on one thing: whether your server gets a true, publicly trusted certificate, how the ElysiumX² post-quantum wrapper sits on top of it, and how that wrapped setup protects your ports.

### B1. Will my server offer a true, publicly trusted TLS certificate?

Yes. When your server has no certificate, **Option 1 — Free Publicly Trusted ECDSA P-384** uses the **built-in ElysiumX² native free public-CA issuance (Let's Encrypt)** to get a real, publicly trusted ECDSA P-384 TLS certificate. Let's Encrypt is trusted by the browsers themselves, so Chrome, Safari, Firefox and Edge show **zero warnings**. You do not need to install any external `certbot` package.

### B2. Do I have to install anything else to get that certificate?

No. The issuer is built into ElysiumX² Certbot and uses only what Node.js already includes. It works the same on Ubuntu, Debian, RHEL, Rocky, AlmaLinux, Fedora, SUSE, Arch and Alpine.

### B3. How does Let's Encrypt know the domain is mine?

With **Let's Encrypt free HTTP-01 domain verification**. Let's Encrypt asks your server for a small check file at a well-known web address on port 80. ElysiumX² Certbot either places that file in your website folder (webroot mode, zero downtime) or answers with a temporary built-in responder on port 80, then removes it right away. Your domain's DNS must point at your server, and port 80 must be reachable from the internet during the check.

### B4. Is the Let's Encrypt certificate free?

Yes, completely free. Let's Encrypt is a nonprofit service funded by sponsors, so site owners pay $0.

### B5. What if my server is offline, on localhost, or on a home LAN?

Let's Encrypt can only issue certificates for public domain names it can reach. For offline, localhost, LAN-only or raw-IP servers, **Option 2 — Standalone Self-Signed ECDSA P-384** is the fallback. ElysiumX² Browser still shows the full Green Lock, but ordinary browsers show their standard self-signed warning, which is why public websites should use Option 1.

### B6. Will the certificate be renewed?

Yes. Let's Encrypt certificates last 90 days. ElysiumX² Certbot runs a daily check and computes a lifetime-synchronized renewal window: **14 days** before expiry for 90-day certificates, **30 days** for 180-day certificates, and **45 days** for 365-day+ certificates. When a renewal runs, it atomically refreshes `leaf-cert.pem`, reloads the active web server (`nginx`, `apache2`, `httpd`, `caddy`, `haproxy`) and `elysiumx2-pqc.service`, and sends server alerts (`/var/log/elysiumx2-pqc/renewal-alerts.log`, syslog/journald, and local `sendmail`/`mail`) stating whether offline `*-downloaded.py` parent signing is needed. You can check yourself with `elysiumx2-pqc-certbot renew-check --cert <fullchain.pem>`.

### B7. What does the ElysiumX² post-quantum wrapper do on top of the real TLS certificate?

It adds a signed security record next to your certificate without replacing it. The wrapper reads the leaf certificate's public key, called `pk_TLS`, and writes that exact key into a manifest signed with **ML-DSA-65**, a post-quantum signature standard (NIST FIPS 204). Because the manifest names your real certificate's key, ElysiumX² Browser can confirm that the certificate it sees is the one you approved.

### B8. How does the IPFS anchor fit in?

If you enable the optional IPFS Cybersecurity Lock, the fingerprint (CID) of your signed anchor is published in DNS and stored on IPFS. ElysiumX² Browser can then compare what your server presents with that public anchor. It is optional and off by default.

### B9. What is the ML-KEM-768 sideband?

ElysiumX² Browser and your server can agree on a shared secret using **ML-KEM-768**, a post-quantum key-establishment standard (NIST FIPS 203). This happens on the ElysiumX² verification path, alongside normal HTTPS, and is called a sideband because it runs next to the ordinary TLS connection rather than changing it.

### B10. Does the wrapper break standard TLS 1.3 or legacy browsers?

No. Ordinary browsers keep using standard TLS 1.3 (or TLS 1.2) with your real ECDSA P-384 certificate exactly as before. They simply ignore the extra ElysiumX² information. Nothing is decrypted or changed for them.

### B11. How does the wrapped setup deliver port-level security?

During setup you choose the exact IPv4 addresses, IPv6 addresses and TCP ports where your website is allowed to live. These are written into the **endpoint certificate-firewall manifest** and signed with ML-DSA-65, so nobody can change the list without breaking the signature.

### B12. What happens if someone connects on a port that is not on the list?

The request is refused with `403 port_not_bound` **before** any cryptographic handshake math runs. The same applies to addresses that are not bound. This stops probing on unexpected ports early and cheaply.

### B13. How does ElysiumX² Port Shield help?

The optional **ElysiumX² Port Shield** limits new handshake inquiries to **15 per client IP, per bound port, per minute** by default. Visitors who already have an active, verified session keep working quickly. Floods of new inquiries get a `429` response with a `Retry-After` time, with no CAPTCHA puzzles.

### B14. Will any of this affect SSH on port 22?

No. Port Shield rules only cover the bound web ports you selected. SSH port 22 and your existing ufw, firewalld or nftables rules are never touched.

## Bonus: Taproot-Style Single-Key ECDSA P-384 Merge (T1–T6)

### T1. What is the Taproot-style single-key merge?

It is an optional way to weld your **domain, IP address, port and post-quantum keys** into **ONE single ECDSA P-384 private key** before the certificate is signed. It uses elliptic-curve key "tweaking", the same math as Bitcoin Taproot, under the name `ELYSIUMX2-MERGE-V1`.

### T2. How does the merge work?

Certbot picks a random base key `d0` with public point `Q0`. It computes a tweak `t` = SHA-384 of `Q0`, the domain, IPv4, IPv6, port, and the SHA-256 hashes of the ML-DSA-65 and ML-KEM-768 public keys. The single merged key is `d_merged = (d0 + t) mod n`, with public key `Q_merged = Q0 + t·G`. Then `d0` is zeroized and deleted, so only the one merged key remains.

### T3. Will Chrome, Safari, Firefox or Edge show a warning?

No. Let's Encrypt signs `Q_merged` directly, so the certificate is a completely normal, publicly trusted ECDSA P-384 certificate. Ordinary browsers cannot tell it apart from any other ECDSA P-384 certificate.

### T4. How does ElysiumX² Browser check it?

The server publishes the public merge metadata as `taproot_merge` in `/.well-known/elysiumx2-pqc`. ElysiumX² Browser takes the live TLS leaf public key `Q_TLS`, recomputes `t` from the actual domain, IP, port and post-quantum keys, and checks `Q0 + t·G == Q_TLS`. A copied certificate used on another IP or port, or with a swapped domain or post-quantum key, fails this check and is rejected (Red Lock). IPFS is not required.

### T5. Is it reverse compatible with existing servers and earlier ElysiumX² browsers?

Yes. The `taproot_merge` field is additive and only appears when a merged key was used. Servers without it keep working exactly as before, and earlier ElysiumX² browsers simply ignore the extra field.

### T6. What if someone hacks my Wi-Fi, poses as my website using its IP from inside the server, and also controls port delegation?

That combined attack is very slim in practice, because it needs several independent compromises at the same time: your local network or DNS path, root access inside the server, and control of port routing. Even if it happened, ElysiumX² Browser still checks the curve equation `Q0 + t·G == Q_TLS`, which has your domain, IP, port and post-quantum identity welded inside the certificate's public key. Any mismatch fails closed, so ElysiumX² Browser blocks even that combined attack cold.
