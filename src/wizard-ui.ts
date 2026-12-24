import { renderGuiHelpDrawer } from "./help.js";
export function renderWizardHtml(options: {
  mode: "first-run" | "modify";
  port: number;
  dnsTimeoutSeconds: number;
  scrubTimeoutSeconds: number;
  modifyUploadTimeoutSeconds: number;
  /** Auto-detected host firewall (ufw / firewalld / nftables / none) shown next to ElysiumX² Port Shield. */
  portShieldFirewall?: string;
}): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>ElysiumX2 PQC Certbot — ${options.mode === "modify" ? "Modify Endpoint Firewall" : "Setup Wizard"}</title>
<style>
  :root {
    --bg: #0b101b;
    --card: #121a2b;
    --card-2: #182338;
    --border: #263654;
    --text: #e6edf7;
    --muted: #93a6c4;
    --green: #16c47f;
    --green-bg: rgba(22, 196, 127, 0.14);
    --amber: #f59e0b;
    --amber-bg: rgba(245, 158, 11, 0.15);
    --red: #ef4444;
    --red-bg: rgba(239, 68, 68, 0.16);
    --blue: #3b82f6;
    --blue-bg: rgba(59, 130, 246, 0.15);
    --radius: 12px;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .banner-lock {
    position: sticky;
    top: 0;
    z-index: 50;
    background: linear-gradient(90deg, #7f1d1d, #991b1b);
    color: #fff;
    padding: 10px 18px;
    font-size: 13px;
    font-weight: 600;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    border-bottom: 1px solid #ef4444;
  }
  .wrap { max-width: 980px; margin: 24px auto 64px; padding: 0 18px; }
  header {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 12px;
    margin-bottom: 20px;
  }
  .brand { display: flex; align-items: center; gap: 12px; }
  .shield {
    width: 40px; height: 40px; border-radius: 10px;
    background: linear-gradient(135deg, #16c47f, #0ea5e9);
    display: flex; align-items: center; justify-content: center;
    font-weight: 800; color: #05131f; font-size: 18px;
  }
  h1 { margin: 0; font-size: 20px; }
  .sub { color: var(--muted); font-size: 13px; }
  .badge {
    display: inline-flex; align-items: center; gap: 6px;
    padding: 4px 10px; border-radius: 999px; font-size: 12px; font-weight: 600;
    border: 1px solid var(--border); background: var(--card-2);
  }
  .badge.green { color: var(--green); border-color: rgba(22,196,127,0.4); background: var(--green-bg); }
  .badge.amber { color: var(--amber); border-color: rgba(245,158,11,0.4); background: var(--amber-bg); }
  .badge.red { color: var(--red); border-color: rgba(239,68,68,0.4); background: var(--red-bg); }
  .badge.blue { color: #60a5fa; border-color: rgba(59,130,246,0.4); background: var(--blue-bg); }
  .stepper {
    display: grid; grid-template-columns: repeat(5, 1fr); gap: 8px; margin-bottom: 20px;
  }
  .step-pill {
    padding: 10px 12px; border-radius: 10px; background: var(--card); border: 1px solid var(--border);
    font-size: 12px; color: var(--muted); text-align: center; font-weight: 600;
  }
  .step-pill.active { border-color: var(--blue); color: #fff; background: var(--blue-bg); }
  .step-pill.done { border-color: var(--green); color: var(--green); background: var(--green-bg); }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: var(--radius);
    padding: 20px; margin-bottom: 16px;
  }
  .card h2 { margin: 0 0 8px; font-size: 17px; }
  .card h3 { margin: 16px 0 8px; font-size: 14px; color: #cbd5e1; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
  @media (max-width: 760px) { .grid-2 { grid-template-columns: 1fr; } .stepper { grid-template-columns: 1fr 1fr; } }
  label { display: block; font-size: 13px; color: var(--muted); margin-bottom: 6px; font-weight: 600; }
  input[type="text"], input[type="number"], select, textarea {
    width: 100%; background: #0c1322; color: var(--text); border: 1px solid var(--border);
    border-radius: 8px; padding: 10px 12px; font-size: 13px; font-family: inherit;
  }
  textarea { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; min-height: 110px; }
  .chip-list { display: flex; flex-wrap: wrap; gap: 8px; margin: 8px 0; }
  .chip {
    display: inline-flex; align-items: center; gap: 6px; padding: 6px 10px;
    border-radius: 8px; background: var(--card-2); border: 1px solid var(--border); font-size: 12px;
  }
  .chip input { margin: 0; }
  .row { display: flex; gap: 8px; align-items: center; flex-wrap: wrap; }
  .btn {
    background: var(--blue); color: #fff; border: none; border-radius: 8px;
    padding: 10px 16px; font-size: 13px; font-weight: 600; cursor: pointer;
    display: inline-flex; align-items: center; gap: 6px;
  }
  .btn:hover:not(:disabled) { filter: brightness(1.1); }
  .btn:disabled { opacity: 0.45; cursor: not-allowed; }
  .btn.green { background: var(--green); color: #05131f; }
  .btn.red { background: var(--red); color: #fff; }
  .btn.secondary { background: var(--card-2); color: var(--text); border: 1px solid var(--border); }
  .alert {
    padding: 12px 14px; border-radius: 10px; font-size: 13px; margin: 12px 0;
    border: 1px solid var(--border); background: var(--card-2);
  }
  .alert.warn { border-color: rgba(245,158,11,0.5); background: var(--amber-bg); color: #fde68a; }
  .alert.danger { border-color: rgba(239,68,68,0.6); background: var(--red-bg); color: #fecaca; }
  .alert.ok { border-color: rgba(22,196,127,0.5); background: var(--green-bg); color: #a7f3d0; }
  .code-box {
    background: #070b14; border: 1px solid var(--border); border-radius: 8px;
    padding: 10px 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
    font-size: 12px; word-break: break-all; color: #93c5fd;
  }
  .timer-bar { height: 8px; background: #1e293b; border-radius: 999px; overflow: hidden; margin-top: 8px; }
  .timer-fill { height: 100%; background: linear-gradient(90deg, var(--green), var(--amber), var(--red)); transition: width 1s linear; }
  .dns-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(175px, 1fr)); gap: 6px; margin-top: 10px; }
  .dns-cell {
    padding: 6px 8px; border-radius: 8px; font-size: 11px; border: 1px solid var(--border);
    background: #0d1526; display: flex; justify-content: space-between; align-items: center;
  }
  .dns-cell.matched { border-color: rgba(22,196,127,0.5); background: var(--green-bg); color: #a7f3d0; }
  .dns-cell.pending { border-color: rgba(245,158,11,0.4); color: #fde68a; }
  .dns-cell.error { border-color: rgba(239,68,68,0.4); color: #fca5a5; }
  .hidden { display: none !important; }
  .footer-nav { display: flex; justify-content: space-between; align-items: center; margin-top: 18px; }
</style>
</head>
<body>
<div id="lockBanner" class="banner-lock">
  <span>DO NOT close, refresh, or navigate away from this screen — leaving or letting the session timer expire immediately terminates this ephemeral daemon and shreds temporary keys.</span>
  <span id="globalTimerBadge" class="badge amber">Session Active</span>
</div>

<div class="wrap">
  <header>
    <div class="brand">
      <div class="shield">X2</div>
      <div>
        <h1>ElysiumX2 Post-Quantum Certbot v1.0.0</h1>
        <div class="sub">ElysiumX2 Domain Verification &amp; Cryptographic Certificate-Firewall (Port ${options.port})</div>
      </div>
    </div>
    <div class="row">
      <span id="modeBadge" class="badge blue">${options.mode === "modify" ? "Modify Existing Cert (Ephemeral Port " + options.port + ")" : "First-Run Setup (Port " + options.port + ")"}</span>
      <span id="tpmBadge" class="badge">Scanning TPM...</span>
    </div>
  </header>

  <div id="firstRunApp" class="${options.mode === "modify" ? "hidden" : ""}">
    <div class="stepper">
      <div class="step-pill active" id="pill-1">1. Network &amp; Ports</div>
      <div class="step-pill" id="pill-2">2. Domains &amp; Socket</div>
      <div class="step-pill" id="pill-3">3. Two-Gate DNS (2h)</div>
      <div class="step-pill" id="pill-4">4. Issue &amp; Self-Test</div>
      <div class="step-pill" id="pill-5">5. Parent .py &amp; Scrub</div>
    </div>

    <!-- SCREEN 1 -->
    <section id="screen-1" class="card">
      <h2>Screen 1 — Server &amp; Network Auto-Discovery (Cryptographic Certificate-Firewall)</h2>
      <p class="sub">Every selected IP, port, and domain is cryptographically embedded into your Tier-2 Child Certificate and per-session ZK + ML-KEM handshake. Unauthorized IPs or ports fail closed (Red Lock).</p>

      <div style="margin-top:12px;">
        <label for="setupMode">Deployment Mode</label>
        <select id="setupMode">
          <option value="wrap">Wrap Existing TLS Certificate (Nginx / Apache / Caddy / Plesk / cPanel)</option>
          <option value="standalone">Standalone Self-Certified PQC (CA-less, 15-DNS Anchored)</option>
          <option value="dual">Dual Mode (Wrap Existing TLS + Standalone Self-Certified PQC Anchor)</option>
        </select>
      </div>

      <h3>Authorized Server IPs (Auto-Detected IPv4 &amp; IPv6)</h3>
      <div id="cdnWarning" class="alert warn hidden"></div>
      <div id="ipList" class="chip-list"></div>
      <div class="row" style="margin-top:8px;">
        <input type="text" id="customIpInput" placeholder="Add additional IPv4, IPv6, or CIDR (e.g. 203.0.113.10 or 10.0.0.0/24)" style="flex:1;" />
        <button class="btn secondary" type="button" onclick="addCustomIp()">+ Add IP / CIDR</button>
      </div>

      <h3>Parallel IPv6 Authorization (Auto-Detection Gate)</h3>
      <div id="ipv6StatusBox" class="alert">Scanning host interfaces, AAAA records and tcp6 listening ports...</div>
      <label class="chip" id="ipv6EnableChip" style="cursor:pointer; padding:10px;">
        <input type="checkbox" id="ipv6EnableToggle" onchange="onIpv6Toggle()" disabled />
        <span><strong>Enable Parallel IPv6 Authorization</strong> (bind global IPv6 addresses + tcp6 ports into the certificate-firewall)</span>
      </label>
      <div id="ipv6Details" class="hidden" style="margin-top:10px;">
        <label>Detected Global IPv6 Addresses (auto-selected)</label>
        <div id="ipv6AddrList" class="chip-list"></div>
        <div class="row" style="margin-top:8px;">
          <input type="text" id="customIpv6Input" placeholder="Add additional global IPv6 or IPv6 CIDR (e.g. 2001:db8::10)" style="flex:1;" />
          <button class="btn secondary" type="button" id="customIpv6Btn" onclick="addCustomIpv6()">+ Add IPv6</button>
        </div>
        <label style="margin-top:10px;">Detected tcp6 Listening Ports (auto-selected)</label>
        <div id="tcp6PortList" class="chip-list"></div>
      </div>

      <h3>Authorized Ports (Auto-Detected Web, Control Panels &amp; Encrypted RPC)</h3>
      <div id="panelBadges" class="row" style="margin-bottom:8px;"></div>
      <div id="portList" class="chip-list"></div>
      <div class="grid-2" style="margin-top:10px;">
        <div>
          <label for="rpcPresetSelect">Preset Encrypted / RPC Port Groups</label>
          <div class="row">
            <select id="rpcPresetSelect" style="flex:1;"></select>
            <button class="btn secondary" type="button" onclick="addPresetGroup()">+ Add Group</button>
          </div>
        </div>
        <div>
          <label for="customPortInput">Custom Port or Range</label>
          <div class="row">
            <input type="text" id="customPortInput" placeholder="e.g. 8545, 9443, 9000-9002" style="flex:1;" />
            <button class="btn secondary" type="button" onclick="addCustomPorts()">+ Add Port(s)</button>
          </div>
        </div>
      </div>

      <div class="footer-nav">
        <span class="sub">Zero Plesk / cPanel port conflicts — runtime uses Unix Domain Socket by default.</span>
        <button class="btn" type="button" onclick="goStep(2)">Next: Domains &amp; Transport &rarr;</button>
      </div>
    </section>

    <!-- SCREEN 2 -->
    <section id="screen-2" class="card hidden">
      <h2>Screen 2 — Domains, Subdomains &amp; Runtime Responder Transport</h2>
      <div class="grid-2">
        <div>
          <label for="rootDomainInput">Root Domain (Required Anchor)</label>
          <input type="text" id="rootDomainInput" placeholder="example.com" onchange="refreshIpv6ForDomain()" />
        </div>
        <div>
          <label for="subdomainPolicy">Subdomain / Wildcard Policy</label>
          <select id="subdomainPolicy" onchange="onSubdomainPolicyChange()">
            <option value="root-only">Root domain only (example.com)</option>
            <option value="root-www">Root + www (example.com, www.example.com)</option>
            <option value="wildcard">Wildcard bound to Root IP (*.example.com)</option>
            <option value="explicit">Explicit Subdomain List</option>
          </select>
        </div>
      </div>
      <div id="explicitSubdomainsWrap" class="hidden" style="margin-top:10px;">
        <label for="explicitSubdomainsInput">Explicit Subdomains (comma-separated)</label>
        <input type="text" id="explicitSubdomainsInput" placeholder="api.example.com, rpc.example.com, panel.example.com" />
      </div>

      <!-- Zero-certificate ECDSA P-384 leaf bootstrap (cross-distro auto-detection) -->
      <div id="leafBootstrapPanel" class="hidden" style="margin-top:14px; padding:12px; border:1px solid var(--amber); border-radius:var(--radius); background:var(--amber-bg);">
        <h3 style="margin-top:0;">No Existing TLS Certificate Detected</h3>
        <p class="sub" id="leafBootstrapIntro">ElysiumX&sup2; scanned this server for an existing HTTPS certificate for your domain. None was found, so we can build a maximum-strength ECDSA P-384 (secp384r1 + SHA-384) TLS 1.3 certificate for you and wrap it with ElysiumX&sup2; post-quantum protection. Pick one path:</p>
        <div class="sub" id="leafDistroInfo" style="margin-bottom:8px;"></div>
        <label style="display:flex; gap:6px; align-items:flex-start; margin-bottom:8px;"><input type="checkbox" id="leafTaprootMerge" style="margin-top:3px;" /> <span class="sub"><b>Taproot-style single-key ECDSA P-384 merge (ELYSIUMX2-MERGE-V1)</b> &mdash; optional. Welds your domain, IP, port and post-quantum keys into ONE merged private key before the certificate is signed, then burns the base key d0. The certificate stays a completely standard ECDSA P-384 certificate for Chrome, Safari, Firefox and Edge, and <code>/.well-known/elysiumx2-pqc</code> publishes <code>taproot_merge</code> so ElysiumX&sup2; Browser can check Q0 + t&middot;G = Q_TLS. Leave unticked to keep the ordinary key.</span></label>
        <div class="grid-2">
          <div style="padding:10px; border:1px solid var(--border); border-radius:var(--radius); background:var(--card);">
            <strong>1. Free Publicly Trusted ECDSA P-384 + ElysiumX&sup2; PQC Wrap</strong>
            <div class="sub" style="margin:6px 0;">Recommended for public websites &mdash; zero warnings in Chrome/Safari/Firefox/Edge + Green Lock in ElysiumX&sup2;. Uses the built-in ElysiumX&sup2; native free public-CA issuance (Let's Encrypt) &mdash; works out of the box on every Linux, with no extra packages to install, and renews automatically around day 60.</div>
            <label for="leafEmailInput">Contact email (optional)</label>
            <input type="email" id="leafEmailInput" placeholder="admin@example.com" />
            <label for="leafWebrootInput" style="margin-top:6px;">Website folder / webroot (optional)</label>
            <input type="text" id="leafWebrootInput" placeholder="Auto-detect from Nginx / Apache / Caddy, else use port 80" />
            <label for="leafChallengeSelect" style="margin-top:6px;">Domain check method</label>
            <select id="leafChallengeSelect">
              <option value="auto">Automatic: webroot if found, otherwise built-in port 80</option>
              <option value="webroot">Webroot (zero downtime, served by your web server)</option>
              <option value="standalone">Built-in standalone responder on port 80</option>
            </select>
            <label style="display:flex; gap:6px; align-items:flex-start; margin-top:8px;"><input type="checkbox" id="leafAgreeTos" style="margin-top:3px;" /> <span class="sub">I agree to the Let's Encrypt Terms of Service.</span></label>
            <label style="display:flex; gap:6px; align-items:flex-start; margin-top:4px;"><input type="checkbox" id="leafStaging" style="margin-top:3px;" /> <span class="sub">Staging / dry-run (test only; staging certificates are not trusted by browsers).</span></label>
            <button class="btn" type="button" id="leafPublicBtn" style="margin-top:8px;" onclick="bootstrapLeaf('public-free')">Get Free Publicly Trusted P-384 + Wrap</button>
          </div>
          <div style="padding:10px; border:1px solid var(--border); border-radius:var(--radius); background:var(--card);">
            <strong>2. Standalone Self-Signed ECDSA P-384 + ElysiumX&sup2; PQC Wrap</strong>
            <div class="sub" style="margin:6px 0;">Offline / localhost / LAN-only fallback. Zero external CA &mdash; instant local generation, full Green Lock in ElysiumX&sup2; Browser; standard self-signed warning in legacy browsers. Public websites should use Option 1.</div>
            <button class="btn green" type="button" id="leafSelfBtn" style="margin-top:8px;" onclick="bootstrapLeaf('self-signed')">Generate Standalone P-384 + Wrap</button>
          </div>
        </div>
        <div id="leafBootstrapResult" class="code-box hidden" style="margin-top:10px; white-space:pre-wrap;"></div>
        <div id="leafFallbackOffer" class="hidden" style="margin-top:8px;">
          <button class="btn green" type="button" onclick="bootstrapLeaf('self-signed')">Use Standalone Self-Signed ECDSA P-384 Instead</button>
        </div>
      </div>
      <div id="leafFoundBox" class="alert hidden" style="margin-top:14px;"></div>

      <div class="grid-2" style="margin-top:14px;">
        <div>
          <label for="transportSelect">Runtime Responder Transport</label>
          <select id="transportSelect" onchange="onTransportChange()">
            <option value="unix">Unix Domain Socket (/run/elysiumx2-pqc/wrapper.sock) — Default, Zero TCP Ports</option>
            <option value="tcp">Custom Localhost TCP Port (127.0.0.1:41943 — Non-Plesk)</option>
          </select>
        </div>
        <div>
          <label for="transportValue">Socket Path / Localhost Port</label>
          <input type="text" id="transportValue" value="/run/elysiumx2-pqc/wrapper.sock" />
        </div>
      </div>

      <div class="grid-2" style="margin-top:14px;">
        <div>
          <label for="kemSuiteSelect">Post-Quantum KEM Suite</label>
          <select id="kemSuiteSelect">
            <option value="ML-KEM-1024">ML-KEM-1024 (NIST Level 5 — Recommended)</option>
            <option value="ML-KEM-768">ML-KEM-768 (NIST Level 3)</option>
          </select>
        </div>
        <div>
          <label>Hardware Key Protection (TPM 2.0)</label>
          <label class="chip" style="cursor:pointer;">
            <input type="checkbox" id="tpmToggle" />
            <span id="tpmToggleLabel">Record TPM 2.0 preference (experimental/planned — software key storage in v1.0)</span>
          </label>
        </div>
      </div>

      <div class="footer-nav">
        <button class="btn secondary" type="button" onclick="goStep(1)">&larr; Back</button>
        <button class="btn" type="button" onclick="prepareDnsStep()">Next: Two-Gate ElysiumX2 DNS Verification &rarr;</button>
      </div>

      <!-- Phase 1: Validity Lifetime & optional IPFS Cybersecurity Lock -->
      <div class="grid-2" style="margin-top:14px;">
        <div>
          <label for="validitySelect">Certificate Validity Lifetime (lock / recovery horizon)</label>
          <select id="validitySelect">
            <option value="90d">90 days</option>
            <option value="1y">1 year (365 days)</option>
            <option value="2y">2 years (730 days — hard maximum)</option>
          </select>
        </div>
        <div>
          <label for="privatePortsInput">Private / Admin Ports (optional, salted-hash committed — never published in plaintext)</label>
          <input type="text" id="privatePortsInput" placeholder="e.g. 10000, 2083" />
        </div>
      </div>
      <div style="margin-top:14px; padding:12px; border:1px solid var(--border); border-radius:var(--radius);">
        <label class="chip" style="cursor:pointer;">
          <input type="checkbox" id="ipfsLockToggle" onchange="onIpfsLockToggle()" />
          <span><strong>Enable IPFS Cybersecurity Lock</strong> (optional, experimental — OFF by default)</span>
        </label>
        <div id="ipfsLockPanel" class="hidden" style="margin-top:10px;">
          <div class="alert danger" id="ipfsWarningBox">
            <strong id="ipfsWarningTitle"></strong>
            <div id="ipfsWarningBody" style="margin-top:6px;"></div>
          </div>
          <label class="chip" style="cursor:pointer; padding:10px;">
            <input type="checkbox" id="ipfsWarnAck" />
            <span><strong>I understand and acknowledge</strong> this experimental protocol and key-custody disclaimer.</span>
          </label>
          <div class="sub" style="margin-top:8px;">Free-tier pinning (transparent pricing):</div>
          <ul class="sub" id="ipfsPinnerInfo">
            <li><strong>Pinata Free</strong> — $0/mo: 1 GB storage / 500 pinned files. REST upload API, Authorization: Bearer JWT.</li>
            <li><strong>Filebase Free</strong> — $0/mo: 5 GB storage / 500 pinned files. IPFS Pinning Service API https://api.filebase.io/v1/ipfs/pins, Authorization: Bearer token.</li>
            <li><strong>Manual Upload fallback</strong> — download the ~2 KB anchor, pin it anywhere, paste the CID to verify.</li>
          </ul>
        </div>
      </div>
      <div style="margin-top:14px; padding:12px; border:1px solid var(--border); border-radius:var(--radius);">
        <label class="chip" style="cursor:pointer;">
          <input type="checkbox" id="portShieldToggle" onchange="onPortShieldToggle()" />
          <span><strong>Enable ElysiumX&sup2; Port Shield</strong> (optional handshake rate limiter &amp; temporary-ban guard &mdash; OFF by default)</span>
        </label>
        <div id="portShieldPanel" class="hidden" style="margin-top:10px;">
          <label for="portShieldMaxInput">Max handshakes / port / min</label>
          <input type="number" id="portShieldMaxInput" min="1" max="600" step="1" value="15" style="max-width:140px;" />
          <div class="sub" style="margin-top:6px;">Default 15 per originating IP per bound port per minute. Only <em>new</em> cryptographic handshakes count &mdash; fast-clicking users with an active session are not delayed. Lower = tighter security; higher = better for heavy shared-NAT traffic (offices, mobile carriers).</div>
          <div class="sub" style="margin-top:6px;">Auto-detected firewall: <strong id="portShieldFirewallLabel">${options.portShieldFirewall ?? "none"}</strong>. Generated kernel snippets use an isolated nftables table and/or a fail2ban jail, never touch SSH port 22, and never disable ufw or firewalld.</div>
        </div>
      </div>
      <div class="footer-nav">
        <span class="sub">8-Phase hierarchy: Policy &rarr; Gate 1 (pre-keygen) &rarr; Keygen &rarr; IPFS pin &rarr; Gate 2 &rarr; Custody &rarr; Activation</span>
        <button class="btn green" type="button" onclick="phaseStartPolicy()">Start 8-Phase Hybrid PQC Flow (Gate 1 first) &rarr;</button>
      </div>
    </section>

    <!-- SCREEN 3 -->
    <section id="screen-3" class="card hidden">
      <h2>Screen 3 — Consolidated Two-Gate ElysiumX2 DNS Verification (2-Hour Window)</h2>
      <div class="alert danger">
        <strong>STRICT SESSION LOCK:</strong> Do NOT close, refresh, or navigate away from this screen until BOTH TXT records verify across the 15 external DNS resolvers. Leaving this screen or letting the <strong>2-hour (7,200s)</strong> timer expire immediately kills this daemon and shreds all temporary keys.
      </div>

      <div class="row" style="justify-content:space-between; margin:10px 0;">
        <span class="badge amber" id="dnsCountdownLabel">DNS Verification Window Remaining: 02:00:00</span>
        <button class="btn secondary" type="button" onclick="pollDnsNow()">Check 15 DNS Resolvers Now</button>
      </div>
      <div class="timer-bar"><div id="dnsTimerBar" class="timer-fill" style="width:100%;"></div></div>

      <div class="grid-2" style="margin-top:14px;">
        <div class="card" style="margin:0; background:var(--card-2);">
          <div class="row" style="justify-content:space-between;">
            <strong>Gate 1 — Domain Ownership Proof</strong>
            <span id="gate1Badge" class="badge amber">Pending (0/15)</span>
          </div>
          <p class="sub">Add this temporary TXT record to prove domain operator ownership:</p>
          <div class="code-box" id="gate1RecordBox">Generating...</div>
          <div class="row" style="margin-top:8px;">
            <button class="btn secondary" type="button" onclick="copyText('gate1RecordBox')">Copy Gate 1 TXT</button>
            <a id="gate1MxLink" class="btn secondary" target="_blank" rel="noopener">Verify on MXToolbox</a>
            <a id="gate1DnsCheckerLink" class="btn secondary" target="_blank" rel="noopener">DNSChecker</a>
            <a id="gate1DigLink" class="btn secondary" target="_blank" rel="noopener">Google Dig</a>
          </div>
        </div>

        <div class="card" style="margin:0; background:var(--card-2);">
          <div class="row" style="justify-content:space-between;">
            <strong>Gate 2 — PQC Child &amp; Endpoint Firewall Anchor</strong>
            <span id="gate2Badge" class="badge amber">Locked until Gate 1 passes</span>
          </div>
          <p class="sub">Add this permanent/rotating TXT record for ElysiumX2 Green Lock verification:</p>
          <div class="code-box" id="gate2RecordBox">Generating...</div>
          <div class="row" style="margin-top:8px;">
            <button class="btn secondary" type="button" onclick="copyText('gate2RecordBox')">Copy Gate 2 TXT</button>
            <a id="gate2MxLink" class="btn secondary" target="_blank" rel="noopener">Verify on MXToolbox</a>
            <a id="gate2DnsCheckerLink" class="btn secondary" target="_blank" rel="noopener">DNSChecker</a>
            <a id="gate2DigLink" class="btn secondary" target="_blank" rel="noopener">Google Dig</a>
          </div>
        </div>
      </div>

      <div id="ipv6GateBox" class="grid-2 hidden" style="margin-top:14px;">
        <div class="card" style="margin:0; background:var(--card-2);">
          <div class="row" style="justify-content:space-between;">
            <strong>Gate 2 (IPv6) — Domain AAAA Record Match</strong>
            <span id="aaaaBadge" class="badge amber">Pending (0/15)</span>
          </div>
          <p class="sub">Your domain's AAAA record must resolve to the bound global IPv6 address(es):</p>
          <div class="code-box" id="aaaaRecordBox">...</div>
          <div class="row" style="margin-top:8px;">
            <button class="btn secondary" type="button" onclick="copyText('aaaaRecordBox')">Copy AAAA</button>
            <a id="aaaaMxLink" class="btn secondary" target="_blank" rel="noopener">Verify on MXToolbox</a>
            <a id="aaaaDnsCheckerLink" class="btn secondary" target="_blank" rel="noopener">DNSChecker</a>
            <a id="aaaaDigLink" class="btn secondary" target="_blank" rel="noopener">Google Dig</a>
          </div>
        </div>
        <div class="card" style="margin:0; background:var(--card-2);">
          <div class="row" style="justify-content:space-between;">
            <strong>Gate 2 (IPv6) — Parallel IPv6 TXT Binding</strong>
            <span id="txtV6Badge" class="badge amber">Locked until Gate 1 passes</span>
          </div>
          <p class="sub">Add this IPv6-specific TXT record (<code>_elysiumx2-pqc-v6</code>) in parallel with Gate 2:</p>
          <div class="code-box" id="gate2Ipv6RecordBox">Generating...</div>
          <div class="row" style="margin-top:8px;">
            <button class="btn secondary" type="button" onclick="copyText('gate2Ipv6RecordBox')">Copy IPv6 TXT</button>
            <a id="gate2Ipv6MxLink" class="btn secondary" target="_blank" rel="noopener">Verify on MXToolbox</a>
            <a id="gate2Ipv6DnsCheckerLink" class="btn secondary" target="_blank" rel="noopener">DNSChecker</a>
            <a id="gate2Ipv6DigLink" class="btn secondary" target="_blank" rel="noopener">Google Dig</a>
          </div>
        </div>
      </div>

      <h3>Live 15-External-DNS Resolver Quorum Status (Auto-Polls Every 15s)</h3>
      <div id="dnsResolverGrid" class="dns-grid"></div>

      <div class="footer-nav">
        <button class="btn secondary" type="button" onclick="goStep(2)">&larr; Back</button>
        <button id="dnsNextBtn" class="btn green" type="button" disabled onclick="runIssueAndSelfTest()">Next: Issue Child Certificate &amp; Run Green-Lock Test &rarr;</button>
      </div>
    </section>

    <!-- SCREEN 4 -->
    <section id="screen-4" class="card hidden">
      <h2>Screen 4 — Tier-2 Child Certificate Issuance &amp; Live ElysiumX2 Green-Lock Self-Test</h2>
      <div id="issueStatusBox" class="alert">Signing Endpoint-Bound Tier-2 Child Certificate and running live self-test...</div>
      <div id="selfTestResults" class="chip-list"></div>
      <div id="snippetPreview" class="code-box hidden" style="margin-top:12px; white-space:pre-wrap;"></div>
      <div class="footer-nav">
        <span class="sub">450-second parent .py download &amp; auto-scrub timer starts ONLY after self-test passes.</span>
        <button id="toFinalBtn" class="btn green" type="button" disabled onclick="enterFinalScrubScreen()">Proceed to Final Screen: Download Parent .py Bundle &rarr;</button>
      </div>
    </section>

    <!-- SCREEN 5 -->
    <section id="screen-5" class="card hidden">
      <h2>Screen 5 — Download USB-Portable Parent .py Bundle &amp; 450-Second Auto-Scrub</h2>

      <div class="alert danger">
        <strong>IRREVERSIBLE CUSTODY WARNING (LIKE A BITCOIN SEED):</strong> Your issued Tier-2 child certificate is <strong>cryptographically locked</strong> to its bound IPs, ports, and domains/subdomains. <strong>If you lose this offline parent <code>.py</code> file, no changes can be made, and with IPFS Lock enabled your domain remains locked until its expiry date.</strong> Download and verify it below before scrubbing.
      </div>

      <div class="row" style="justify-content:space-between; margin:10px 0;">
        <span class="badge red" id="scrubCountdownLabel">Auto-Scrub Countdown: 450s remaining</span>
        <span class="badge blue" id="bundleShaBadge">SHA-256: ...</span>
        <span class="badge amber" id="bundleExpiryBadge">Delegation Expires: ...</span>
      </div>
      <div class="timer-bar"><div id="scrubTimerBar" class="timer-fill" style="width:100%;"></div></div>

      <div class="row" style="margin-top:14px;">
        <a id="downloadBundleBtn" class="btn green" href="#" download>Download Parent .py Root Bundle</a>
        <label class="chip" style="cursor:pointer;">
          <input type="checkbox" id="autoCopyToggle" onchange="onAutoCopyToggle()" />
          <span>Auto-Copy Toggle (Copy full .py payload for headless/CLI)</span>
        </label>
      </div>
      <textarea id="bundlePayloadBox" class="hidden" readonly style="margin-top:10px;"></textarea>

      <div class="alert warn" style="margin-top:14px;">
        <strong>ANTI-RENAME SECURITY WARNING:</strong> Do NOT rename, copy, or move this <code>.py</code> file elsewhere on the live server to evade deletion. Keeping the Tier-1 parent root key on the server breaks the zero-root-key security model. Store it offline on a USB drive only.
      </div>

      <div class="card" style="margin-top:12px; background:var(--card-2);">
        <label for="verifyBundleFileInput"><strong>Step 2 — Verify Downloaded File Locally Before Scrubbing (never uploaded):</strong></label>
        <div class="row" style="margin-top:6px;">
          <input type="file" id="verifyBundleFileInput" accept=".py" onchange="verifyDownloadedBundleFile(this)" />
        </div>
        <div class="sub" style="margin-top:4px;">Select the downloaded <code>*-downloaded.py</code> file (browser duplicates like <code>...-downloaded (1).py</code> are also accepted). For headless/CLI workflows, submit <code>verifiedFilename</code> + <code>verifiedSha256</code> to <code>POST /api/confirm-scrub</code>.</div>
        <div id="verifyBundleStatus" class="sub" style="margin-top:6px;">Select the downloaded .py file (hashed locally in your browser with SHA-256) to unlock early server scrub.</div>
      </div>

      <label class="chip" style="cursor:pointer; margin-top:10px; padding:12px;">
        <input type="checkbox" id="confirmShredCheck" disabled onchange="updateConfirmScrubState()" />
        <span><strong>I have verified and saved my parent .py file offline/to USB — allow immediate secure deletion of the parent certificate from this server</strong></span>
      </label>

      <div class="footer-nav">
        <span class="sub">When confirmed or at 0s, the daemon multi-pass shreds the .py file, wipes the port ${options.port} TLS cert, and shuts down.</span>
        <button id="confirmShredBtn" class="btn red" type="button" disabled onclick="confirmAndScrub()">Confirm &amp; Securely Scrub Server Now</button>
      </div>
    </section>
  </div>


    <!-- 8-PHASE FLOW SCREENS -->
    <section id="phase-gate1" class="card hidden">
      <h2>Phase 2 — Gate 1: Domain Ownership Proof (before any key generation)</h2>
      <div class="alert">Publish this TXT record. No Parent Root key, Child key/cert, or IPFS pin is generated until Gate 1 passes across the 15 DNS resolvers.</div>
      <div class="code-box" id="phaseGate1Record" style="white-space:pre-wrap;"></div>
      <div class="row" style="margin-top:8px;">
        <a id="phaseGate1Mx" target="_blank" rel="noopener">MXToolbox</a> · <a id="phaseGate1Dc" target="_blank" rel="noopener">DNSChecker</a> · <a id="phaseGate1Dig" target="_blank" rel="noopener">Google Dig</a>
      </div>
      <div id="phaseGate1Status" class="alert" style="margin-top:10px;">Waiting for Gate 1 propagation...</div>
      <div class="footer-nav">
        <button class="btn secondary" type="button" onclick="phaseCheckGate1()">Check Gate 1 Now</button>
        <button class="btn green" id="phaseKeygenBtn" type="button" disabled onclick="phaseKeygen()">Next: Phase 3 In-Memory Keygen &rarr;</button>
      </div>
    </section>

    <section id="phase-keygen" class="card hidden">
      <h2>Phase 3 / 4 — In-Memory Keygen, Canonical Anchor &amp; IPFS Pinning</h2>
      <div id="phaseKeygenInfo" class="code-box" style="white-space:pre-wrap;"></div>
      <div id="phaseIpfsPanel" class="hidden" style="margin-top:12px;">
        <h3>Phase 4 — Temporary Outbound-Only IPFS Pinning &amp; Gateway Read-Back</h3>
        <div class="row">
          <a id="phaseAnchorDownload" class="btn secondary" href="#">Download anchor file (manual upload fallback)</a>
          <span class="badge blue" id="phaseCidBadge">CID_expected: ...</span>
        </div>
        <div class="grid-2" style="margin-top:10px;">
          <div><label for="pinataJwtInput">Pinata JWT (kept in RAM only, zeroized after Phase 4)</label><input type="password" id="pinataJwtInput" autocomplete="off" /></div>
          <div><label for="filebaseTokenInput">Filebase Token (kept in RAM only, zeroized after Phase 4)</label><input type="password" id="filebaseTokenInput" autocomplete="off" /></div>
        </div>
        <div style="margin-top:10px;"><label for="manualCidInput">Or paste CID after manual upload</label><input type="text" id="manualCidInput" placeholder="bafkrei..." /></div>
        <button class="btn" type="button" onclick="phasePin()" style="margin-top:10px;">Pin &amp; Verify Read-Back</button>
        <div id="phasePinStatus" class="alert hidden" style="margin-top:10px; white-space:pre-wrap;"></div>
      </div>
      <div class="footer-nav">
        <button class="btn green" id="phaseGate2PrepBtn" type="button" onclick="phasePrepareGate2()">Next: Phase 5 Gate 2 DNS Anchor &rarr;</button>
      </div>
    </section>

    <section id="phase-gate2" class="card hidden">
      <h2>Phase 5 — Gate 2: Atomic DNS Anchor Publication (Locked 2-Hour Window)</h2>
      <div class="code-box" id="phaseGate2Record" style="white-space:pre-wrap;"></div>
      <div class="code-box hidden" id="phaseGate2V6Record" style="white-space:pre-wrap; margin-top:8px;"></div>
      <div class="row" style="margin-top:8px;">
        <a id="phaseGate2Mx" target="_blank" rel="noopener">MXToolbox</a> · <a id="phaseGate2Dc" target="_blank" rel="noopener">DNSChecker</a> · <a id="phaseGate2Dig" target="_blank" rel="noopener">Google Dig</a>
      </div>
      <div id="phaseGate2Status" class="alert" style="margin-top:10px;">Waiting for Gate 2 propagation...</div>
      <div class="footer-nav">
        <button class="btn secondary" type="button" onclick="phaseCheckGate2()">Check Gate 2 Now</button>
        <button class="btn green" id="phaseActivateBtn" type="button" disabled onclick="phaseActivate()">Next: Phase 6/7 Export parental_root_private_key.py &amp; Activate &rarr;</button>
      </div>
    </section>

  <!-- MODIFY MODE APP (Auto-Detected Existing Install, Distinct Ephemeral Port, Strict 600s Upload Timeout) -->
  <div id="modifyApp" class="${options.mode === "modify" ? "" : "hidden"}">
    <section class="card">
      <h2>Modify Existing Endpoint-Bound Tier-2 Child Certificate</h2>
      <div class="alert danger">
        <strong>AUTHENTICATION WINDOW (${options.modifyUploadTimeoutSeconds} SECONDS):</strong> Upload your USB-portable parent <code>.py</code> root certificate file or submit an air-gapped signed response within <strong>${options.modifyUploadTimeoutSeconds} seconds</strong>. If the timer expires, this ephemeral daemon (Port ${options.port}) immediately scrubs its temporary TLS cert, wipes any partial upload, and terminates.
      </div>
      <div class="row" style="justify-content:space-between; margin:10px 0;">
        <span class="badge red" id="modifyCountdownLabel">Modify Auth Window: ${options.modifyUploadTimeoutSeconds}s remaining</span>
        <span class="badge green" id="modifyDomainBadge">Domain: ...</span>
      </div>
      <div class="timer-bar"><div id="modifyTimerBar" class="timer-fill" style="width:100%;"></div></div>

      <div id="existingCertSummary" class="code-box" style="margin-top:12px; white-space:pre-wrap;">Loading active child certificate...</div>

      <div class="grid-2" style="margin-top:14px;">
        <div>
          <label for="modifyAction">Modification Action</label>
          <select id="modifyAction">
            <option value="ips">Add / Remove Authorized IPs &amp; CIDRs</option>
            <option value="subdomains">Add / Remove Domains, Subdomains &amp; Wildcards</option>
            <option value="ports">Add / Remove Authorized Ports (incl. RPC)</option>
            <option value="rotate">Rotate / Renew Tier-2 Child Certificate</option>
            <option value="status">Inspect Live Status &amp; DNS Anchor</option>
          </select>
        </div>
        <div>
          <label for="modifySignMethod">Re-Signing Method</label>
          <select id="modifySignMethod" onchange="onModifyMethodChange()">
            <option value="airgap">Method A — Air-Gapped Copy-Paste (Recommended — .py never touches server)</option>
            <option value="upload">Method B — Temporary .py Upload + Immediate Multi-Pass Shred</option>
          </select>
        </div>
      </div>

      <div class="grid-2" style="margin-top:12px;">
        <div>
          <label for="modIpsInput">Authorized IPs / CIDRs (comma-separated)</label>
          <input type="text" id="modIpsInput" />
        </div>
        <div>
          <label for="modPortsInput">Authorized Ports (comma-separated)</label>
          <input type="text" id="modPortsInput" />
        </div>
      </div>
      <div style="margin-top:10px;">
        <label for="modHostsInput">Allowed Domains / Subdomains / Wildcards (comma-separated)</label>
        <input type="text" id="modHostsInput" />
      </div>

      <!-- T2: Resume Pending Staged Cutover Banner (shown when staged files already exist on disk) -->
      <div id="resumeCutoverBox" class="card hidden" style="margin-top:14px; border:1px solid #4ade80; background:var(--card-2);">
        <h3>Resume Pending Staged Cutover (No Parent Key Needed)</h3>
        <div class="sub" style="margin-bottom:8px;">A parent-signed staged cutover is pending on disk. The Modify authentication timer is paused for this keyless resume. If Gate A is not yet complete, you may paste the offline-signed successor anchor into Gate A below without re-uploading the parent .py: it is verified against the staged delegation and the stored Tier-1 parent public keys. Any other modification still requires parent authentication.</div>
        <div id="resumeCutoverDetails" class="sub" style="margin-bottom:8px;"></div>
        <div id="resumeCutoverDns" class="code-box hidden" style="margin-bottom:8px; white-space:pre-wrap;"></div>
        <button class="btn green" type="button" onclick="promoteStagedCutover()">Gate B: Verify DNS &amp; Promote Staged Cutover Live</button>
      </div>

      <!-- Method A: Air-Gapped -->
      <div id="methodAirgapBox" class="card" style="margin-top:14px; background:var(--card-2);">
        <h3>Method A — Air-Gapped Copy-Paste Offline Signing</h3>
        <button class="btn secondary" type="button" onclick="generateUnsignedRequest()">1. Generate Unsigned Change Request</button>
        <div id="unsignedReqBox" class="code-box hidden" style="margin-top:8px; white-space:pre-wrap;"></div>
        <div class="alert" style="margin-top:10px; font-size:0.9em;">
          <strong>Recommended (IPFS Lock active):</strong> Save the request as <code>unsigned.json</code> and run on your offline USB laptop:<br/>
          <code>python3 parental_root_private_key-&lt;domain&gt;-&lt;fp8&gt;-downloaded.py stage-cutover --request unsigned.json --current ipfs-anchor.json --validity-days 90</code><br/>
          Paste the <strong>entire</strong> <code>stage-cutover</code> JSON bundle below to stage both the delegation and matching successor anchor in one step.<br/>
          <span class="sub"><strong>Older parent .py fallback (without stage-cutover):</strong> run <code>sign --in unsigned.json</code>, paste the signed delegation below, then run <code>successor --current ipfs-anchor.json --validity-days 90 --ep-sha3 &lt;new_ep_sha3&gt; --subdomains &lt;csv&gt;</code> and paste it in Gate A below.</span>
        </div>
        <div style="margin-top:10px;">
          <label for="signedResponseInput">2. Paste Full <code>stage-cutover</code> Bundle JSON (or Signed Child Delegation JSON)</label>
          <textarea id="signedResponseInput" placeholder='{"cutover_version":"elysiumx2-staged-cutover-v1","staged_child_delegation":{...},"successor_anchor_canonical":"..."}'></textarea>
        </div>
        <button class="btn green" type="button" style="margin-top:8px;" onclick="applyAirgapSigned()">3. Verify &amp; Stage / Apply Signed Update</button>
      </div>

      <!-- Method B: Upload + Auto-Shred -->
      <div id="methodUploadBox" class="card hidden" style="margin-top:14px; background:var(--card-2);">
        <h3>Method B — Temporary Parent .py Upload + Auto-Shred</h3>
        <div class="alert warn">
          <strong>CUSTODY &amp; STAGING FOLDER NOTICE:</strong> Upload your protected <code id="expectedBackupNameLabel">parental_root_private_key-&lt;domain&gt;-&lt;fp8&gt;-downloaded.py</code> file via the browser picker below (held <strong>ONLY in server RAM</strong>, never written to disk, and zeroized on Finish or after 450 seconds).<br/>
          <strong>Important:</strong> Any copy you place inside <code>/tmp/elysiumx2-parent-upload/</code> for sign-in <strong>WILL be multi-pass shredded from disk immediately after authentication</strong> (even if named <code>*-downloaded.py</code>). Backups outside that staging folder are never deleted by Certbot.
        </div>
        <div class="row">
          <input type="file" id="parentPyFileInput" accept=".py" />
          <button class="btn green" type="button" onclick="uploadAndSignParentPy()">Upload &amp; Authenticate Parent .py &rarr; Modify Actions</button>
          <button class="btn secondary" type="button" onclick="searchServerUploads()">Search /tmp/elysiumx2-parent-upload/ for .py</button>
        </div>
        <div id="uploadSearchResults" class="sub" style="margin-top:8px;"></div>
      </div>

      <div id="modifyResultBox" class="alert hidden" style="margin-top:12px;"></div>

      <div id="ipfsSuccessorBox" class="card" style="margin-top:14px; background:var(--card-2);">
        <h3>IPFS Cybersecurity Lock — Chain-of-Custody Successor Anchor (prev_cid)</h3>
        <p class="sub">If you used the older two-step flow (instead of pasting a full <code>stage-cutover</code> bundle above), sign the next epoch anchor offline: <code>python3 parental_root_private_key-&lt;domain&gt;-&lt;fp8&gt;-downloaded.py successor --current ipfs-anchor.json --validity-days 90 --request unsigned.json</code>, then paste the canonical JSON below.</p>
        <textarea id="ipfsSuccessorInput" placeholder='{"payload":{"epoch":2,"prev_cid":"bafk...","domain":"..."}, "ecdsa_sig_b64":"...", "mldsa65_sig_b64":"..."}'></textarea>
        <div class="row" style="margin-top:8px;">
          <button class="btn green" type="button" onclick="applyIpfsSuccessorAnchor()">Gate A: Verify &amp; Stage Successor IPFS Anchor</button>
          <button class="btn" type="button" id="promoteStagedBtn" onclick="promoteStagedCutover()">Gate B: Verify DNS &amp; Promote Staged Cutover Live</button>
        </div>
        <div id="ipfsSuccessorResult" class="code-box hidden" style="margin-top:8px; white-space:pre-wrap;"></div>
        <div id="promoteStagedResult" class="alert hidden" style="margin-top:8px; white-space:pre-wrap;"></div>
      </div>
    </section>

    <!-- v2.0.1 MODIFY ACTIONS PANEL (shown immediately after parent .py authentication) -->
    <section id="modifyActionsPanel" class="card hidden">
      <h2>Modify Actions Panel — Parent .py Authenticated</h2>
      <div class="alert ok" id="modifyAuthOkBox">Parent .py authenticated. The uploaded .py was multi-pass shredded from disk; the parent key is held in RAM only for this ephemeral session.</div>
      <div id="modifyCurrentFirewall" class="code-box" style="white-space:pre-wrap;"></div>

      <div class="grid-2" style="margin-top:14px;">
        <button class="btn" type="button" id="actBtn-ipv4" onclick="selectModifyAction('ipv4')">Add / Edit IPv4 Addresses</button>
        <button class="btn" type="button" id="actBtn-subdomains" onclick="selectModifyAction('subdomains')">Add / Edit Subdomains / URLs</button>
        <button class="btn" type="button" id="actBtn-ipv6" onclick="selectModifyAction('ipv6')">Add / Edit IPv6 Authorization</button>
        <button class="btn" type="button" id="actBtn-ports" onclick="selectModifyAction('ports')">Add / Edit Authorized Ports (incl. RPC)</button>
        <button class="btn" type="button" id="actBtn-rotate" onclick="selectModifyAction('rotate')">Rotate Tier-2 Child Certificate</button>
      </div>
      <div id="modifyIpv6StatusBox" class="alert" style="margin-top:12px;">Checking IPv6...</div>

      <div id="actForm-ipv4" class="hidden" style="margin-top:12px;">
        <label for="actIpv4Input">Authorized IPv4 Addresses / CIDRs (comma-separated)</label>
        <input type="text" id="actIpv4Input" />
      </div>
      <div id="actForm-subdomains" class="hidden" style="margin-top:12px;">
        <label for="actHostsInput">Allowed Domains / Subdomains / URLs / Wildcards (comma-separated)</label>
        <input type="text" id="actHostsInput" />
      </div>
      <div id="actForm-ipv6" class="hidden" style="margin-top:12px;">
        <label for="actIpv6Input">Authorized Global IPv6 Addresses / CIDRs (comma-separated; blank = auto-detected)</label>
        <input type="text" id="actIpv6Input" />
        <label for="actTcp6Input" style="margin-top:8px;">Authorized tcp6 Ports (comma-separated; blank = auto-detected tcp6 listeners)</label>
        <input type="text" id="actTcp6Input" />
        <label class="chip" style="cursor:pointer; margin-top:8px;"><input type="checkbox" id="actDisableIpv6" /><span>Remove IPv6 authorization</span></label>
      </div>
      <div id="actForm-ports" class="hidden" style="margin-top:12px;">
        <label for="actPortsInput">Authorized Ports incl. RPC (comma-separated)</label>
        <input type="text" id="actPortsInput" />
      </div>
      <div id="actForm-rotate" class="hidden" style="margin-top:12px;">
        <p class="sub">Re-signs the current Endpoint-Bound Tier-2 Child Certificate with a fresh issued_at / valid_until window using your authenticated parent root key.</p>
      </div>

      <div class="footer-nav">
        <button class="btn red" type="button" onclick="finishModify()">Finish &amp; Zeroize Parent Key + Shut Down Daemon</button>
        <button class="btn green" type="button" id="applyActionBtn" disabled onclick="applyModifyAction()">Apply Selected Action &amp; Re-Sign Child Certificate</button>
      </div>
      <div id="modifyActionResult" class="alert hidden" style="margin-top:12px;"></div>
      <div id="modifyDnsAnchorBox" class="code-box hidden" style="margin-top:8px; white-space:pre-wrap;"></div>
    </section>
  </div>
</div>

<script>
const WIZARD_MODE = "${options.mode}";
const DNS_TIMEOUT_S = ${options.dnsTimeoutSeconds};
const SCRUB_TIMEOUT_S = ${options.scrubTimeoutSeconds};
const MODIFY_TIMEOUT_S = ${options.modifyUploadTimeoutSeconds};

let discoveryData = null;
let selectedIps = new Set();
let selectedPorts = new Set();
let dnsInterval = null;
let dnsRemaining = DNS_TIMEOUT_S;
let scrubInterval = null;
let scrubRemaining = SCRUB_TIMEOUT_S;
let modifyInterval = null;
let modifyRemaining = MODIFY_TIMEOUT_S;
let sessionFinished = false;
let currentBundleContent = "";
let ipv6Status = null;
let selectedIpv6 = new Set();
let selectedTcp6 = new Set();
let ipv6Enabled = false;
let selectedModifyAction = null;
let modifyFirewall = null;


// ---------------- 8-Phase Hybrid PQC + optional IPFS Cybersecurity Lock ----------------
const IPFS_WARN_TITLE = "WARNING — Experimental Protocol & Key-Custody Disclaimer";
const IPFS_WARN_BODY = "ElysiumX\u00b2 IPFS Cybersecurity Lock is an experimental protocol. By enabling it, your domain is cryptographically anchored to your offline \u0060parental_root_private_key.py\u0060 file for the full validity term you select (up to 2 years). If \u0060parental_root_private_key.py\u0060 is lost, missing, corrupted, or deleted, your domain cannot be revalidated or re-anchored for an ElysiumX\u00b2 Green Lock until the active certificate's expiration term (\u0060expires_at\u0060) naturally passes. Neither ElysiumX\u00b2 nor its contributors are responsible for lost, missing, or deleted \u0060parental_root_private_key.py\u0060 files or any verification lockouts resulting from lost key custody.";
let phaseIpfsEnabled = false;
let phasePoll = null;
function phaseShow(id) {
  document.querySelectorAll("section.card").forEach((s) => s.classList.add("hidden"));
  document.getElementById(id).classList.remove("hidden");
}
function onPortShieldToggle() {
  const on = document.getElementById("portShieldToggle").checked;
  document.getElementById("portShieldPanel").classList.toggle("hidden", !on);
}
function onIpfsLockToggle() {
  const on = document.getElementById("ipfsLockToggle").checked;
  document.getElementById("ipfsLockPanel").classList.toggle("hidden", !on);
  document.getElementById("ipfsWarningTitle").textContent = IPFS_WARN_TITLE;
  document.getElementById("ipfsWarningBody").textContent = IPFS_WARN_BODY;
  if (!on) document.getElementById("ipfsWarnAck").checked = false;
}
async function phaseStartPolicy() {
  const rootDomain = document.getElementById("rootDomainInput").value.trim().toLowerCase().replace(/^\\*\\./, "");
  if (!rootDomain) { alert("Please enter a root domain."); return; }
  const ipfsOn = document.getElementById("ipfsLockToggle").checked;
  if (ipfsOn && !document.getElementById("ipfsWarnAck").checked) { alert("Please acknowledge the experimental protocol & key-custody warning to enable the IPFS Cybersecurity Lock."); return; }
  const priv = document.getElementById("privatePortsInput").value.split(",").map((x) => Number(x.trim())).filter((n) => Number.isInteger(n) && n > 0);
  const payload = {
    mode: document.getElementById("setupMode").value,
    rootDomain,
    allowedHosts: computeAllowedHosts(),
    boundIps: Array.from(selectedIps).filter((ip) => !isV6(ip)),
    boundPorts: Array.from(selectedPorts).sort((a, b) => a - b),
    privatePorts: priv,
    enableIpv6: ipv6Enabled && Boolean(ipv6Status && ipv6Status.detected),
    boundIpv6: ipv6Enabled ? Array.from(selectedIpv6) : [],
    boundTcp6Ports: ipv6Enabled ? Array.from(selectedTcp6).sort((a, b) => a - b) : [],
    transport: document.getElementById("transportSelect").value,
    transportValue: document.getElementById("transportValue").value.trim(),
    kemSuite: document.getElementById("kemSuiteSelect").value,
    useTpm: document.getElementById("tpmToggle").checked,
    validity: document.getElementById("validitySelect").value,
    ipfsLockEnabled: ipfsOn,
    ipfsWarningAcknowledged: document.getElementById("ipfsWarnAck").checked,
    portShield: {
      enabled: document.getElementById("portShieldToggle").checked,
      maxHandshakesPerMin: Math.min(600, Math.max(1, Math.floor(Number(document.getElementById("portShieldMaxInput").value) || 15))),
    },
  };
  let data;
  try { data = await api("/api/phases/policy", { method: "POST", body: JSON.stringify(payload) }); } catch (err) { alert(err.message); return; }
  phaseIpfsEnabled = Boolean(data.ipfsLockEnabled);
  document.getElementById("phaseGate1Record").textContent = data.gate1Record;
  document.getElementById("phaseGate1Mx").href = data.gate1Links.mxToolbox;
  document.getElementById("phaseGate1Dc").href = data.gate1Links.dnsChecker;
  document.getElementById("phaseGate1Dig").href = data.gate1Links.googleDig;
  document.getElementById("phaseKeygenBtn").disabled = true;
  phaseShow("phase-gate1");
  if (phasePoll) clearInterval(phasePoll);
  phasePoll = setInterval(phaseCheckGate1, 15000);
  await phaseCheckGate1();
}
async function phaseCheckGate1() {
  try {
    const r = await api("/api/phases/gate1-check", { method: "POST", body: "{}" });
    const g = r.gate1;
    document.getElementById("phaseGate1Status").textContent = r.gate1Passed
      ? "Gate 1 PASSED (" + g.matchedCount + "/" + g.totalResolvers + " resolvers). Key generation is now unlocked."
      : "Gate 1 pending: " + g.matchedCount + "/" + g.totalResolvers + " resolvers (quorum " + g.quorumRequired + ").";
    if (r.gate1Passed) { document.getElementById("phaseKeygenBtn").disabled = false; if (phasePoll) clearInterval(phasePoll); }
  } catch (err) { document.getElementById("phaseGate1Status").textContent = err.message; }
}
async function phaseKeygen() {
  let d;
  try { d = await api("/api/phases/keygen", { method: "POST", body: "{}" }); } catch (err) { alert(err.message); return; }
  document.getElementById("phaseKeygenInfo").textContent = JSON.stringify({ childPubFp: d.childPubFp, parentPubFp: d.parentPubFp, issued_at: d.issuedAt, expires_at: d.expiresAt, validityDays: d.validityDays, ipfsLockEnabled: d.ipfsLockEnabled, CID_expected: d.cidExpected, anchorBytes: d.anchorBytes }, null, 2);
  document.getElementById("phaseIpfsPanel").classList.toggle("hidden", !d.ipfsLockEnabled);
  document.getElementById("phaseGate2PrepBtn").disabled = Boolean(d.ipfsLockEnabled);
  if (d.ipfsLockEnabled) {
    document.getElementById("phaseCidBadge").textContent = "CID_expected: " + d.cidExpected;
    document.getElementById("phaseAnchorDownload").href = "/api/phases/anchor-download?token=" + encodeURIComponent(sessionTokenFromUrl());
  }
  phaseShow("phase-keygen");
}
function sessionTokenFromUrl() {
  const p = new URLSearchParams(location.search).get("token");
  return p || "";
}
async function phasePin() {
  const body = {
    pinataJwt: document.getElementById("pinataJwtInput").value.trim(),
    filebaseToken: document.getElementById("filebaseTokenInput").value.trim(),
    manualCid: document.getElementById("manualCidInput").value.trim(),
  };
  let d;
  try { d = await api("/api/phases/ipfs-pin", { method: "POST", body: JSON.stringify(body) }); } catch (err) { d = { pinVerified: false, error: err.message }; }
  document.getElementById("pinataJwtInput").value = "";
  document.getElementById("filebaseTokenInput").value = "";
  const box = document.getElementById("phasePinStatus");
  box.classList.remove("hidden");
  box.textContent = (d.pinVerified ? "IPFS pin VERIFIED. " : "IPFS pin NOT verified. ") + (d.error || "") + "\\n" + JSON.stringify({ pinata: d.pinata, filebase: d.filebase, gateways: d.gateways, tokensZeroized: d.tokensZeroized }, null, 2);
  document.getElementById("phaseGate2PrepBtn").disabled = !d.pinVerified;
}
async function phasePrepareGate2() {
  let d;
  try { d = await api("/api/phases/gate2-prepare", { method: "POST", body: "{}" }); } catch (err) { alert(err.message); return; }
  document.getElementById("phaseGate2Record").textContent = d.gate2Record;
  if (d.gate2Ipv6Record) { const b = document.getElementById("phaseGate2V6Record"); b.classList.remove("hidden"); b.textContent = d.gate2Ipv6Record; }
  document.getElementById("phaseGate2Mx").href = d.gate2Links.mxToolbox;
  document.getElementById("phaseGate2Dc").href = d.gate2Links.dnsChecker;
  document.getElementById("phaseGate2Dig").href = d.gate2Links.googleDig;
  document.getElementById("phaseActivateBtn").disabled = true;
  phaseShow("phase-gate2");
  if (phasePoll) clearInterval(phasePoll);
  phasePoll = setInterval(phaseCheckGate2, 15000);
  await phaseCheckGate2();
}
async function phaseCheckGate2() {
  try {
    const r = await api("/api/phases/gate2-check", { method: "POST", body: "{}" });
    document.getElementById("phaseGate2Status").textContent = r.gate2Passed
      ? "Gate 2 PASSED (" + r.gate2.matchedCount + "/" + r.gate2.totalResolvers + " resolvers)."
      : "Gate 2 pending: " + r.gate2.matchedCount + "/" + r.gate2.totalResolvers + " resolvers; endpoint hash " + (r.endpointFirewallMatched ? "ok" : "pending") + "; IPFS binding " + (r.ipfsBindingMatched ? "ok" : "pending") + ".";
    if (r.gate2Passed) {
      document.getElementById("phaseActivateBtn").disabled = false;
      if (phasePoll) clearInterval(phasePoll);
      if (r.postGate2DeadlineSeconds) {
        let rem = Number(r.postGate2DeadlineSeconds);
        const stEl = document.getElementById("phaseGate2Status");
        const baseMsg = stEl.textContent;
        if (window.__postGate2Interval) clearInterval(window.__postGate2Interval);
        const tick = () => {
          stEl.textContent = baseMsg + " Activate within " + rem + "s (parent keys auto-zeroize at 0s).";
          document.getElementById("globalTimerBadge").textContent = "Activate within " + rem + "s";
          if (rem <= 0) clearInterval(window.__postGate2Interval);
          rem -= 1;
        };
        tick();
        window.__postGate2Interval = setInterval(tick, 1000);
      }
    }
  } catch (err) { document.getElementById("phaseGate2Status").textContent = err.message; }
}
async function phaseActivate() {
  let d;
  try { d = await api("/api/phases/activate", { method: "POST", body: "{}" }); } catch (err) { alert(err.message); return; }
  goStep(4);
  if (window.__postGate2Interval) clearInterval(window.__postGate2Interval);
  let statusMsg = d.ok ? "Tier-2 Child Certificate issued and live self-test passed." : "Self-test reported failures.";
  if (Array.isArray(d.taprootWarnings) && d.taprootWarnings.length > 0) {
    statusMsg += "\\n\\nTAPROOT SUBDOMAIN WARNING (review before going live):\\n- " + d.taprootWarnings.join("\\n- ");
    document.getElementById("issueStatusBox").className = "alert warn";
    document.getElementById("issueStatusBox").style.whiteSpace = "pre-wrap";
  }
  if (d.provisionCommand) {
    statusMsg += d.provisionResult
      ? "\\n\\nService user provisioned: " + d.provisionResult.serviceUser + " (certs/account/tls kept root-only 0700)."
      : "\\n\\nRequired post-write step (run as root before starting systemd): " + d.provisionCommand;
  }
  document.getElementById("issueStatusBox").textContent = statusMsg;
  document.getElementById("selfTestResults").innerHTML = d.selfTestChecks.map((c) => '<span class="chip">' + (c.passed ? "&#10004;" : "&#10008;") + " " + c.label + "</span>").join("");
  const sn = document.getElementById("snippetPreview");
  sn.classList.remove("hidden");
  sn.textContent = d.tls13NginxSnippet + "\\n" + d.tls13ApacheSnippet + "\\n" + d.tls13CaddySnippet
    + (d.portShieldSnippets ? "\\n" + d.portShieldSnippets.combined : "\\n# ElysiumX2 Port Shield: OFF (optional; enable it in Phase 1 to generate rate-limit and firewall snippets)\\n");
  document.getElementById("toFinalBtn").disabled = !d.ok;
  window.__phaseBundle = d;
  populateParentBundleControls(d);
}

function isV6(ip) { return String(ip).includes(":") && !String(ip).toLowerCase().startsWith("::ffff:"); }

function renderIpv6Gate(status, prefix) {
  ipv6Status = status;
  const box = document.getElementById(prefix === "modify" ? "modifyIpv6StatusBox" : "ipv6StatusBox");
  if (!box || !status) return;
  if (status.detected) {
    box.className = "alert ok";
    box.textContent = "IPv6 detected: " + status.reason;
  } else {
    box.className = "alert warn";
    box.textContent = status.message || "No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.";
  }
  if (prefix === "modify") {
    const btn = document.getElementById("actBtn-ipv6");
    btn.disabled = !status.detected;
    btn.title = status.detected ? "" : box.textContent;
    if (!status.detected) {
      document.getElementById("actIpv6Input").disabled = true;
      document.getElementById("actTcp6Input").disabled = true;
    }
    return;
  }
  const toggle = document.getElementById("ipv6EnableToggle");
  toggle.disabled = !status.detected;
  document.getElementById("customIpv6Btn").disabled = !status.detected;
  document.getElementById("customIpv6Input").disabled = !status.detected;
  if (!status.detected) {
    toggle.checked = false;
    ipv6Enabled = false;
    document.getElementById("ipv6Details").classList.add("hidden");
    // Remove any IPv6 entries that may have been pre-selected in the IPv4 list
    for (const ip of Array.from(selectedIps)) if (isV6(ip)) selectedIps.delete(ip);
    renderIpChips();
  } else if (selectedIpv6.size === 0) {
    for (const a of status.globalAddresses) selectedIpv6.add(a);
    for (const p of status.tcp6Ports) selectedTcp6.add(p.port);
  }
  renderIpv6Chips();
}

function renderIpv6Chips() {
  const a = document.getElementById("ipv6AddrList");
  const pp = document.getElementById("tcp6PortList");
  if (!a || !pp) return;
  a.innerHTML = "";
  for (const ip of selectedIpv6) {
    const label = document.createElement("label");
    label.className = "chip";
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.checked = true;
    cb.onchange = () => { if (cb.checked) selectedIpv6.add(ip); else selectedIpv6.delete(ip); };
    const sp = document.createElement("span"); sp.textContent = ip;
    label.appendChild(cb); label.appendChild(sp); a.appendChild(label);
  }
  pp.innerHTML = "";
  for (const port of Array.from(selectedTcp6).sort((x, y) => x - y)) {
    const label = document.createElement("label");
    label.className = "chip";
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.checked = true;
    cb.onchange = () => { if (cb.checked) selectedTcp6.add(port); else selectedTcp6.delete(port); };
    const sp = document.createElement("span"); sp.textContent = "TCP6 " + port;
    label.appendChild(cb); label.appendChild(sp); pp.appendChild(label);
  }
}

async function refreshIpv6ForDomain() {
  const d = document.getElementById("rootDomainInput").value.trim().toLowerCase().replace(/^\\*\\./, "");
  if (!d) return;
  try {
    const data = await api("/api/discover?domain=" + encodeURIComponent(d));
    renderIpv6Gate(data.ipv6Status, "first");
    await refreshLeafDetection();
  } catch (err) {
    console.error(err);
  }
}

// ---------------- Zero-certificate ECDSA P-384 leaf bootstrap ----------------
let leafBootstrapDone = false;
function leafDomain() {
  return document.getElementById("rootDomainInput").value.trim().toLowerCase().replace(/^\\*\\./, "");
}
async function refreshLeafDetection() {
  const panel = document.getElementById("leafBootstrapPanel");
  const foundBox = document.getElementById("leafFoundBox");
  if (!panel || WIZARD_MODE !== "first-run") return;
  const d = leafDomain();
  if (!d) { panel.classList.add("hidden"); foundBox.classList.add("hidden"); return; }
  let r;
  try { r = await api("/api/leaf-detect?domain=" + encodeURIComponent(d)); } catch (err) { return; }
  const distro = r.distro || {};
  const distroText = "Detected Linux: " + (distro.prettyName || distro.id || "unknown") + " (family " + distro.family + ", package manager " + distro.packageManager + "). Scanned: " + (r.scannedDirs || []).join(", ");
  if (r.found) {
    panel.classList.add("hidden");
    const c = r.certs[0];
    foundBox.textContent = "Existing TLS certificate found for " + d + ": " + c.certPath + " (" + c.source + (c.keyType ? ", " + c.keyType : "") + (c.expiresAt ? ", expires " + c.expiresAt : "") + "). It will be wrapped non-destructively. " + distroText;
    foundBox.classList.remove("hidden");
  } else if (r.bootstrapped) {
    panel.classList.remove("hidden");
    foundBox.classList.add("hidden");
  } else {
    foundBox.classList.add("hidden");
    panel.classList.remove("hidden");
    document.getElementById("leafDistroInfo").textContent = distroText + ". Built-in free public-CA issuance is ready (no extra packages needed).";
  }
}
async function bootstrapLeaf(mode) {
  const d = leafDomain();
  if (!d) { alert("Please enter a root domain."); return; }
  const out = document.getElementById("leafBootstrapResult");
  const fb = document.getElementById("leafFallbackOffer");
  out.classList.remove("hidden");
  out.textContent = mode === "self-signed" ? "Generating standalone ECDSA P-384 certificate..." : "Requesting free publicly trusted ECDSA P-384 certificate...";
  fb.classList.add("hidden");
  const body = {
    mode,
    domain: d,
    allowedHosts: computeAllowedHosts(),
    boundIpv4: Array.from(selectedIps).filter((ip) => !isV6(ip)),
    boundIpv6: ipv6Enabled ? Array.from(selectedIpv6) : [],
    email: document.getElementById("leafEmailInput").value.trim() || undefined,
    challengeMode: document.getElementById("leafChallengeSelect").value,
    webroot: document.getElementById("leafWebrootInput").value.trim() || undefined,
    agreeTos: document.getElementById("leafAgreeTos").checked,
    staging: document.getElementById("leafStaging").checked,
    taprootMerge: !!(document.getElementById("leafTaprootMerge") && document.getElementById("leafTaprootMerge").checked),
    taprootPort: 443,
  };
  if (mode === "public-free" && !body.agreeTos) {
    out.textContent = "Please tick 'I agree to the Let's Encrypt Terms of Service' first.";
    return;
  }
  let r;
  try { r = await api("/api/bootstrap-leaf", { method: "POST", body: JSON.stringify(body) }); }
  catch (err) { out.textContent = "Error: " + err.message; return; }
  if (r.ok) {
    leafBootstrapDone = true;
    out.textContent = (r.selfSigned ? "Standalone self-signed" : "Free publicly trusted") + " ECDSA P-384 leaf certificate ready:\\n" +
      "  Certificate: " + r.certPath + "\\n  Private key: " + (r.keyPath || "(managed)") + "\\n  pk_TLS (SHA3-256): " + r.pkTlsSha3Hex +
      (r.sans ? "\\n  SANs: " + r.sans.join(", ") : "") + (r.validDays ? "\\n  Valid days: " + r.validDays : "") +
      (r.challengeMode ? "\\n  Domain check: " + r.challengeMode : "") + (r.issuer ? "\\n  Issuer: " + r.issuer : "") + (r.validTo ? "\\n  Valid until: " + r.validTo + " (auto-renews around day 60)" : "") +
      (r.message ? "\\n" + r.message : "") +
      (r.taprootMerge ? "\\n  Taproot-style single-key merge (ELYSIUMX2-MERGE-V1): certificate public key = Q_merged; base key d0 burned" : "") +
      "\\nIt will be wrapped with ElysiumX2 PQC automatically at activation." + (r.legacyBrowserNote ? "\\n" + r.legacyBrowserNote : "");
  } else {
    const lines = ["Free public CA issuance did not complete: " + (r.error || "unknown error")];
    if (r.commandLine) lines.push("Or run manually: " + r.commandLine);
    if (r.fallback) {
      leafBootstrapDone = true;
      lines.push("Fallback applied: standalone self-signed ECDSA P-384 certificate generated at " + r.fallback.certPath);
    } else {
      lines.push("You can use the Standalone Self-Signed ECDSA P-384 option instead.");
      fb.classList.remove("hidden");
    }
    out.textContent = lines.join("\\n");
  }
}

function onIpv6Toggle() {
  const toggle = document.getElementById("ipv6EnableToggle");
  if (!ipv6Status || !ipv6Status.detected) {
    toggle.checked = false;
    return;
  }
  ipv6Enabled = toggle.checked;
  document.getElementById("ipv6Details").classList.toggle("hidden", !ipv6Enabled);
}

function addCustomIpv6() {
  if (!ipv6Status || !ipv6Status.detected) { alert("No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization."); return; }
  const input = document.getElementById("customIpv6Input");
  for (const part of input.value.split(/[,\\s]+/)) if (part.trim() && isV6(part)) selectedIpv6.add(part.trim());
  input.value = "";
  renderIpv6Chips();
}

async function api(path, opts = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "content-type": "application/json", ...(opts.headers || {}) },
    ...opts,
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || ("HTTP " + res.status));
  return data;
}

function fmtTime(sec) {
  const s = Math.max(0, Math.floor(sec));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const r = s % 60;
  return h > 0
    ? String(h).padStart(2, "0") + ":" + String(m).padStart(2, "0") + ":" + String(r).padStart(2, "0")
    : String(m).padStart(2, "0") + ":" + String(r).padStart(2, "0");
}

function goStep(step) {
  for (let i = 1; i <= 5; i++) {
    document.getElementById("screen-" + i).classList.toggle("hidden", i !== step);
    const pill = document.getElementById("pill-" + i);
    pill.classList.remove("active", "done");
    if (i < step) pill.classList.add("done");
    if (i === step) pill.classList.add("active");
  }
  if (step === 2) refreshIpv6ForDomain();
}

function copyText(elId) {
  const text = document.getElementById(elId).textContent || "";
  if (navigator.clipboard) navigator.clipboard.writeText(text).catch(() => {});
}

function renderIpChips() {
  const el = document.getElementById("ipList");
  el.innerHTML = "";
  for (const ip of selectedIps) {
    const label = document.createElement("label");
    label.className = "chip";
    label.innerHTML = '<input type="checkbox" checked onchange="toggleIp(\\'' + ip + '\\', this.checked)" /><span>' + ip + '</span>';
    el.appendChild(label);
  }
}

function toggleIp(ip, checked) {
  if (checked) selectedIps.add(ip);
  else selectedIps.delete(ip);
}

function addCustomIp() {
  const input = document.getElementById("customIpInput");
  const val = input.value.trim();
  if (!val) return;
  for (const part of val.split(/[,\\s]+/)) {
    if (!part.trim()) continue;
    if (isV6(part)) {
      if (!ipv6Status || !ipv6Status.detected) {
        alert("No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.");
        continue;
      }
      selectedIpv6.add(part.trim());
      document.getElementById("ipv6EnableToggle").checked = true;
      onIpv6Toggle();
      renderIpv6Chips();
      continue;
    }
    selectedIps.add(part.trim());
  }
  input.value = "";
  renderIpChips();
}

function renderPortChips() {
  const el = document.getElementById("portList");
  el.innerHTML = "";
  const sorted = Array.from(selectedPorts).sort((a, b) => a - b);
  for (const port of sorted) {
    const label = document.createElement("label");
    label.className = "chip";
    label.innerHTML = '<input type="checkbox" checked onchange="togglePort(' + port + ', this.checked)" /><span>TCP ' + port + '</span>';
    el.appendChild(label);
  }
}

function togglePort(port, checked) {
  if (checked) selectedPorts.add(port);
  else selectedPorts.delete(port);
}

function addPresetGroup() {
  const sel = document.getElementById("rpcPresetSelect");
  const grp = (discoveryData?.portPresets || []).find((g) => g.id === sel.value);
  if (!grp) return;
  for (const p of grp.ports) selectedPorts.add(p.port);
  renderPortChips();
}

function addCustomPorts() {
  const input = document.getElementById("customPortInput");
  const val = input.value.trim();
  if (!val) return;
  for (const part of val.split(/[,\\s]+/)) {
    const m = part.match(/^(\\d+)-(\\d+)$/);
    if (m) {
      const a = Number(m[1]), b = Number(m[2]);
      for (let p = a; p <= b && p <= 65535; p++) if (p >= 1) selectedPorts.add(p);
    } else {
      const p = Number(part);
      if (Number.isInteger(p) && p >= 1 && p <= 65535) selectedPorts.add(p);
    }
  }
  input.value = "";
  renderPortChips();
}

function onSubdomainPolicyChange() {
  const v = document.getElementById("subdomainPolicy").value;
  document.getElementById("explicitSubdomainsWrap").classList.toggle("hidden", v !== "explicit");
}

function onTransportChange() {
  const v = document.getElementById("transportSelect").value;
  const input = document.getElementById("transportValue");
  input.value = v === "unix" ? "/run/elysiumx2-pqc/wrapper.sock" : "127.0.0.1:41943";
}

function computeAllowedHosts() {
  const root = document.getElementById("rootDomainInput").value.trim().toLowerCase().replace(/^\\*\\./, "");
  const policy = document.getElementById("subdomainPolicy").value;
  if (policy === "root-only") return [root];
  if (policy === "root-www") return [root, "www." + root];
  if (policy === "wildcard") return [root, "*." + root];
  const extras = document.getElementById("explicitSubdomainsInput").value.split(/[,\\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean);
  return Array.from(new Set([root, ...extras]));
}

async function prepareDnsStep() {
  const rootDomain = document.getElementById("rootDomainInput").value.trim().toLowerCase().replace(/^\\*\\./, "");
  if (!rootDomain) { alert("Please enter a root domain."); return; }
  const payload = {
    mode: document.getElementById("setupMode").value,
    rootDomain,
    allowedHosts: computeAllowedHosts(),
    boundIps: Array.from(selectedIps).filter((ip) => !isV6(ip)),
    boundPorts: Array.from(selectedPorts).sort((a, b) => a - b),
    enableIpv6: ipv6Enabled && Boolean(ipv6Status && ipv6Status.detected),
    boundIpv6: ipv6Enabled ? Array.from(selectedIpv6) : [],
    boundTcp6Ports: ipv6Enabled ? Array.from(selectedTcp6).sort((a, b) => a - b) : [],
    transport: document.getElementById("transportSelect").value,
    transportValue: document.getElementById("transportValue").value.trim(),
    kemSuite: document.getElementById("kemSuiteSelect").value,
    useTpm: document.getElementById("tpmToggle").checked,
  };
  let data;
  try {
    data = await api("/api/prepare-dns", { method: "POST", body: JSON.stringify(payload) });
  } catch (err) {
    alert(err.message);
    return;
  }
  const v6box = document.getElementById("ipv6GateBox");
  v6box.classList.toggle("hidden", !data.ipv6Enabled);
  if (data.ipv6Enabled) {
    document.getElementById("gate2Ipv6RecordBox").textContent = data.gate2Ipv6Record;
    document.getElementById("aaaaRecordBox").textContent = data.rootDomain + " IN AAAA " + ((data.endpointFirewall && data.endpointFirewall.bound_ipv6) || []).join(", ");
    document.getElementById("gate2Ipv6MxLink").href = data.gate2Ipv6Links.mxToolbox;
    document.getElementById("gate2Ipv6DnsCheckerLink").href = data.gate2Ipv6Links.dnsChecker;
    document.getElementById("gate2Ipv6DigLink").href = data.gate2Ipv6Links.googleDig;
    document.getElementById("aaaaMxLink").href = data.aaaaLinks.mxToolbox;
    document.getElementById("aaaaDnsCheckerLink").href = data.aaaaLinks.dnsChecker;
    document.getElementById("aaaaDigLink").href = data.aaaaLinks.googleDig;
  }
  document.getElementById("gate1RecordBox").textContent = data.gate1Record;
  document.getElementById("gate2RecordBox").textContent = data.gate2Record;
  document.getElementById("gate1MxLink").href = data.gate1Links.mxToolbox;
  document.getElementById("gate1DnsCheckerLink").href = data.gate1Links.dnsChecker;
  document.getElementById("gate1DigLink").href = data.gate1Links.googleDig;
  document.getElementById("gate2MxLink").href = data.gate2Links.mxToolbox;
  document.getElementById("gate2DnsCheckerLink").href = data.gate2Links.dnsChecker;
  document.getElementById("gate2DigLink").href = data.gate2Links.googleDig;
  document.getElementById("dnsNextBtn").disabled = true;

  goStep(3);
  startDnsTimer();
  await pollDnsNow();
}

function startDnsTimer() {
  if (dnsInterval) clearInterval(dnsInterval);
  dnsRemaining = DNS_TIMEOUT_S;
  let tick = 0;
  dnsInterval = setInterval(() => {
    dnsRemaining -= 1;
    tick += 1;
    document.getElementById("dnsCountdownLabel").textContent = "DNS Verification Window Remaining: " + fmtTime(dnsRemaining);
    document.getElementById("globalTimerBadge").textContent = "DNS Window: " + fmtTime(dnsRemaining);
    document.getElementById("dnsTimerBar").style.width = Math.max(0, (dnsRemaining / DNS_TIMEOUT_S) * 100) + "%";
    if (tick % 15 === 0) pollDnsNow();
    if (dnsRemaining <= 0) {
      clearInterval(dnsInterval);
      document.getElementById("dnsCountdownLabel").textContent = "Expired — Daemon Scrubbing";
    }
  }, 1000);
}

async function pollDnsNow() {
  try {
    const res = await api("/api/dns-check", { method: "POST", body: "{}" });
    const g1 = document.getElementById("gate1Badge");
    g1.textContent = res.gate1Passed ? ("PASSED (" + res.gate1.matchedCount + "/" + res.gate1.totalResolvers + ")") : ("Pending (" + res.gate1.matchedCount + "/" + res.gate1.totalResolvers + ")");
    g1.className = "badge " + (res.gate1Passed ? "green" : "amber");

    const g2 = document.getElementById("gate2Badge");
    g2.textContent = !res.gate1Passed
      ? "Locked until Gate 1 passes"
      : res.gate2Passed
        ? ("PASSED (" + res.gate2.matchedCount + "/" + res.gate2.totalResolvers + ")")
        : ("Pending (" + res.gate2.matchedCount + "/" + res.gate2.totalResolvers + ")");
    g2.className = "badge " + (res.gate2Passed ? "green" : "amber");

    const grid = document.getElementById("dnsResolverGrid");
    grid.innerHTML = "";
    for (const r of (res.gate1Passed ? res.gate2.resolvers : res.gate1.resolvers)) {
      const cell = document.createElement("div");
      cell.className = "dns-cell " + r.status;
      cell.innerHTML = "<span>" + r.resolver.name + "</span><strong>" + r.status.toUpperCase() + "</strong>";
      grid.appendChild(cell);
    }

    if (res.ipv6Required && res.ipv6) {
      const ab = document.getElementById("aaaaBadge");
      ab.textContent = !res.gate1Passed ? "Locked until Gate 1 passes" : (res.ipv6.aaaaPassed ? "PASSED (" : "Pending (") + res.ipv6.aaaa.matchedCount + "/" + res.ipv6.aaaa.totalResolvers + ")";
      ab.className = "badge " + (res.ipv6.aaaaPassed ? "green" : "amber");
      const tb = document.getElementById("txtV6Badge");
      tb.textContent = !res.gate1Passed ? "Locked until Gate 1 passes" : (res.ipv6.txtV6Passed ? "PASSED (" : "Pending (") + res.ipv6.txtV6.matchedCount + "/" + res.ipv6.txtV6.totalResolvers + ")";
      tb.className = "badge " + (res.ipv6.txtV6Passed ? "green" : "amber");
    }

    document.getElementById("dnsNextBtn").disabled = !res.allPassed;
    if (res.allPassed && dnsInterval) clearInterval(dnsInterval);
  } catch (err) {
    console.error(err);
  }
}

async function runIssueAndSelfTest() {
  goStep(4);
  const statusBox = document.getElementById("issueStatusBox");
  const resultsEl = document.getElementById("selfTestResults");
  statusBox.className = "alert";
  statusBox.textContent = "Issuing Endpoint-Bound Tier-2 Child Certificate and running live ElysiumX2 Green-Lock self-test...";
  resultsEl.innerHTML = "";

  try {
    const res = await api("/api/issue", { method: "POST", body: "{}" });
    statusBox.className = "alert ok";
    statusBox.textContent = "Tier-2 Child Certificate issued and live Green-Lock + v1 fallback self-test PASSED.";
    for (const check of res.selfTestChecks) {
      const span = document.createElement("span");
      span.className = "badge " + (check.passed ? "green" : "red");
      span.textContent = (check.passed ? "PASS: " : "FAIL: ") + check.label;
      resultsEl.appendChild(span);
    }
    const snip = document.getElementById("snippetPreview");
    snip.textContent = res.nginxSnippet;
    snip.classList.remove("hidden");

    populateParentBundleControls(res);
    document.getElementById("toFinalBtn").disabled = false;
  } catch (err) {
    statusBox.className = "alert danger";
    statusBox.textContent = "Issuance failed: " + err.message;
  }
}

async function enterFinalScrubScreen() {
  await api("/api/start-scrub-timer", { method: "POST", body: "{}" });
  goStep(5);
  scrubRemaining = SCRUB_TIMEOUT_S;
  if (scrubInterval) clearInterval(scrubInterval);
  scrubInterval = setInterval(() => {
    scrubRemaining -= 1;
    document.getElementById("scrubCountdownLabel").textContent = "Auto-Scrub Countdown: " + scrubRemaining + "s remaining";
    document.getElementById("globalTimerBadge").textContent = "Auto-Scrub: " + scrubRemaining + "s";
    document.getElementById("scrubTimerBar").style.width = Math.max(0, (scrubRemaining / SCRUB_TIMEOUT_S) * 100) + "%";
    if (scrubRemaining <= 0) {
      clearInterval(scrubInterval);
      sessionFinished = true;
      document.getElementById("scrubCountdownLabel").textContent = "0s — Parent .py Shredded & Daemon Terminated";
    }
  }, 1000);
}

async function loadBundleContentForCopy() {
  // The parent .py text is no longer embedded in /api/issue or /api/phases/activate JSON;
  // fetch it on demand from the ephemeral /api/download-parent stream while it is still in RAM.
  if (currentBundleContent) return currentBundleContent;
  try {
    const resp = await fetch("/api/download-parent", { credentials: "same-origin" });
    if (resp.ok) currentBundleContent = await resp.text();
  } catch (e) {
    currentBundleContent = "";
  }
  return currentBundleContent;
}

async function onAutoCopyToggle() {
  const checked = document.getElementById("autoCopyToggle").checked;
  const box = document.getElementById("bundlePayloadBox");
  if (checked) await loadBundleContentForCopy();
  box.value = currentBundleContent;
  box.classList.toggle("hidden", !checked);
  if (checked && navigator.clipboard && currentBundleContent) {
    navigator.clipboard.writeText(currentBundleContent).catch(() => {});
  }
}

let expectedBundleSha256 = "";
let expectedBundleFilename = "";
let verifiedBundleSha256 = "";
let verifiedBundleFilename = "";

function showDownloadCustodyModal() {
  const m = document.getElementById("downloadCustodyModal");
  const fn = document.getElementById("downloadCustodyFilename");
  if (fn) fn.textContent = expectedBundleFilename || "parental_root_private_key-downloaded.py";
  if (m) { m.classList.remove("hidden"); m.style.display = "flex"; }
}

function closeDownloadCustodyModal() {
  const m = document.getElementById("downloadCustodyModal");
  if (m) { m.classList.add("hidden"); m.style.display = "none"; }
}

function populateParentBundleControls(d) {
  const dl = document.getElementById("downloadBundleBtn");
  const dlFilename = d.downloadedFilename || d.bundleFilename || "parental_root_private_key.py";
  dl.href = "/api/download-parent";
  dl.setAttribute("download", dlFilename);
  dl.onclick = function () { showDownloadCustodyModal(); };
  expectedBundleFilename = dlFilename;
  expectedBundleSha256 = (d.bundleSha256 || "").toLowerCase();
  verifiedBundleSha256 = "";
  verifiedBundleFilename = "";
  document.getElementById("bundleShaBadge").textContent = "Protected Filename: " + dlFilename + " | SHA-256: " + (d.bundleSha256 || "unknown");
  const expEl = document.getElementById("bundleExpiryBadge");
  if (expEl) expEl.textContent = "Delegation Expires: " + (d.expiresAt || "see delegation");
  currentBundleContent = "";
  const chk = document.getElementById("confirmShredCheck");
  if (chk) { chk.checked = false; chk.disabled = true; }
  const btn = document.getElementById("confirmShredBtn");
  if (btn) btn.disabled = true;
}

function matchesExpectedBackupName(supplied, expected) {
  if (!expected) return true;
  if (!supplied) return false;
  if (supplied === expected) return true;
  if (!expected.toLowerCase().endsWith(".py") || !supplied.toLowerCase().endsWith(".py")) return false;
  const expStem = expected.slice(0, -3).toLowerCase();
  const supStem = supplied.slice(0, -3).toLowerCase();
  if (!supStem.startsWith(expStem)) return false;
  const tail = supStem.slice(expStem.length).trim();
  if (!tail.startsWith("(") || !tail.endsWith(")")) return false;
  const inner = tail.slice(1, -1);
  return inner.length > 0 && inner.split("").every((c) => c >= "0" && c <= "9");
}

function updateConfirmScrubState() {
  const nameOk = matchesExpectedBackupName(verifiedBundleFilename, expectedBundleFilename);
  const ok = Boolean(verifiedBundleSha256 && verifiedBundleSha256 === expectedBundleSha256 && nameOk);
  const chk = document.getElementById("confirmShredCheck");
  const btn = document.getElementById("confirmShredBtn");
  if (chk) chk.disabled = !ok;
  if (btn) btn.disabled = !(ok && chk && chk.checked);
}

async function verifyDownloadedBundleFile(inputEl) {
  const statusEl = document.getElementById("verifyBundleStatus");
  const file = inputEl.files && inputEl.files[0];
  if (!file) return;
  try {
    const buf = await file.arrayBuffer();
    const digest = await crypto.subtle.digest("SHA-256", buf);
    const hexSha = Array.from(new Uint8Array(digest)).map((b) => b.toString(16).padStart(2, "0")).join("");
    const nameMatches = matchesExpectedBackupName(file.name, expectedBundleFilename);
    if (hexSha === expectedBundleSha256 && nameMatches) {
      verifiedBundleSha256 = hexSha;
      verifiedBundleFilename = file.name;
      statusEl.textContent = "VERIFIED: Protected filename (" + file.name + ") and SHA-256 (" + hexSha.slice(0, 16) + "...) both match. You may now confirm scrub.";
      statusEl.style.color = "#4ade80";
    } else if (!nameMatches) {
      verifiedBundleSha256 = "";
      verifiedBundleFilename = "";
      statusEl.textContent = "FILENAME MISMATCH: Do not rename the downloaded file. Expected " + expectedBundleFilename + " but got " + file.name + ". Nothing was deleted.";
      statusEl.style.color = "#f87171";
    } else {
      verifiedBundleSha256 = "";
      verifiedBundleFilename = "";
      statusEl.textContent = "MISMATCH: Selected file SHA-256 (" + hexSha.slice(0, 16) + "...) does NOT match the parent .py bundle. Nothing was deleted; re-download the file above.";
      statusEl.style.color = "#f87171";
    }
  } catch (err) {
    verifiedBundleSha256 = "";
    verifiedBundleFilename = "";
    statusEl.textContent = "Verification error: " + err.message;
  }
  updateConfirmScrubState();
}

function verifyManualBundleSha(val) {
  const statusEl = document.getElementById("verifyBundleStatus");
  const cleaned = String(val || "").trim().toLowerCase();
  if (cleaned && cleaned === expectedBundleSha256) {
    verifiedBundleSha256 = cleaned;
    statusEl.textContent = "VERIFIED: SHA-256 matches. You may now confirm early scrub.";
    statusEl.style.color = "#4ade80";
  } else {
    verifiedBundleSha256 = "";
    statusEl.textContent = cleaned ? "SHA-256 does not match yet." : "Select the downloaded .py file or paste its verified SHA-256 hex.";
    statusEl.style.color = "";
  }
  updateConfirmScrubState();
}

async function confirmAndScrub() {
  try {
    const res = await api("/api/confirm-scrub", {
      method: "POST",
      body: JSON.stringify({ confirmed: true, verifiedFilename: verifiedBundleFilename || expectedBundleFilename, verifiedSha256: verifiedBundleSha256 }),
    });
    sessionFinished = true;
    if (scrubInterval) clearInterval(scrubInterval);
    document.getElementById("screen-5").innerHTML =
      '<h2>Server Scrubbed &amp; Ephemeral Daemon Shut Down</h2>' +
      '<div class="alert ok">' + res.message + '</div>' +
      '<p class="sub">Zero Tier-1 parent root keys remain on this server. You may now close this browser tab.</p>';
  } catch (err) {
    alert(err.message);
  }
}

// --- MODIFY MODE ---
function onModifyMethodChange() {
  const m = document.getElementById("modifySignMethod").value;
  document.getElementById("methodAirgapBox").classList.toggle("hidden", m !== "airgap");
  document.getElementById("methodUploadBox").classList.toggle("hidden", m !== "upload");
}

function getModifiedFirewallPayload() {
  return {
    action: document.getElementById("modifyAction").value,
    boundIps: document.getElementById("modIpsInput").value.split(/[,\\s]+/).map((s) => s.trim()).filter(Boolean),
    boundPorts: document.getElementById("modPortsInput").value.split(/[,\\s]+/).map((s) => Number(s.trim())).filter((n) => Number.isInteger(n) && n >= 1 && n <= 65535),
    allowedHosts: document.getElementById("modHostsInput").value.split(/[,\\s]+/).map((s) => s.trim().toLowerCase()).filter(Boolean),
  };
}

async function generateUnsignedRequest() {
  const res = await api("/api/modify/unsigned-request", {
    method: "POST",
    body: JSON.stringify(getModifiedFirewallPayload()),
  });
  const box = document.getElementById("unsignedReqBox");
  box.textContent = JSON.stringify(res.unsignedDelegation, null, 2);
  box.classList.remove("hidden");
}

async function applyAirgapSigned() {
  const raw = document.getElementById("signedResponseInput").value.trim();
  const box = document.getElementById("modifyResultBox");
  try {
    const parsed = JSON.parse(raw);
    const payload = parsed && parsed.staged_child_delegation
      ? { cutoverBundle: parsed }
      : { signedDelegation: parsed };
    const res = await api("/api/modify/apply-signed", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (modifyInterval) clearInterval(modifyInterval);
    box.className = "alert ok";
    if (res.staged) {
      document.getElementById("modifyCountdownLabel").textContent = "Staged on disk (no parent key in RAM — safe to resume after DNS propagation)";
      document.getElementById("globalTimerBadge").textContent = "Cutover Staged";
      box.textContent = res.message + (res.dnsAnchorRecord ? "\\n\\nUpdated DNS TXT Record (publish after pinning to IPFS):\\n" + res.dnsAnchorRecord : "");
      if (res.dnsAnchorRecord) {
        const succBox = document.getElementById("ipfsSuccessorResult");
        if (succBox) {
          succBox.textContent = "Gate A Complete — CID: " + (res.cid || "") + " (epoch " + (res.epoch || "") + ")\\nDNS TXT:\\n" + res.dnsAnchorRecord;
          succBox.classList.remove("hidden");
        }
      }
    } else {
      sessionFinished = true;
      box.textContent = res.message + (res.dnsAnchorRecord ? " Updated DNS Anchor: " + res.dnsAnchorRecord : "");
    }
    box.classList.remove("hidden");
  } catch (err) {
    box.className = "alert danger";
    box.textContent = "Failed: " + err.message;
    box.classList.remove("hidden");
  }
}

async function uploadAndSignParentPy() {
  const fileInput = document.getElementById("parentPyFileInput");
  const file = fileInput.files && fileInput.files[0];
  const box = document.getElementById("modifyResultBox");
  if (!file) { alert("Please select your elysiumx2-parent-*.py file."); return; }
  try {
    const content = await file.text();
    const res = await api("/api/modify/upload-sign", {
      method: "POST",
      body: JSON.stringify({ filename: file.name, content }),
    });
    enterModifyActionsPanel(res);
  } catch (err) {
    box.className = "alert danger";
    box.textContent = "Upload/authentication failed: " + err.message;
    box.classList.remove("hidden");
  }
}

function csv(id) {
  return document.getElementById(id).value.split(/[,\\s]+/).map((x) => x.trim()).filter(Boolean);
}

function enterModifyActionsPanel(res) {
  if (modifyInterval) clearInterval(modifyInterval);
  document.getElementById("modifyCountdownLabel").textContent = "Authenticated — Modify Actions Unlocked";
  document.getElementById("globalTimerBadge").textContent = "Modify Actions";
  document.getElementById("modifyAuthOkBox").textContent = res.message;
  modifyFirewall = res.currentFirewall || null;
  renderModifyFirewall();
  const fw = modifyFirewall || {};
  document.getElementById("actIpv4Input").value = (fw.bound_ips || []).filter((ip) => !isV6(ip)).join(", ");
  document.getElementById("actHostsInput").value = (fw.allowed_hosts || []).join(", ");
  document.getElementById("actPortsInput").value = (fw.bound_ports || []).join(", ");
  document.getElementById("actIpv6Input").value = (fw.bound_ipv6 && fw.bound_ipv6.length ? fw.bound_ipv6 : ((res.ipv6Status && res.ipv6Status.globalAddresses) || [])).join(", ");
  document.getElementById("actTcp6Input").value = (fw.bound_tcp6_ports && fw.bound_tcp6_ports.length ? fw.bound_tcp6_ports : (((res.ipv6Status && res.ipv6Status.tcp6Ports) || []).map((p) => p.port))).join(", ");
  renderIpv6Gate(res.ipv6Status, "modify");
  document.getElementById("modifyActionsPanel").classList.remove("hidden");
  document.getElementById("modifyActionsPanel").scrollIntoView({ behavior: "smooth" });
}

function renderModifyFirewall() {
  document.getElementById("modifyCurrentFirewall").textContent = JSON.stringify(modifyFirewall, null, 2);
}

function selectModifyAction(action) {
  if (action === "ipv6" && (!ipv6Status || !ipv6Status.detected)) {
    alert("No IPv6 detected on this server/domain — ensure IPv6 and an AAAA record are running before attempting to add IPv6 authorization.");
    return;
  }
  selectedModifyAction = action;
  for (const a of ["ipv4", "subdomains", "ipv6", "ports", "rotate"]) {
    document.getElementById("actForm-" + a).classList.toggle("hidden", a !== action);
    document.getElementById("actBtn-" + a).classList.toggle("green", a === action);
  }
  document.getElementById("applyActionBtn").disabled = false;
}

async function applyModifyAction() {
  if (!selectedModifyAction) return;
  const box = document.getElementById("modifyActionResult");
  const payload = { action: selectedModifyAction };
  if (selectedModifyAction === "ipv4") payload.boundIps = csv("actIpv4Input");
  if (selectedModifyAction === "subdomains") payload.allowedHosts = csv("actHostsInput").map((h) => h.toLowerCase());
  if (selectedModifyAction === "ports") payload.boundPorts = csv("actPortsInput").map(Number);
  if (selectedModifyAction === "ipv6") {
    payload.boundIpv6 = csv("actIpv6Input");
    payload.boundTcp6Ports = csv("actTcp6Input").map(Number);
    payload.disableIpv6 = document.getElementById("actDisableIpv6").checked;
  }
  try {
    const res = await api("/api/modify/apply-action", { method: "POST", body: JSON.stringify(payload) });
    modifyFirewall = res.endpointFirewall;
    renderModifyFirewall();
    box.className = "alert ok";
    box.textContent = res.message;
    box.classList.remove("hidden");
    const dns = document.getElementById("modifyDnsAnchorBox");
    dns.textContent = res.dnsAnchorRecord + (res.dnsAnchorRecordV6 ? "\\n" + res.dnsAnchorRecordV6 : "");
    dns.classList.remove("hidden");
  } catch (err) {
    box.className = "alert danger";
    box.textContent = "Action failed: " + err.message;
    box.classList.remove("hidden");
  }
}

async function finishModify() {
  sessionFinished = true;
  const res = await api("/api/modify/finish", { method: "POST", body: "{}" });
  document.getElementById("modifyActionsPanel").innerHTML = '<h2>Modify Session Finished</h2><div class="alert ok">' + res.message + '</div>';
}

async function searchServerUploads() {
  const res = await api("/api/modify/search-upload", { method: "POST", body: "{}" });
  const el = document.getElementById("uploadSearchResults");
  el.innerHTML = "";
  if (!res.found.length) {
    el.textContent = "No elysiumx2-parent-*.py found in " + res.searchedDirs.join(", ");
    return;
  }
  for (const f of res.found) {
    const b = document.createElement("button");
    b.className = "btn secondary";
    b.type = "button";
    b.textContent = "Authenticate with " + f;
    b.onclick = async () => {
      try {
        const r2 = await api("/api/modify/upload-sign", { method: "POST", body: JSON.stringify({ serverPath: f }) });
        enterModifyActionsPanel(r2);
      } catch (err) {
        el.textContent = "Authentication failed: " + err.message;
      }
    };
    el.appendChild(b);
  }
}

function startModifyTimer() {
  modifyRemaining = MODIFY_TIMEOUT_S;
  modifyInterval = setInterval(() => {
    modifyRemaining -= 1;
    document.getElementById("modifyCountdownLabel").textContent = "Modify Auth Window: " + fmtTime(modifyRemaining) + " (" + modifyRemaining + "s) remaining";
    document.getElementById("globalTimerBadge").textContent = "Modify Timeout: " + modifyRemaining + "s";
    document.getElementById("modifyTimerBar").style.width = Math.max(0, (modifyRemaining / MODIFY_TIMEOUT_S) * 100) + "%";
    if (modifyRemaining <= 0) {
      clearInterval(modifyInterval);
      sessionFinished = true;
      document.getElementById("modifyCountdownLabel").textContent = "0s — Expired, Scrubbed & Terminated";
    }
  }, 1000);
}


async function promoteStagedCutover() {
  const box = document.getElementById("promoteStagedResult");
  box.className = "alert";
  box.textContent = "Verifying Gate B DNS propagation and promoting staged cutover live...";
  box.classList.remove("hidden");
  try {
    const res = await api("/api/modify/promote-staged", {
      method: "POST",
      body: JSON.stringify({ verifyDns: true }),
    });
    box.className = "alert ok";
    box.textContent = res.message + " (epoch=" + (res.epoch || "n/a") + ", ep_sha3=" + (res.epSha3 || "n/a") + ")";
  } catch (err) {
    box.className = "alert err";
    box.textContent = err.message;
  }
}

async function applyIpfsSuccessorAnchor() {
  const raw = document.getElementById("ipfsSuccessorInput").value.trim();
  const out = document.getElementById("ipfsSuccessorResult");
  if (!raw) { alert("Paste the canonical signed successor anchor JSON first."); return; }
  try {
    const res = await api("/api/modify/ipfs-successor", {
      method: "POST",
      body: JSON.stringify({ successorAnchor: raw }),
    });
    out.classList.remove("hidden");
    out.textContent = [
      "Successor Anchor Applied (Epoch " + res.epoch + ")",
      "CID: " + res.cid,
      "Prev CID: " + res.prevCid,
      "Expires: " + res.expiresAt,
      "",
      "Updated DNS TXT Record:",
      (res.dnsAnchorRecord || ""),
    ].join(String.fromCharCode(10));
  } catch (err) {
    out.classList.remove("hidden");
    out.textContent = "Rejected: " + err.message;
  }
}

// Heartbeat (F15: pagehide instant-scrub removed so accidental tab refresh does not destroy keys before the 450s timer)
setInterval(() => {
  if (!sessionFinished) fetch("/api/session/heartbeat", { method: "POST", credentials: "same-origin" }).catch(() => {});
}, 15000);

// Boot
(async function init() {
  try {
    discoveryData = await api("/api/discover");
    const tpmBadge = document.getElementById("tpmBadge");
    tpmBadge.textContent = discoveryData.tpm.available ? ("TPM 2.0 Detected (" + discoveryData.tpm.devicePath + " — advisory only, software key storage in v1.0)") : "TPM 2.0 Not Found (Software Key Storage)";
    tpmBadge.className = "badge " + (discoveryData.tpm.available ? "green" : "amber");

    if (WIZARD_MODE === "first-run") {
      document.getElementById("tpmToggle").checked = discoveryData.tpm.available;
      renderIpv6Gate(discoveryData.ipv6Status, "first");
      for (const ip of discoveryData.ips) {
        if (!ip.internal && !isV6(ip.address)) selectedIps.add(ip.address);
      }
      if (selectedIps.size === 0) selectedIps.add("127.0.0.1");
      renderIpChips();

      selectedPorts.add(80);
      selectedPorts.add(443);
      for (const p of discoveryData.listeningPorts) {
        if (p.category === "web" || p.category === "panel") selectedPorts.add(p.port);
      }
      renderPortChips();

      const panelBadges = document.getElementById("panelBadges");
      for (const cp of discoveryData.controlPanels) {
        const b = document.createElement("span");
        b.className = "badge blue";
        b.textContent = cp.label + " detected (ports: " + cp.defaultPorts.join(", ") + ")";
        panelBadges.appendChild(b);
      }

      const sel = document.getElementById("rpcPresetSelect");
      for (const grp of discoveryData.portPresets) {
        const opt = document.createElement("option");
        opt.value = grp.id;
        opt.textContent = grp.label;
        sel.appendChild(opt);
      }

      if (discoveryData.virtualHosts && discoveryData.virtualHosts.length) {
        document.getElementById("rootDomainInput").value = discoveryData.virtualHosts[0];
      }
      await refreshIpv6ForDomain();
    } else {
      const ex = discoveryData.existingInstall;
      document.getElementById("modifyDomainBadge").textContent = "Domain: " + (ex.domain || "unknown");
      if (ex.expectedBackupFilename) {
        const lbl = document.getElementById("expectedBackupNameLabel");
        if (lbl) lbl.textContent = ex.expectedBackupFilename;
      }
      document.getElementById("existingCertSummary").textContent = JSON.stringify({
        domain: ex.domain,
        expected_backup_filename: ex.expectedBackupFilename || null,
        kem_suite: ex.kemSuite || null,
        transport: ex.transport || null,
        leaf_cert: ex.leafCert || null,
        renewal: ex.renewal || null,
        taproot_merge: ex.taprootMerge || { enabled: false },
        ipfs_lock: ex.ipfsLock || { enabled: false },
        port_shield: ex.portShield || { enabled: false },
        staged_cutover: ex.stagedCutover || { pending: false },
        delegation_expires_at: ex.expiresAt,
        endpoint_firewall: ex.endpointFirewall,
        dns_anchor: ex.dnsAnchorRecord,
      }, null, 2);
      if (ex.endpointFirewall) {
        document.getElementById("modIpsInput").value = (ex.endpointFirewall.bound_ips || []).join(", ");
        document.getElementById("modPortsInput").value = (ex.endpointFirewall.bound_ports || []).join(", ");
        document.getElementById("modHostsInput").value = (ex.endpointFirewall.allowed_hosts || []).join(", ");
      }
      if (discoveryData.pendingStagedCutover && discoveryData.pendingStagedCutover.hasStagedDelegation) {
        const p = discoveryData.pendingStagedCutover;
        const rBox = document.getElementById("resumeCutoverBox");
        const rDet = document.getElementById("resumeCutoverDetails");
        const rDns = document.getElementById("resumeCutoverDns");
        if (rBox && rDet) {
          rDet.textContent = "Staged cutover found on disk for " + (p.domain || "this domain") +
            (p.hasStagedAnchor ? " (Gate A complete: epoch " + p.epoch + ", CID " + p.cid + ")." : " (staged delegation ready; complete Gate A next).");
          if (p.dnsAnchorRecord && rDns) {
            rDns.textContent = p.dnsAnchorRecord;
            rDns.classList.remove("hidden");
          }
          rBox.classList.remove("hidden");
        }
      }
      renderIpv6Gate(discoveryData.ipv6Status, "modify");
      const pend = discoveryData.pendingStagedCutover;
      if (pend && pend.hasStagedDelegation) {
        // Keyless resume of a pending staged cutover: server does not arm the Modify auth timeout.
        document.getElementById("modifyCountdownLabel").textContent = "Pending staged cutover: keyless resume (authentication timer paused)";
        document.getElementById("globalTimerBadge").textContent = "Keyless Resume";
      } else {
        startModifyTimer();
      }
    }
  } catch (err) {
    console.error("Init error:", err);
  }
})();
</script>
${renderGuiHelpDrawer()}

  <!-- Protected Backup Filename Modal Pop-Up (triggered immediately on Download click) -->
  <div id="downloadCustodyModal" class="hidden" style="position:fixed;inset:0;z-index:9999;background:rgba(6,10,20,0.82);display:none;align-items:center;justify-content:center;padding:20px;">
    <div class="card" style="max-width:560px;width:100%;border:2px solid #f59e0b;background:#0f172a;">
      <h2 style="color:#fbbf24;margin-top:0;">DO NOT RENAME THIS FILE AFTER DOWNLOAD</h2>
      <p class="sub" style="color:#e2e8f0;line-height:1.5;">
        Your Tier-1 Parent Root key is being downloaded automatically as:<br />
        <code id="downloadCustodyFilename" style="color:#4ade80;font-size:13px;">parental_root_private_key-...-downloaded.py</code>
      </p>
      <div class="alert warn" style="margin:12px 0;">
        <strong>Why you must keep this exact filename:</strong>
        <ul style="margin:6px 0 0 18px;padding:0;">
          <li>Its <code>-downloaded.py</code> suffix marks it as a <strong>protected backup</strong> that no Certbot scrub or shred function will ever overwrite or delete.</li>
          <li>Certbot requires <strong>both this exact filename and its SHA-256 checksum</strong> before scrubbing the server's temporary RAM copy.</li>
          <li>Move this file offline (e.g. encrypted USB / air-gapped machine) and never rename it.</li>
        </ul>
      </div>
      <div class="row" style="justify-content:flex-end;">
        <button class="btn green" type="button" onclick="closeDownloadCustodyModal()">I Understand — Keep Exact Filename</button>
      </div>
    </div>
  </div>

</body>
</html>`;
}
