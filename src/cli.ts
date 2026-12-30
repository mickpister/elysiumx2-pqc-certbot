#!/usr/bin/env node
import fs from "node:fs";
import path from "node:path";
import { detectEnvironment } from "./detect.js";
import {
  DEFAULT_FALLBACK_TCP_PORT,
  DEFAULT_UNIX_SOCKET_PATH,
  discoverEnvironment,
  parsePortList,
} from "./discover.js";
import { normalizeEndpointFirewallPolicy, type EndpointFirewallPolicy } from "./delegation.js";
import { generateWrapArtifacts, provisionServiceUser, restoreWrapperRuntimeOwnership } from "./systemd.js";
import { recoverPromotionOrRefuse } from "./wizard/phases.js";
import { startWizardDaemon } from "./wizard.js";
import { startWrapperServer, verifyWrapperEndpoint, type WrapperConfig } from "./wrapper.js";
import type { AeadSuite, KemSuite } from "./crypto.js";
import { renderCliHelp } from "./help.js";
import { checkLeafCertRenewal, installRenewalTimer, renewNativeCertificatesIfDue } from "./letsencrypt-native.js";
import { buildTaprootMergeIssueOptions, generateStandaloneP384LeafCert, issueFreePublicP384Cert } from "./leaf-cert.js";
import { findTaprootMergeForCert, p384UncompressedFromCertificate, verifyTaprootMerge } from "./taproot-merge.js";
import {
  fetchLiveContainerCert,
  fetchLiveContainerHealth,
  fetchLiveVerifyNode,
  issueDnisZkTlsCert,
  issueFromLiveContainer,
  renewDnisZkTlsCert,
  saveDnisZkTlsBundle,
  verifyDnisZkTlsCert,
  type ContainerMode,
  type ContainerRole,
  type ContainerRoleRecord,
  type ContainerVisibility,
  type DnisHybridKeyPair,
  type DnisZkTlsCertificate,
} from "./dnis-zktls.js";
import { normalizeDnisAddress } from "./dnis-address.js";

function parseArgs(argv: string[]): { command: string; flags: Record<string, string | boolean> } {
  const [rawCommand, ...rest] = argv;
  const command = rawCommand ?? (process.stdout.isTTY ? "wizard" : "help");
  const flags: Record<string, string | boolean> = {};
  for (let i = 0; i < rest.length; i++) {
    const arg = rest[i];
    if (!arg.startsWith("--")) continue;
    const eq = arg.indexOf("=");
    if (eq !== -1) {
      flags[arg.slice(2, eq)] = arg.slice(eq + 1);
    } else {
      const next = rest[i + 1];
      if (next && !next.startsWith("--")) {
        flags[arg.slice(2)] = next;
        i += 1;
      } else {
        flags[arg.slice(2)] = true;
      }
    }
  }
  return { command, flags };
}

function parseHostPort(input: string): { host: string; port: number } {
  const lastColon = input.lastIndexOf(":");
  if (lastColon === -1) {
    throw new Error("Expected --listen <host:port>, got: " + input);
  }
  const host = input.slice(0, lastColon).replace(/^\[|\]$/g, "") || "127.0.0.1";
  const port = Number(input.slice(lastColon + 1));
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error("Invalid port in --listen: " + input);
  }
  return { host, port };
}

import {
  ecdsaP384CsrCommands,
  renderTls13ApacheSnippet,
  renderTls13CaddySnippet,
  renderTls13NginxSnippet,
  verifyTls13Compat,
} from "./tls13-compat.js";

async function main(): Promise<void> {
  const argv = process.argv.slice(2);
  const { command, flags } = parseArgs(argv);

  // Built-in help: --help, -h, help [topic], --help <topic>, or "<command> --help".
  const helpIdx = argv.findIndex((a) => a === "--help" || a === "-h" || a === "help");
  const defaultHelp = argv.length === 0 && command === "help";
  if (helpIdx !== -1 || defaultHelp) {
    let topic: string | undefined;
    if (helpIdx !== -1) {
      const after = argv.slice(helpIdx + 1).find((a) => !a.startsWith("-"));
      const before = argv.slice(0, helpIdx).find((a) => !a.startsWith("-"));
      topic = after ?? before;
    }
    console.log(renderCliHelp(topic));
    return;
  }

  if (command === "wizard") {
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const rootDir = typeof flags.root === "string" ? flags.root : "/";
    const host = typeof flags.host === "string" ? flags.host : "0.0.0.0";
    const port = typeof flags.port === "string" ? Number(flags.port) : undefined;
    const certPath = typeof flags.cert === "string" ? flags.cert : undefined;
    const upstreamUrl = typeof flags.upstream === "string" ? flags.upstream : undefined;

    const running = await startWizardDaemon({
      stateDir,
      rootDir,
      host,
      port,
      certPath,
      upstreamUrl,
      onShutdown: (reason) => {
        console.log("\n[ElysiumX2 Wizard] Daemon scrubbed & terminated: " + reason);
        process.exit(0);
      },
    });

    console.log("=======================================================================");
    console.log("  ElysiumX2 Post-Quantum Certbot v2.0 — Ephemeral HTTPS Wizard Daemon");
    console.log("=======================================================================");
    console.log("  Mode:       " + (running.mode === "modify" ? "MODIFY EXISTING CERT (distinct ephemeral port, 600s auth timeout)" : "FIRST-RUN SETUP (2h DNS gate + 450s auto-scrub)"));
    console.log("  Wizard URL: " + running.url);
    console.log("  SSH Tunnel: " + running.sshTunnelCommand);
    console.log("  TLS Cert:   Throwaway single-session self-signed (shredded on exit)");
    console.log("=======================================================================");

    process.on("SIGINT", () => void running.scrubAndClose("SIGINT"));
    process.on("SIGTERM", () => void running.scrubAndClose("SIGTERM"));
    return;
  }

  if (command === "tls13-compat") {
    const socket = typeof flags.socket === "string" ? flags.socket : undefined;
    console.log(renderTls13NginxSnippet(socket));
    console.log(renderTls13ApacheSnippet(socket));
    console.log(renderTls13CaddySnippet(socket));
    console.log("# ECDSA P-384 WebPKI certificate CSR commands:");
    for (const c of ecdsaP384CsrCommands(typeof flags.domain === "string" ? flags.domain : "example.com")) console.log(c);
    const report = verifyTls13Compat({
      certPath: typeof flags.cert === "string" ? flags.cert : undefined,
      connect: typeof flags.connect === "string" ? flags.connect : undefined,
    });
    console.log(JSON.stringify(report, null, 2));
    if (!report.ok) process.exitCode = 1;
    return;
  }

  if (command === "detect") {
    const rootDir = typeof flags.root === "string" ? flags.root : "/";
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const full = discoverEnvironment({ root: rootDir, stateDir });
    if (flags.json) {
      console.log(JSON.stringify(full, null, 2));
      return;
    }
    const report = detectEnvironment({ root: rootDir });
    console.log("OS: " + report.os.prettyName + " (family=" + report.os.family + ", pkg=" + report.os.packageManager + ", svc=" + report.os.serviceManager + ")");
    console.log("Web servers detected: " + (report.webServers.length ? report.webServers.map((w) => w.kind).join(", ") : "none"));
    console.log("Control panels:       " + (full.controlPanels.length ? full.controlPanels.map((c) => c.label + " [" + c.defaultPorts.join(",") + "]").join(", ") : "none"));
    console.log("Network IPs:          " + full.ips.map((i) => i.address + (i.publicRoutable ? " (public)" : i.internal ? " (loopback)" : " (private)")).join(", "));
    console.log("Listening TCP ports:  " + (full.listeningPorts.length ? full.listeningPorts.map((p) => p.port + "(" + p.label + ")").join(", ") : "none"));
    console.log("TPM 2.0 Hardware:     " + (full.tpm.available ? "AVAILABLE (" + full.tpm.devicePath + ")" : "not found (software short-TTL fallback)"));
    console.log("Existing ElysiumX2:   " + (full.existingInstall.installed ? "DETECTED (" + (full.existingInstall.domain ?? stateDir) + ")" : "none (first-run)"));
    console.log("Certificates detected: " + report.certificates.length);
    for (const cert of report.certificates) {
      console.log("  - " + cert.certPath);
      console.log("      Subject: " + cert.subject);
      if (cert.subjectAltNames.length) console.log("      SANs:    " + cert.subjectAltNames.join(", "));
      console.log("      Issuer:  " + cert.issuer + (cert.isSelfSigned ? " [self-signed]" : ""));
      console.log("      Expires: " + cert.validTo + (cert.isExpired ? " [EXPIRED]" : ""));
      console.log("      pk_TLS:  sha3-256:" + cert.pkTlsSha3_256);
      if (cert.keyPath) console.log("      Key:     " + cert.keyPath);
      if (cert.servers.length) console.log("      Servers: " + cert.servers.join(", "));
    }
    if (report.warnings.length) {
      console.log("Warnings:");
      for (const w of report.warnings) console.log("  ! " + w);
    }
    return;
  }

  if (command === "wrap") {
    const certPath = typeof flags.cert === "string" ? flags.cert : "";
    const upstreamUrl = typeof flags.upstream === "string" ? flags.upstream : "";
    const listen = typeof flags.listen === "string" ? flags.listen : "";
    const socketFlag = typeof flags.socket === "string" ? flags.socket : "";
    if (!certPath || !upstreamUrl) {
      throw new Error("wrap requires --cert <path> --upstream <url> [--socket <path> | --listen <host:port>]");
    }

    let host = "127.0.0.1";
    let port = DEFAULT_FALLBACK_TCP_PORT;
    let socketPath: string | undefined;
    if (listen) {
      const parsed = parseHostPort(listen);
      host = parsed.host;
      port = parsed.port;
    } else {
      socketPath = socketFlag || DEFAULT_UNIX_SOCKET_PATH;
    }

    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const keyPath = typeof flags.key === "string" ? flags.key : undefined;
    const domain = typeof flags.domain === "string" ? flags.domain : undefined;
    const validDays = typeof flags["valid-days"] === "string" ? Number(flags["valid-days"]) : undefined;
    const kemSuite: KemSuite = flags.kem === "ML-KEM-1024" ? "ML-KEM-1024" : "ML-KEM-768";
    const defaultAead: AeadSuite = flags.aead === "ChaCha20-Poly1305" ? "ChaCha20-Poly1305" : "AES-256-GCM";

    let endpointFirewall: EndpointFirewallPolicy | undefined;
    if (typeof flags.ips === "string" || typeof flags.ports === "string" || typeof flags.subdomains === "string") {
      const rootDomain = (domain ?? "localhost").toLowerCase();
      const boundIps = typeof flags.ips === "string" ? flags.ips.split(/[,\s]+/).filter(Boolean) : [];
      const boundPorts = typeof flags.ports === "string" ? parsePortList(flags.ports) : [80, 443];
      const subs = typeof flags.subdomains === "string" ? flags.subdomains.split(/[,\s]+/).filter(Boolean) : [];
      endpointFirewall = normalizeEndpointFirewallPolicy({
        root_domain: rootDomain,
        allowed_hosts: [rootDomain, ...subs],
        bound_ips: boundIps,
        bound_ports: boundPorts,
        scope: "SESSION_AUTH_ONLY",
      });
    }

    const artifacts = generateWrapArtifacts({
      certPath,
      keyPath,
      domain,
      validDays,
      upstreamUrl,
      listenHost: host,
      listenPort: port,
      socketPath,
      endpointFirewall,
      stateDir,
      kemSuite,
      defaultAead,
    });

    if (flags.json) {
      console.log(JSON.stringify(artifacts, null, 2));
      return;
    }

    console.log("Generated ElysiumX2 PQC v2 wrapper artifacts (zero-parent-key runtime; existing TLS certificate untouched):");
    console.log("  Domain:             " + artifacts.domain);
    console.log("  Transport:          " + (socketPath ? "Unix socket " + socketPath : host + ":" + port));
    console.log("  pk_TLS SHA3-256:    " + artifacts.pkTlsSha3_256);
    console.log("  Child DSA SHA3-256: " + artifacts.pkChildDsaSha3_256);
    if (artifacts.epSha3) console.log("  Endpoint Firewall:  ep_sha3=" + artifacts.epSha3);
    console.log("  ML-KEM Suite:       " + artifacts.kemSuite);
    console.log("  Child Delegation:   " + (artifacts.delegationPath ? artifacts.delegationPath + " (parent-signed once)" : "none (pass --key once to sign)"));
    console.log("  DNS Anchor Record:  " + artifacts.dnsAnchorRecord);
    console.log("  Config:             " + artifacts.configPath);
    console.log("  Leaf Cert Copy:     " + artifacts.leafCertPath);
    console.log("  Child Keyring:      " + artifacts.keyringPath);
    console.log("  Systemd Unit:       " + artifacts.systemdUnitPath);
    console.log("  Nginx Snippet:      " + artifacts.nginxSnippetPath);
    console.log("  Apache Snippet:     " + artifacts.apacheSnippetPath);
    console.log("  Caddy Snippet:      " + artifacts.caddySnippetPath);
    return;
  }

  if (command === "serve") {
    const configPath = typeof flags.config === "string" ? flags.config : "";
    if (!configPath) {
      throw new Error("serve requires --config <path>");
    }
    const config = JSON.parse(fs.readFileSync(path.resolve(configPath), "utf8")) as WrapperConfig;
    // Crash recovery: finish (or refuse to serve) an interrupted Gate B promotion before loading state.
    if (config.stateDir && fs.existsSync(config.stateDir)) {
      const rec = recoverPromotionOrRefuse(config.stateDir, "serve");
      if (rec.recovered) {
        restoreWrapperRuntimeOwnership(config.stateDir);
        console.log("Recovered an interrupted staged promotion in " + config.stateDir);
      }
    }
    const running = await startWrapperServer(config);
    console.log("ElysiumX2 PQC wrapper listening on " + running.url + " -> " + config.upstreamUrl);
    console.log("Bound pk_TLS SHA3-256: " + running.pkTlsSha3Hex);
    console.log("DNS Anchor Record:     " + running.discovery.dns_anchor_record);

    const shutdown = async () => {
      await running.close();
      process.exit(0);
    };
    process.on("SIGINT", () => void shutdown());
    process.on("SIGTERM", () => void shutdown());
    return;
  }

  if (command === "verify") {
    const url = typeof flags.url === "string" ? flags.url : "";
    if (!url) {
      throw new Error("verify requires --url <https://...>");
    }
    const insecure = Boolean(flags.insecure);
    const result = await verifyWrapperEndpoint(url, { insecure });
    if (flags.json) {
      console.log(JSON.stringify(result, null, 2));
    } else {
      console.log("Target:              " + result.url);
      console.log("TLS Protocol:        " + (result.tlsProtocol ?? "none"));
      console.log("Discovery Status:    HTTP " + result.discoveryStatus);
      console.log("X-ElysiumX2-PQC:     " + (result.pqcHeaderPresent ? "present" : "missing"));
      console.log("pk_TLS Match:        " + String(result.pkTlsMatchesLiveCert));
      console.log("ML-DSA-65 Binding:   " + (result.bindingSignatureValid ? "VALID" : "INVALID"));
      console.log("v2 Protocol Support: " + (result.v2Supported ? "YES" : "NO"));
      console.log("Child Delegation:    " + (result.childDelegationPresent ? (result.childDelegationValid ? "VALID" : "INVALID") : "not present"));
      console.log("ZK-PoK Challenge:    " + (result.zkChallengeVerified ? "VERIFIED" : "FAILED"));
      if (result.dnsAnchorRecord) console.log("DNS Anchor Record:   " + result.dnsAnchorRecord);
      console.log("ML-KEM Handshake:    " + (result.handshakeVerified ? "VERIFIED" : "FAILED"));
      console.log("Green-Lock Ready:    " + (result.greenLockReady ? "YES" : "NO"));
      if (result.errors.length) {
        console.log("Errors:");
        for (const e of result.errors) console.log("  ! " + e);
      }
    }
    if (!result.greenLockReady) {
      process.exitCode = 1;
    }
    return;
  }


  if (command === "taproot-merge") {
    const json = flags.json === true;
    const domain = typeof flags.domain === "string" ? flags.domain : typeof flags.d === "string" ? flags.d : "";
    const cert = typeof flags.cert === "string" ? flags.cert : undefined;
    if (!domain || !cert) {
      console.error("taproot-merge needs --domain <domain> and --cert <fullchain.pem> [--state-dir <dir>] [--ipv4 <ip>] [--ipv6 <ip>] [--port <port>] [--mldsa-sha256 <hex>] [--mlkem-sha256 <hex>]");
      process.exitCode = 1;
      return;
    }
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const found = findTaprootMergeForCert(cert, stateDir);
    if (!found) {
      const msg = "No Taproot-style single-key merge metadata (taproot-merge.json) found for " + cert + ". This certificate uses the standard (reverse-compatible) path.";
      if (json) console.log(JSON.stringify({ present: false, valid: null, message: msg }, null, 2));
      else console.log(msg);
      return;
    }
    try {
      const opts = buildTaprootMergeIssueOptions({
        domain,
        ipv4: typeof flags.ipv4 === "string" ? flags.ipv4 : "",
        ipv6: typeof flags.ipv6 === "string" ? flags.ipv6 : "",
        port: typeof flags.port === "string" ? flags.port : 443,
        stateDir,
        pqcMldsa65PubSha256: typeof flags["mldsa-sha256"] === "string" ? flags["mldsa-sha256"] : undefined,
        pqcMlkem768PubSha256: typeof flags["mlkem-sha256"] === "string" ? flags["mlkem-sha256"] : undefined,
      });
      const live = p384UncompressedFromCertificate(fs.readFileSync(cert, "utf8"));
      const v = verifyTaprootMerge(found.metadata, {
        liveLeafPubKeyHex: live,
        domain,
        ipv4: opts.binding.ipv4,
        ipv6: opts.binding.ipv6,
        port: opts.binding.port,
        pqcMldsa65PubSha256: opts.binding.pqcMldsa65PubSha256,
        pqcMlkem768PubSha256: opts.binding.pqcMlkem768PubSha256,
      });
      if (json) console.log(JSON.stringify({ present: true, metadataFile: found.file, ...v, taproot_merge: found.metadata }, null, 2));
      else {
        console.log("Taproot merge metadata: " + found.file);
        console.log("Scheme:                 " + found.metadata.scheme);
        console.log("Curve check Q0 + t*G:   " + (v.valid ? "PASS (live TLS leaf public key is the merged key for this domain/IP/port/PQC identity)" : "FAIL - " + v.reason));
      }
      if (!v.valid) process.exitCode = 1;
    } catch (err) {
      console.error("Could not verify Taproot merge: " + (err instanceof Error ? err.message : String(err)));
      process.exitCode = 1;
    }
    return;
  }

  if (command === "provision-user") {
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const serviceUser = typeof flags["service-user"] === "string" ? flags["service-user"] : undefined;
    const res = provisionServiceUser({ stateDir, serviceUser });
    if (flags.json === true) console.log(JSON.stringify(res, null, 2));
    else {
      console.log("Provisioned service user: " + res.serviceUser + ":" + res.serviceGroup);
      console.log("  Chowned paths: " + (res.chownedPaths.join(", ") || "none"));
      for (const w of res.warnings) console.warn("  Warning: " + w);
    }
    return;
  }

  if (command === "issue-public" || command === "renew-check" || command === "renew-public") {
    const json = flags.json === true;
    if (command === "renew-check") {
      const cert = typeof flags.cert === "string" ? flags.cert : undefined;
      if (!cert) {
        console.error("renew-check needs --cert <fullchain.pem>");
        process.exitCode = 1;
        return;
      }
      const days = typeof flags["renew-before-days"] === "string" ? Number(flags["renew-before-days"]) : undefined;
      try {
        const r = checkLeafCertRenewal(cert, days);
        if (json) console.log(JSON.stringify(r, null, 2));
        else {
          console.log("Certificate:      " + r.certPath);
          console.log("Subject:          " + r.subject);
          console.log("Issuer:           " + r.issuer);
          console.log("Valid until:      " + r.validTo);
          console.log("Days remaining:   " + r.daysRemaining);
          console.log("Renewal due:      " + (r.renewalDue ? "YES (within " + r.renewBeforeDays + "-day renewal window of " + r.validityDays + "-day certificate)" : "no (window: " + r.renewBeforeDays + "d before expiry)"));
        }
        if (r.renewalDue && flags["exit-code"]) process.exitCode = 2;
      } catch (err) {
        console.error("Could not read certificate: " + (err instanceof Error ? err.message : String(err)));
        process.exitCode = 1;
      }
      return;
    }
    if (command === "renew-public") {
      const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
      const certBase = typeof flags["cert-dir"] === "string" ? flags["cert-dir"] : path.join(stateDir, "certs");
      const results = await renewNativeCertificatesIfDue({
        certBase,
        stateDir,
        reloadWebServer: flags["no-reload"] !== true,
        renewBeforeDays: typeof flags["renew-before-days"] === "string" ? Number(flags["renew-before-days"]) : undefined,
        force: flags.force === true,
      });
      if (json) console.log(JSON.stringify(results, null, 2));
      else if (!results.length) console.log("No certificates issued by the built-in native issuer were found in " + certBase + ".");
      else for (const x of results) console.log(x.domain + ": " + x.action + (x.daysRemaining !== undefined ? " (" + x.daysRemaining + " days remaining)" : "") + (x.error ? " - " + x.error : ""));
      if (results.some((x) => x.action === "failed")) process.exitCode = 1;
      return;
    }
    const domain = typeof flags.domain === "string" ? flags.domain : typeof flags.d === "string" ? flags.d : "";
    if (!domain) {
      console.error("issue-public needs --domain <domain>");
      process.exitCode = 1;
      return;
    }
    const sans = typeof flags.san === "string" ? flags.san.split(",").map((x) => x.trim()).filter(Boolean) : [];
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const rootDir = typeof flags.root === "string" ? flags.root : "/";
    const staging = flags.staging === true;
    const mode = flags.standalone === true ? "standalone" : flags.webroot === true || typeof flags.webroot === "string" ? "webroot" : "auto";
    const mergeV4 = typeof flags.ipv4 === "string" ? flags.ipv4.split(",")[0].trim() : "";
    const mergeV6 = typeof flags.ipv6 === "string" ? flags.ipv6.split(",")[0].trim() : "";
    const taprootMerge =
      flags["taproot-merge"] === true
        ? buildTaprootMergeIssueOptions({
            domain,
            ipv4: mergeV4,
            ipv6: mergeV6,
            port: typeof flags.port === "string" ? flags.port : 443,
            stateDir,
            mergedPrivateKeyPem: typeof flags["merged-key"] === "string" ? fs.readFileSync(flags["merged-key"], "utf8") : undefined,
            basePublicKeyQ0Hex: typeof flags["q0"] === "string" ? flags["q0"] : undefined,
          })
        : undefined;
    const r = await issueFreePublicP384Cert({
      domain,
      allowedHosts: sans,
      taprootMerge,
      email: typeof flags.email === "string" ? flags.email : undefined,
      webroot: typeof flags.webroot === "string" ? flags.webroot : undefined,
      mode,
      staging,
      agreeTos: flags["agree-tos"] === true,
      execute: flags["dry-run"] !== true,
      root: rootDir,
      stateDir,
      certDir: typeof flags["cert-dir"] === "string" ? flags["cert-dir"] : path.join(stateDir, "certs"),
      certDirLogical: typeof flags["cert-dir"] === "string" ? flags["cert-dir"] : path.join(stateDir, "certs"),
      accountDir: path.join(stateDir, "account") + (staging ? "/staging" : ""),
      directoryUrl: typeof flags["directory-url"] === "string" ? flags["directory-url"] : undefined,
      httpPort: typeof flags["http-port"] === "string" ? Number(flags["http-port"]) : undefined,
    });
    if (json) console.log(JSON.stringify(r, null, 2));
    else if (r.ok) {
      console.log("Free publicly trusted ECDSA P-384 certificate issued by the built-in ElysiumX2 native free public-CA issuance (Let's Encrypt" + (r.staging ? " staging - NOT trusted by browsers" : "") + ").");
      console.log("  Certificate: " + r.certPath);
      console.log("  Private key: " + r.keyPath + " (0600)");
      console.log("  Issuer:      " + r.issuer);
      console.log("  Valid until: " + r.validTo + " (synchronized renewal window: " + (r.renewal?.renewBeforeDays ?? 14) + " days before expiry)");
      console.log("  Domain check: " + r.challengeMode);
      if (r.taprootMerge) {
        console.log("  Taproot-style single-key merge (ELYSIUMX2-MERGE-V1): Let's Encrypt signed Q_merged; base key d0 burned");
        console.log("  Merge metadata: " + r.taprootMergePath + " (published as taproot_merge in /.well-known/elysiumx2-pqc)");
      }
      if (flags["no-timer"] !== true && typeof flags["directory-url"] !== "string") {
        const t = installRenewalTimer({ stateDir, unitDir: typeof flags["unit-dir"] === "string" ? flags["unit-dir"] : undefined });
        console.log("  Auto-renewal: " + t.note);
      }
    } else {
      console.log("Plan: " + r.plan.commandLine);
      for (const n of r.plan.notes) console.log("  - " + n);
      console.error(r.error ?? "not issued");
      if (r.fallbackOffered) console.error("Offline / localhost / LAN-only fallback: the wizard can generate a standalone self-signed ECDSA P-384 certificate instead.");
    }
    if (!r.ok && flags["dry-run"] !== true) process.exitCode = 1;
    return;
  }


  if (command === "standalone-p384") {
    const domain = typeof flags.domain === "string" ? flags.domain : typeof flags.d === "string" ? flags.d : "";
    if (!domain) {
      console.error("standalone-p384 needs --domain <domain> [--taproot-merge --ipv4 <ip> --ipv6 <ip> --port <port>] [--out-dir <dir>]");
      process.exitCode = 1;
      return;
    }
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : "/etc/elysiumx2-pqc";
    const split = (v: unknown) => (typeof v === "string" ? v.split(",").map((x) => x.trim()).filter(Boolean) : []);
    const v4 = split(flags.ipv4);
    const v6 = split(flags.ipv6);
    try {
      const taprootMerge =
        flags["taproot-merge"] === true
          ? buildTaprootMergeIssueOptions({
              domain,
              ipv4: v4[0] ?? "",
              ipv6: v6[0] ?? "",
              port: typeof flags.port === "string" ? flags.port : 443,
              stateDir,
              mergedPrivateKeyPem: typeof flags["merged-key"] === "string" ? fs.readFileSync(flags["merged-key"], "utf8") : undefined,
              basePublicKeyQ0Hex: typeof flags["q0"] === "string" ? flags["q0"] : undefined,
            })
          : undefined;
      const gen = generateStandaloneP384LeafCert({
        domain,
        allowedHosts: split(flags.san),
        boundIpv4: v4,
        boundIpv6: v6,
        outDir: typeof flags["out-dir"] === "string" ? flags["out-dir"] : path.join(stateDir, "tls", domain.replace(/[^a-z0-9.-]/g, "_")),
        validDays: typeof flags["valid-days"] === "string" ? Number(flags["valid-days"]) : undefined,
        taprootMerge,
      });
      if (flags.json === true) console.log(JSON.stringify(gen, null, 2));
      else {
        console.log("Standalone self-signed ECDSA P-384 certificate generated (offline / localhost / LAN-only fallback).");
        console.log("  Certificate: " + gen.certPath);
        console.log("  Private key: " + gen.keyPath + " (0600)");
        if (gen.taprootMerge) {
          console.log("  Taproot-style single-key merge (ELYSIUMX2-MERGE-V1): leaf signed over Q_merged");
          console.log("  Merge metadata: " + gen.taprootMergePath);
        }
      }
    } catch (err) {
      console.error("Could not generate standalone certificate: " + (err instanceof Error ? err.message : String(err)));
      process.exitCode = 1;
    }
    return;
  }


  if (command === "dnis-issue") {
    const json = flags.json === true;
    const address = typeof flags.address === "string" ? flags.address : undefined;
    const containerUrl = typeof flags["container-url"] === "string" ? flags["container-url"] : undefined;
    const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : undefined;
    const outPath = typeof flags.out === "string" ? flags.out : undefined;
    const keyOutPath = typeof flags["key-out"] === "string" ? flags["key-out"] : undefined;
    const ttlDays = typeof flags["ttl-days"] === "string" ? Number(flags["ttl-days"]) : undefined;
    const timeoutMs = typeof flags["timeout-ms"] === "string" ? Number(flags["timeout-ms"]) : undefined;

    try {
      const keypairPath = typeof flags.keypair === "string" ? flags.keypair : undefined;
      const roleRecordPath = typeof flags["role-record"] === "string" ? flags["role-record"] : undefined;
      const rawKp = keypairPath
        ? (JSON.parse(fs.readFileSync(keypairPath, "utf8")) as DnisHybridKeyPair & { signingKeys?: DnisHybridKeyPair })
        : undefined;
      const nodeKeyPair = rawKp ? (rawKp.signingKeys ?? rawKp) : undefined;
      const roleRecord = roleRecordPath
        ? (JSON.parse(fs.readFileSync(roleRecordPath, "utf8")) as ContainerRoleRecord)
        : undefined;

      let bundle;
      if (containerUrl) {
        bundle = await issueFromLiveContainer({
          containerUrl,
          address,
          stateDir,
          nodeKeyPair,
          roleRecord,
          containerRole: typeof flags.role === "string" ? (flags.role as ContainerRole) : undefined,
          containerMode: typeof flags.mode === "string" ? (flags.mode as ContainerMode) : undefined,
          visibility: typeof flags.visibility === "string" ? (flags.visibility as ContainerVisibility) : undefined,
          ttlDays,
          timeoutMs,
          certOutPath: outPath,
          keyOutPath,
        });
      } else {
        if (!address) {
          throw new Error("dnis-issue requires --address <variant> (or --container-url <http://127.0.0.1:17777>)");
        }
        let kp = nodeKeyPair;
        let rr = roleRecord;
        if (!kp && stateDir) {
          for (const candidate of [
            path.join(stateDir, "ceremony-keypair.json"),
            path.join(stateDir, "keys", "ceremony-keypair.json"),
            path.join(stateDir, "site-identity.json"),
            path.join(stateDir, "keys", "site-identity.json"),
          ]) {
            if (fs.existsSync(candidate)) {
              const parsedKp = JSON.parse(fs.readFileSync(candidate, "utf8")) as DnisHybridKeyPair & { signingKeys?: DnisHybridKeyPair };
              kp = parsedKp.signingKeys ?? parsedKp;
              break;
            }
          }
        }
        if (!rr && stateDir && fs.existsSync(path.join(stateDir, "container-role.json"))) {
          rr = JSON.parse(fs.readFileSync(path.join(stateDir, "container-role.json"), "utf8")) as ContainerRoleRecord;
        }
        if (!kp) {
          throw new Error("dnis-issue requires --keypair <file> or --state-dir <dir> with ceremony-keypair.json");
        }
        const ic = typeof flags.ic === "string" ? flags.ic : undefined;
        if (!ic) {
          throw new Error("dnis-issue offline mode requires --ic <128-hex 512-bit IC fingerprint>");
        }
        bundle = issueDnisZkTlsCert({
          address,
          icFingerprintHex: ic,
          nodeKeyPair: kp,
          roleRecord: rr,
          containerRole: typeof flags.role === "string" ? (flags.role as ContainerRole) : undefined,
          containerMode: typeof flags.mode === "string" ? (flags.mode as ContainerMode) : undefined,
          visibility: typeof flags.visibility === "string" ? (flags.visibility as ContainerVisibility) : undefined,
          roleRecordDigestHex: typeof flags["role-digest"] === "string" ? flags["role-digest"] : undefined,
          ttlDays,
        });
        if (outPath) {
          saveDnisZkTlsBundle({ bundle, certOutPath: outPath, keyOutPath });
        }
      }

      const payload = {
        ok: true,
        distributedId: bundle.canonicalAddress,
        displayAddress: bundle.displayAddress,
        certFingerprintHex: bundle.certificate.certFingerprintHex,
        roleRecordDigestHex: bundle.certificate.roleRecordDigestHex ?? "",
        containerRole: bundle.certificate.containerRole ?? null,
        containerMode: bundle.certificate.containerMode ?? null,
        visibility: bundle.certificate.visibility ?? null,
        notBefore: bundle.certificate.notBefore,
        notAfter: bundle.certificate.notAfter,
        certPath: outPath ?? null,
        keyPath: keyOutPath ?? null,
        certificate: bundle.certificate,
      };
      if (json) console.log(JSON.stringify(payload, null, 2));
      else {
        console.log("Issued ElysiumX2 DNIS High-Level ZK-TLS v2 certificate:");
        console.log("  Canonical address: " + bundle.canonicalAddress);
        console.log("  Display address:   " + bundle.displayAddress);
        console.log("  Role / Mode:       " + bundle.certificate.containerRole + " / " + bundle.certificate.containerMode + " (" + bundle.certificate.visibility + ")");
        console.log("  Role digest:       " + bundle.certificate.roleRecordDigestHex);
        console.log("  Cert fingerprint:  " + bundle.certificate.certFingerprintHex);
        if (outPath) console.log("  Saved cert:        " + outPath);
        if (keyOutPath) console.log("  Saved leaf key:    " + keyOutPath + " (0600)");
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (json) console.log(JSON.stringify({ ok: false, error: msg, failClosedScope: "target-only" }, null, 2));
      else console.error("dnis-issue failed: " + msg);
      process.exitCode = 1;
    }
    return;
  }

  if (command === "dnis-renew") {
    const json = flags.json === true;
    const certPath = typeof flags.cert === "string" ? flags.cert : undefined;
    if (!certPath) {
      console.error("dnis-renew requires --cert <cert.json> and --keypair <file> (or --state-dir <dir>)");
      process.exitCode = 1;
      return;
    }
    try {
      const existingCert = JSON.parse(fs.readFileSync(certPath, "utf8")) as DnisZkTlsCertificate;
      const keypairPath = typeof flags.keypair === "string" ? flags.keypair : undefined;
      const stateDir = typeof flags["state-dir"] === "string" ? flags["state-dir"] : undefined;
      let kp: DnisHybridKeyPair | undefined;
      if (keypairPath) kp = JSON.parse(fs.readFileSync(keypairPath, "utf8")) as DnisHybridKeyPair;
      else if (stateDir) {
        for (const candidate of [
          path.join(stateDir, "ceremony-keypair.json"),
          path.join(stateDir, "keys", "ceremony-keypair.json"),
        ]) {
          if (fs.existsSync(candidate)) {
            kp = JSON.parse(fs.readFileSync(candidate, "utf8")) as DnisHybridKeyPair;
            break;
          }
        }
      }
      if (!kp) throw new Error("dnis-renew requires --keypair <file> or --state-dir <dir> with ceremony-keypair.json");
      const roleRecordPath = typeof flags["role-record"] === "string" ? flags["role-record"] : undefined;
      const roleRecord = roleRecordPath
        ? (JSON.parse(fs.readFileSync(roleRecordPath, "utf8")) as ContainerRoleRecord)
        : undefined;
      const outPath = typeof flags.out === "string" ? flags.out : certPath;
      const keyOutPath = typeof flags["key-out"] === "string" ? flags["key-out"] : undefined;

      const res = renewDnisZkTlsCert({
        existingCert,
        nodeKeyPair: kp,
        roleRecord,
        ttlDays: typeof flags["ttl-days"] === "string" ? Number(flags["ttl-days"]) : undefined,
        renewBeforeDays: typeof flags["renew-before-days"] === "string" ? Number(flags["renew-before-days"]) : undefined,
        force: flags.force === true,
      });
      if (res.renewed && res.bundle) {
        saveDnisZkTlsBundle({ bundle: res.bundle, certOutPath: outPath, keyOutPath });
      }
      const payload = {
        ok: true,
        renewed: res.renewed,
        reason: res.reason,
        distributedId: existingCert.distributedId,
        previousCertFingerprintHex: res.previousCertFingerprintHex,
        certFingerprintHex: res.bundle?.certificate.certFingerprintHex ?? existingCert.certFingerprintHex,
        sequence: res.nextSequence,
        certPath: outPath,
      };
      if (json) console.log(JSON.stringify(payload, null, 2));
      else {
        console.log((res.renewed ? "Renewed" : "Renewal not yet due for") + " " + existingCert.distributedId + ": " + res.reason);
        console.log("  Sequence:         " + res.nextSequence);
        console.log("  Cert fingerprint: " + payload.certFingerprintHex);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (json) console.log(JSON.stringify({ ok: false, error: msg, failClosedScope: "target-only" }, null, 2));
      else console.error("dnis-renew failed: " + msg);
      process.exitCode = 1;
    }
    return;
  }

  if (command === "dnis-verify") {
    const json = flags.json === true;
    const address = typeof flags.address === "string" ? flags.address : "";
    const certPath = typeof flags.cert === "string" ? flags.cert : undefined;
    const containerUrl = typeof flags["container-url"] === "string" ? flags["container-url"] : undefined;
    const timeoutMs = typeof flags["timeout-ms"] === "string" ? Number(flags["timeout-ms"]) : 5000;

    if (!address || (!certPath && !containerUrl)) {
      const msg = "dnis-verify requires --address <variant> and either --cert <cert.json> or --container-url <http://127.0.0.1:17777>";
      if (json) console.log(JSON.stringify({ ok: false, valid: false, lockState: "red", reason: msg, failClosedScope: "target-only" }, null, 2));
      else console.error(msg);
      process.exitCode = 1;
      return;
    }

    try {
      let certificate: DnisZkTlsCertificate;
      let expectedRole = typeof flags["expected-role"] === "string" ? (flags["expected-role"] as ContainerRole) : undefined;
      let expectedMode = typeof flags["expected-mode"] === "string" ? (flags["expected-mode"] as ContainerMode) : undefined;
      let expectedVisibility = typeof flags["expected-visibility"] === "string" ? (flags["expected-visibility"] as ContainerVisibility) : undefined;
      let expectedRoleDigest = typeof flags["expected-role-digest"] === "string" ? flags["expected-role-digest"] : undefined;
      let expectedIc = typeof flags["expected-ic"] === "string" ? flags["expected-ic"] : undefined;

      if (certPath) {
        certificate = JSON.parse(fs.readFileSync(certPath, "utf8")) as DnisZkTlsCertificate;
      } else {
        certificate = await fetchLiveContainerCert(containerUrl!, address, timeoutMs);
      }
      if (containerUrl) {
        const targetCanonical = normalizeDnisAddress(address);
        const health = await fetchLiveContainerHealth(containerUrl, timeoutMs);
        const localCanonical = health.canonicalAddress ?? health.localAddress;
        if (localCanonical && localCanonical === targetCanonical) {
          if (health.roleVerified === false) {
            throw new Error("Live container reported roleVerified=false (fail-closed)");
          }
          if (health.roleVerified === true) {
            if (!expectedRole && health.containerRole) expectedRole = health.containerRole;
            if (!expectedMode && health.containerMode) expectedMode = health.containerMode;
            if (!expectedVisibility && health.visibility) expectedVisibility = health.visibility;
            if (!expectedRoleDigest && health.roleRecordDigestHex) expectedRoleDigest = health.roleRecordDigestHex;
          }
          if (!expectedIc && health.icFingerprintHex) expectedIc = health.icFingerprintHex;
        } else {
          // Remote target: query /api/verify-node for the TARGET's verified role digest instead of local /health
          const vn = await fetchLiveVerifyNode(containerUrl, targetCanonical, timeoutMs);
          if (typeof vn.canonicalAddress !== "string" || vn.canonicalAddress !== targetCanonical) {
            throw new Error("Daemon /api/verify-node missing or mismatched canonicalAddress (fail-closed)");
          }
          const roleStep = vn.steps?.role;
          if (
            !roleStep ||
            roleStep.passed !== true ||
            (roleStep.status !== undefined && roleStep.status !== "pass")
          ) {
            throw new Error("Target node role step did not pass verification in /api/verify-node (fail-closed)");
          }
          const roleEv = roleStep.evidence;
          if (!roleEv || typeof roleEv.roleRecordDigestHex !== "string" || !/^[0-9a-f]{64}$/i.test(roleEv.roleRecordDigestHex)) {
            throw new Error("Target node /api/verify-node role step missing valid 64-hex roleRecordDigestHex (fail-closed)");
          }
          if (!expectedRole && (vn.containerRole ?? roleEv.containerRole)) expectedRole = (vn.containerRole ?? roleEv.containerRole) as ContainerRole;
          if (!expectedMode && (vn.containerMode ?? roleEv.containerMode)) expectedMode = (vn.containerMode ?? roleEv.containerMode) as ContainerMode;
          if (!expectedVisibility && (vn.visibility ?? roleEv.visibility)) expectedVisibility = (vn.visibility ?? roleEv.visibility) as ContainerVisibility;
          if (!expectedRoleDigest) expectedRoleDigest = roleEv.roleRecordDigestHex;
        }
      }

      const roleRecordPath = typeof flags["role-record"] === "string" ? flags["role-record"] : undefined;
      const roleRecord = roleRecordPath
        ? (JSON.parse(fs.readFileSync(roleRecordPath, "utf8")) as ContainerRoleRecord)
        : undefined;
      const prevCertPath = typeof flags["previous-cert"] === "string" ? flags["previous-cert"] : undefined;
      const previousCert = prevCertPath
        ? (JSON.parse(fs.readFileSync(prevCertPath, "utf8")) as DnisZkTlsCertificate)
        : undefined;

      const result = verifyDnisZkTlsCert({
        certificate,
        expectedAddress: address,
        roleRecord,
        expectedRole,
        expectedMode,
        expectedVisibility,
        expectedRoleRecordDigestHex: expectedRoleDigest,
        expectedIcFingerprintHex: expectedIc,
        previousCert,
      });

      if (json) console.log(JSON.stringify(result, null, 2));
      else {
        console.log("DNIS ZK-TLS Verification: " + result.lockState.toUpperCase() + (result.greenFavicon ? " (GREEN PADLOCK + FAVICON)" : ""));
        console.log("  Target:        " + result.distributedId + " (" + result.displayAddress + ")");
        console.log("  Role / Mode:   " + (result.containerRole ?? "none") + " / " + (result.containerMode ?? "none") + " (" + (result.visibility ?? "none") + ")");
        console.log("  Role digest:   " + (result.roleRecordDigestHex || "(none)"));
        console.log("  Fingerprint:   " + result.certFingerprintHex);
        console.log("  Reason:        " + result.reason);
        console.log("  Scope:         " + result.failClosedScope);
      }
      if (result.lockState === "green") process.exitCode = 0;
      else if (result.lockState === "amber") process.exitCode = 2;
      else process.exitCode = 1;
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      const errOut = {
        ok: false,
        valid: false,
        distributedId: address,
        certFingerprintHex: "",
        roleRecordDigestHex: "",
        checks: {
          ecdsaP384Valid: false,
          hybridBindingValid: false,
          dualMatchValid: false,
          icPinValid: false,
          timeWindowValid: false,
          zkRollupSettled: false,
          roleBindingValid: false,
        },
        lockState: "red" as const,
        padlock: "red" as const,
        greenFavicon: false,
        reason: msg,
        failClosedScope: "target-only" as const,
        target: address,
      };
      if (json) console.log(JSON.stringify(errOut, null, 2));
      else console.error("dnis-verify failed (RED): " + msg);
      process.exitCode = 1;
    }
    return;
  }

  console.error("Unknown command: " + command);
  console.error('Run "elysiumx2-pqc-certbot --help" to see every command, flag and help topic.');
  process.exitCode = 1;
  return;
}

main().catch((err) => {
  console.error("Error:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
