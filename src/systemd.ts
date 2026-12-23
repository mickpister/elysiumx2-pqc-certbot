import fs from "node:fs";
import path from "node:path";
import { extractLeafCertPem, hex, pkTlsSha3Hex, sha3, spkiFromCertificate } from "./bytes.js";
import {
  loadOrCreateServerKeyring,
  signServerWrapBinding,
  verifyServerWrapBinding,
  type AeadSuite,
  type KemSuite,
} from "./crypto.js";
import {
  endpointFirewallHash,
  extractDomainFromCert,
  formatDnsAnchorRecord,
  normalizeEndpointFirewallPolicy,
  signChildDelegation,
  signZkBinding,
  verifyZkBinding,
  type ChildDelegation,
  type EndpointFirewallPolicy,
} from "./delegation.js";
import { DEFAULT_FALLBACK_TCP_PORT } from "./discover.js";
import { PQC_HEADER_VALUE, type WrapperConfig } from "./wrapper.js";

export interface WrapGenerationOptions {
  certPath: string;
  /** Optional parent TLS private key path used ONCE during bootstrap to sign child-delegation.json; NEVER stored in wrapper.json or server-keyring.json. */
  keyPath?: string;
  /** Optional standalone Ed25519 parent key PEM (e.g. from .py parent bundle). */
  standaloneParentKeyPem?: string;
  /** Optional pre-signed ChildDelegation (e.g. returned by air-gapped .py bundle). */
  preSignedDelegation?: ChildDelegation;
  domain?: string;
  validDays?: number;
  upstreamUrl: string;
  listenHost?: string;
  listenPort?: number;
  /** Preferred zero-TCP-port runtime transport (e.g. /run/elysiumx2-pqc/wrapper.sock). */
  socketPath?: string;
  /** Optional Cryptographic Certificate-Firewall policy binding root_domain + subdomains + IPs + ports. */
  endpointFirewall?: EndpointFirewallPolicy;
  stateDir: string;
  kemSuite?: KemSuite;
  defaultAead?: AeadSuite;
  serviceUser?: string;
}

export interface GeneratedWrapArtifacts {
  configPath: string;
  leafCertPath: string;
  keyringPath: string;
  delegationPath: string | null;
  systemdUnitPath: string;
  nginxSnippetPath: string;
  apacheSnippetPath: string;
  caddySnippetPath: string;
  pkTlsSha3_256: string;
  pkChildDsaSha3_256: string;
  epSha3: string | null;
  domain: string;
  dnsAnchorRecord: string;
  kemSuite: KemSuite;
  childDelegation: ChildDelegation | null;
  config: WrapperConfig;
  systemdUnit: string;
  nginxSnippet: string;
  apacheSnippet: string;
  caddySnippet: string;
}

export function renderSystemdUnit(options: {
  configPath: string;
  stateDir: string;
  socketPath?: string;
  serviceUser?: string;
  serviceGroup?: string;
  webServerGroup?: string;
}): string {
  const user = options.serviceUser ?? "elysiumx2-pqc";
  const group = options.serviceGroup ?? user;
  const runtimeDirLines = options.socketPath
    ? [
        "RuntimeDirectory=elysiumx2-pqc",
        "RuntimeDirectoryMode=0755",
        "UMask=0007",
      ]
    : [];
  const supGroupLines = options.webServerGroup
    ? ["SupplementaryGroups=" + options.webServerGroup]
    : [];
  const rwPaths = options.socketPath
    ? options.stateDir + " " + path.dirname(options.socketPath)
    : options.stateDir;

  return [
    "[Unit]",
    "Description=ElysiumX2 Post-Quantum Non-Destructive TLS Wrapper (Unprivileged Zero-Parent-Key Runtime)",
    "Documentation=https://github.com/mickpister/elysiumx2-pqc-certbot",
    "After=network-online.target",
    "Wants=network-online.target",
    "",
    "[Service]",
    "Type=simple",
    "User=" + user,
    "Group=" + group,
    ...supGroupLines,
    "StateDirectory=elysiumx2-pqc",
    ...runtimeDirLines,
    "ExecStart=/usr/bin/env elysiumx2-certbot serve --config " + options.configPath,
    "Restart=on-failure",
    "RestartSec=3s",
    "NoNewPrivileges=true",
    "PrivateTmp=true",
    "ProtectSystem=strict",
    "ProtectHome=true",
    "ReadWritePaths=" + rwPaths,
    "InaccessiblePaths=/etc/letsencrypt/live /etc/letsencrypt/archive /etc/pki/tls/private /etc/ssl/private",
    "Environment=NODE_ENV=production",
    "",
    "[Install]",
    "WantedBy=multi-user.target",
    "",
  ].join("\n");
}

export function renderNginxSnippet(
  listenHost: string,
  listenPort: number,
  tlsMode = false,
  socketPath?: string,
): string {
  const scheme = tlsMode ? "https" : "http";
  const upstream = socketPath
    ? "http://unix:" + socketPath + ":"
    : scheme + "://" + listenHost + ":" + listenPort;
  return [
    "# ElysiumX2 Non-Destructive Post-Quantum Wrapper Include for Nginx",
    "# Include this file inside your existing HTTPS server {} block.",
    "# Your existing ssl_certificate and ssl_certificate_key directives remain untouched.",
    ...(socketPath ? ["# Transport: Unix Domain Socket (zero TCP ports, zero Plesk/cPanel conflicts)"] : []),
    "",
    'add_header X-ElysiumX2-PQC "' + PQC_HEADER_VALUE + '" always;',
    "",
    "location ^~ /.well-known/elysiumx2-pqc {",
    "    proxy_pass " + upstream + ";",
    "    proxy_http_version 1.1;",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Real-IP $remote_addr;",
    "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
    "    proxy_set_header X-Forwarded-Host $host;",
    "    proxy_set_header X-Forwarded-Port $server_port;",
    "    proxy_set_header X-Forwarded-Proto $scheme;",
    ...(tlsMode && !socketPath ? ["    proxy_ssl_verify off;"] : []),
    "    proxy_buffering off;",
    "}",
    "",
  ].join("\n");
}

export function renderApacheSnippet(
  listenHost: string,
  listenPort: number,
  tlsMode = false,
  socketPath?: string,
): string {
  const scheme = tlsMode ? "https" : "http";
  const upstream = socketPath
    ? "unix:" + socketPath + "|http://localhost"
    : scheme + "://" + listenHost + ":" + listenPort;
  return [
    "# ElysiumX2 Non-Destructive Post-Quantum Wrapper Include for Apache / httpd",
    "# Include this file inside your existing <VirtualHost *:443> block.",
    "# Your existing SSLCertificateFile and SSLCertificateKeyFile directives remain untouched.",
    "",
    "<IfModule mod_headers.c>",
    '    Header always set X-ElysiumX2-PQC "' + PQC_HEADER_VALUE + '"',
    "</IfModule>",
    "",
    "<IfModule mod_proxy.c>",
    "    ProxyPreserveHost On",
    ...(tlsMode && !socketPath ? ["    SSLProxyEngine On", "    SSLProxyVerify none"] : []),
    "    ProxyPass /.well-known/elysiumx2-pqc " + upstream + "/.well-known/elysiumx2-pqc",
    "    ProxyPassReverse /.well-known/elysiumx2-pqc " + upstream + "/.well-known/elysiumx2-pqc",
    "</IfModule>",
    "",
  ].join("\n");
}

export function renderCaddySnippet(
  listenHost: string,
  listenPort: number,
  socketPath?: string,
): string {
  const target = socketPath ? "unix/" + socketPath : listenHost + ":" + listenPort;
  return [
    "# ElysiumX2 Non-Destructive Post-Quantum Wrapper Snippet for Caddy",
    "# Import inside your site block in /etc/caddy/Caddyfile",
    "",
    'header X-ElysiumX2-PQC "' + PQC_HEADER_VALUE + '"',
    "handle /.well-known/elysiumx2-pqc* {",
    "    reverse_proxy " + target + " {",
    "        header_up X-Forwarded-Host {host}",
    "        header_up X-Forwarded-Port {server_port}",
    "    }",
    "}",
    "",
  ].join("\n");
}

/**
 * Sign-once bootstrap & zero-parent-key artifact generator:
 * - Copies ONLY the public leaf certificate PEM into stateDir/leaf-cert.pem.
 * - Generates/loads the child PQC + ZK-PoK keyring in stateDir/server-keyring.json.
 * - Embeds Endpoint-Bound Cryptographic Certificate-Firewall policy when provided.
 * - NEVER stores parent private keys or keyPath in wrapper.json or server-keyring.json.
 */
export function generateWrapArtifacts(options: WrapGenerationOptions): GeneratedWrapArtifacts {
  const certContent = fs.readFileSync(options.certPath, "utf8");
  const leafPem = extractLeafCertPem(certContent);
  if (!leafPem) {
    throw new Error("No valid PEM X.509 certificate found at " + options.certPath);
  }
  const pkTls = spkiFromCertificate(leafPem);
  const pkHash = pkTlsSha3Hex(pkTls);

  const kemSuite: KemSuite = options.kemSuite ?? "ML-KEM-768";
  const defaultAead: AeadSuite = options.defaultAead ?? "AES-256-GCM";
  const normFirewall = options.endpointFirewall
    ? normalizeEndpointFirewallPolicy(options.endpointFirewall)
    : undefined;
  const epSha3 = normFirewall ? endpointFirewallHash(normFirewall) : null;
  const domain = (normFirewall?.root_domain ?? options.domain ?? extractDomainFromCert(leafPem)).toLowerCase();

  fs.mkdirSync(options.stateDir, { recursive: true, mode: 0o700 });

  const leafCertPath = path.join(options.stateDir, "leaf-cert.pem");
  fs.writeFileSync(leafCertPath, leafPem + "\n", { mode: 0o644 });

  const { keyring, keyPath: keyringPath } = loadOrCreateServerKeyring(options.stateDir, kemSuite);
  const pkChildDsaHash = hex(sha3(keyring.mlDsaPublic));

  // Self-verify v1 server wrap binding and v2 ZK binding
  const sig = signServerWrapBinding(keyring, pkTls);
  if (!verifyServerWrapBinding(keyring.mlDsaPublic, pkTls, keyring.mlKemPublic, sig)) {
    throw new Error("Internal self-check failed: ML-DSA-65 binding signature did not verify");
  }
  const zkSig = signZkBinding(keyring, pkTls);
  if (!verifyZkBinding(keyring.mlDsaPublic, pkTls, keyring.mlKemPublic, keyring.zkPubY, zkSig)) {
    throw new Error("Internal self-check failed: ML-DSA-65 zk_binding_sig did not verify");
  }

  let childDelegation: ChildDelegation | null = null;
  let delegationPath: string | null = null;
  if (options.preSignedDelegation) {
    childDelegation = options.preSignedDelegation;
    delegationPath = path.join(options.stateDir, "child-delegation.json");
    fs.writeFileSync(delegationPath, JSON.stringify(childDelegation, null, 2) + "\n", { mode: 0o644 });
  } else if (options.standaloneParentKeyPem) {
    childDelegation = signChildDelegation({
      leafCertPem: leafPem,
      parentKeyPem: options.standaloneParentKeyPem,
      keyring,
      domain,
      validDays: options.validDays ?? 90,
      endpointFirewall: normFirewall,
      standaloneParentRoot: true,
    });
    delegationPath = path.join(options.stateDir, "child-delegation.json");
    fs.writeFileSync(delegationPath, JSON.stringify(childDelegation, null, 2) + "\n", { mode: 0o644 });
  } else if (options.keyPath) {
    const parentKeyPem = fs.readFileSync(options.keyPath, "utf8");
    childDelegation = signChildDelegation({
      leafCertPem: leafPem,
      parentKeyPem,
      keyring,
      domain,
      validDays: options.validDays ?? 90,
      endpointFirewall: normFirewall,
    });
    delegationPath = path.join(options.stateDir, "child-delegation.json");
    fs.writeFileSync(delegationPath, JSON.stringify(childDelegation, null, 2) + "\n", { mode: 0o644 });
  }

  const dnsAnchorRecord = formatDnsAnchorRecord(domain, pkChildDsaHash, epSha3 ?? undefined);
  const listenHost = options.listenHost ?? "127.0.0.1";
  const listenPort = options.listenPort ?? DEFAULT_FALLBACK_TCP_PORT;

  // Strictly zero-parent-key runtime config: NEVER writes keyPath
  const config: WrapperConfig = {
    certPath: path.resolve(leafCertPath),
    ...(delegationPath ? { delegationPath: path.resolve(delegationPath) } : {}),
    domain,
    upstreamUrl: options.upstreamUrl,
    listenHost,
    listenPort,
    ...(options.socketPath ? { socketPath: options.socketPath } : {}),
    ...(normFirewall ? { endpointFirewall: normFirewall } : {}),
    stateDir: path.resolve(options.stateDir),
    kemSuite,
    defaultAead,
    tlsMode: false,
  };

  const configPath = path.join(options.stateDir, "wrapper.json");
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });

  const systemdUnit = renderSystemdUnit({
    configPath: path.resolve(configPath),
    stateDir: path.resolve(options.stateDir),
    socketPath: options.socketPath,
    serviceUser: options.serviceUser,
  });
  const systemdUnitPath = path.join(options.stateDir, "elysiumx2-pqc-wrapper.service");
  fs.writeFileSync(systemdUnitPath, systemdUnit, { mode: 0o644 });

  const nginxSnippet = renderNginxSnippet(listenHost, listenPort, false, options.socketPath);
  const nginxSnippetPath = path.join(options.stateDir, "nginx-elysiumx2-pqc.conf");
  fs.writeFileSync(nginxSnippetPath, nginxSnippet, { mode: 0o644 });

  const apacheSnippet = renderApacheSnippet(listenHost, listenPort, false, options.socketPath);
  const apacheSnippetPath = path.join(options.stateDir, "apache-elysiumx2-pqc.conf");
  fs.writeFileSync(apacheSnippetPath, apacheSnippet, { mode: 0o644 });

  const caddySnippet = renderCaddySnippet(listenHost, listenPort, options.socketPath);
  const caddySnippetPath = path.join(options.stateDir, "caddy-elysiumx2-pqc.conf");
  fs.writeFileSync(caddySnippetPath, caddySnippet, { mode: 0o644 });

  return {
    configPath,
    leafCertPath,
    keyringPath,
    delegationPath,
    systemdUnitPath,
    nginxSnippetPath,
    apacheSnippetPath,
    caddySnippetPath,
    pkTlsSha3_256: pkHash,
    pkChildDsaSha3_256: pkChildDsaHash,
    epSha3,
    domain,
    dnsAnchorRecord,
    kemSuite,
    childDelegation,
    config,
    systemdUnit,
    nginxSnippet,
    apacheSnippet,
    caddySnippet,
  };
}
