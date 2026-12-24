import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { extractLeafCertPem, hex, pkTlsSha3Hex, sha3, spkiFromCertificate } from "./bytes.js";
import {
  loadOrCreateServerKeyring,
  readExistingKeyringSuite,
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


export const DEFAULT_SERVICE_USER = "elysiumx2-pqc";
export const PORT_SHIELD_LOG_DIR = "/var/log/elysiumx2-pqc";

const WEB_SERVER_GROUP_CANDIDATES = ["www-data", "nginx", "apache", "httpd", "caddy"] as const;

/**
 * Inspect /etc/group (under rootDir) to detect the installed reverse-proxy web server group
 * so SupplementaryGroups= grants read/write access to the 0660 Unix domain socket.
 */
export function detectWebServerGroup(rootDir = "/"): string | null {
  const groupFile = path.resolve(rootDir) === "/" ? "/etc/group" : path.join(path.resolve(rootDir), "etc/group");
  if (!fs.existsSync(groupFile)) return null;
  try {
    const content = fs.readFileSync(groupFile, "utf8");
    const present = new Set<string>();
    for (const line of content.split(/\r?\n/)) {
      const name = line.split(":")[0]?.trim();
      if (name) present.add(name);
    }
    for (const candidate of WEB_SERVER_GROUP_CANDIDATES) {
      if (present.has(candidate)) return candidate;
    }
  } catch {
    // ignore unreadable /etc/group
  }
  return null;
}

/** Render systemd sysusers.d drop-in for idempotent static service user/group creation. */
export function renderSysusersConf(serviceUser = DEFAULT_SERVICE_USER, serviceGroup = serviceUser): string {
  return [
    "# ElysiumX2 Post-Quantum Certbot static unprivileged service user/group",
    "# Install to /etc/sysusers.d/elysiumx2-pqc.conf and run: systemd-sysusers",
    "g " + serviceGroup + " -",
    "u " + serviceUser + ' - "ElysiumX2 PQC Wrapper" /var/lib/elysiumx2-pqc /usr/sbin/nologin',
    "",
  ].join("\n");
}

/**
 * Exact set of runtime files inside stateDir that the unprivileged wrapper service reads/writes.
 * Sensitive root-only paths (certs/, account/, tls/, renewal.json, privkey.pem) are NEVER given to the wrapper user.
 */
export const WRAPPER_RUNTIME_FILES = [
  "wrapper.json",
  "server-keyring.json",
  "leaf-cert.pem",
  "child-delegation.json",
  "ipfs-anchor.json",
  "ipfs-lock-state.json",
  "hybrid-parent-pub.json",
  "staged-child-delegation.json",
  "staged-ipfs-anchor.json",
  "staged-ipfs-anchor-meta.json",
  "taproot-merge.json",
  "dns-anchor.txt",
] as const;

/** Sensitive root-only subdirectories under stateDir that hold TLS private keys, CA account keys, and renewal metadata. */
export const ROOT_ONLY_STATE_SUBDIRS = ["certs", "account", "tls"] as const;

/** Render systemd tmpfiles.d drop-in ensuring scoped wrapper ownership while keeping certs/, account/, tls/ root-only (0700). */
export function renderTmpfilesConf(options: {
  stateDir: string;
  logDir?: string;
  serviceUser?: string;
  serviceGroup?: string;
}): string {
  const user = options.serviceUser ?? DEFAULT_SERVICE_USER;
  const group = options.serviceGroup ?? user;
  const logDir = options.logDir ?? PORT_SHIELD_LOG_DIR;
  const resolvedState = path.resolve(options.stateDir);
  return [
    "# ElysiumX2 Post-Quantum Certbot directory ownership & permissions",
    "# Install to /etc/tmpfiles.d/elysiumx2-pqc.conf and run: systemd-tmpfiles --create",
    "# Scoped ownership: wrapper owns stateDir top-level + runtime files + logDir only.",
    "# Private TLS keys (certs/), CA account keys (account/), and renewal.json stay root:root 0700/0600.",
    "d " + resolvedState + " 0750 " + user + " " + group + " -",
    "d " + logDir + " 0750 " + user + " " + group + " -",
    "Z " + logDir + " - " + user + " " + group + " -",
    ...ROOT_ONLY_STATE_SUBDIRS.map((sub) => "d " + path.join(resolvedState, sub) + " 0700 root root -"),
    ...WRAPPER_RUNTIME_FILES.map((f) => "z " + path.join(resolvedState, f) + " - " + user + " " + group + " -"),
    "",
  ].join("\n");
}


/**
 * Symlink-safe ownership change: opens the path with O_NOFOLLOW (so a symlink planted at the path,
 * including one swapped in between a check and the chown, is refused with ELOOP instead of followed)
 * and applies fchown on the opened inode. Returns true when ownership was applied.
 * Throws on unexpected errors; callers decide whether to warn.
 */
export function chownNoFollow(targetPath: string, uid: number, gid: number): boolean {
  let lst: fs.Stats;
  try {
    lst = fs.lstatSync(targetPath);
  } catch {
    return false;
  }
  if (lst.isSymbolicLink()) return false;
  const noFollow = (fs.constants as unknown as Record<string, number | undefined>).O_NOFOLLOW ?? 0;
  let fd: number;
  try {
    fd = fs.openSync(targetPath, fs.constants.O_RDONLY | noFollow | (lst.isDirectory() ? fs.constants.O_DIRECTORY ?? 0 : 0));
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code === "ELOOP" || code === "ENOENT") return false;
    throw err;
  }
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() && !fst.isDirectory()) return false;
    if (fst.uid !== uid || fst.gid !== gid) fs.fchownSync(fd, uid, gid);
    return true;
  } finally {
    fs.closeSync(fd);
  }
}

function resolveUidGid(user: string, group: string): { uid: number; gid: number } {
  const uid = Number(execFileSync("id", ["-u", user], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim());
  const gname = execFileSync("getent", ["group", group], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).split(":")[2];
  const gid = Number(gname);
  if (!Number.isInteger(uid) || !Number.isInteger(gid)) throw new Error("could not resolve uid/gid for " + user + ":" + group);
  return { uid, gid };
}

export interface RestoreWrapperRuntimeOwnershipResult {
  attempted: boolean;
  serviceUser: string;
  serviceGroup: string;
  restoredPaths: string[];
  skippedRootOnly: string[];
  warnings: string[];
}

/**
 * Shared ownership lifecycle helper. After ANY root-performed write/rename of wrapper runtime files
 * (first-run activation, Modify Mode writes, Gate B promotion, journal recovery, renewal), restore
 * service-user ownership on the stateDir top-level and the explicit wrapper runtime files so the
 * unprivileged `serve` process is never locked out with EACCES on root-written 0600 files.
 *
 * NEVER recursive: certs/, account/, tls/, renewal.json and privkey.pem stay root:root.
 * promotion-journal.json is intentionally NOT handed to the service user (root-only crash journal).
 * No-op (attempted=false) when not running as root or when the service user does not exist.
 */
export function restoreWrapperRuntimeOwnership(
  stateDir: string,
  options: {
    serviceUser?: string;
    serviceGroup?: string;
    log?: (msg: string) => void;
  } = {},
): RestoreWrapperRuntimeOwnershipResult {
  const serviceUser = options.serviceUser ?? DEFAULT_SERVICE_USER;
  const serviceGroup = options.serviceGroup ?? serviceUser;
  const log = options.log ?? ((m: string) => console.warn(m));
  const result: RestoreWrapperRuntimeOwnershipResult = {
    attempted: false,
    serviceUser,
    serviceGroup,
    restoredPaths: [],
    skippedRootOnly: [],
    warnings: [],
  };
  if (typeof process.getuid !== "function" || process.getuid() !== 0) return result;
  let uid: number;
  let gid: number;
  try {
    uid = Number(execFileSync("id", ["-u", serviceUser], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).trim());
    const gname = execFileSync("getent", ["group", serviceGroup], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] }).split(":")[2];
    gid = Number(gname);
    if (!Number.isInteger(uid) || !Number.isInteger(gid)) throw new Error("could not resolve uid/gid");
  } catch {
    // Service user not provisioned (e.g. manual root run) -> nothing to restore.
    return result;
  }
  result.attempted = true;
  const resolvedState = path.resolve(stateDir);
  if (!fs.existsSync(resolvedState)) return result;

  const restore = (p: string) => {
    try {
      let st: fs.Stats;
      try {
        st = fs.lstatSync(p);
      } catch {
        return;
      }
      if (st.isSymbolicLink()) {
        result.warnings.push("skip symlink " + p);
        return;
      }
      if (st.uid !== uid || st.gid !== gid) {
        // O_NOFOLLOW + fchown: never follows a symlink swapped in after the lstat check above.
        if (chownNoFollow(p, uid, gid)) result.restoredPaths.push(p);
        else result.warnings.push("skip symlink " + p);
      }
    } catch (err) {
      const msg = "restore ownership " + p + " failed: " + (err instanceof Error ? err.message : String(err));
      result.warnings.push(msg);
      log("[ElysiumX2 ownership] " + msg);
    }
  };

  restore(resolvedState);
  let entries: string[] = [];
  try {
    entries = fs.readdirSync(resolvedState);
  } catch (err) {
    result.warnings.push("readdir " + resolvedState + " failed: " + (err instanceof Error ? err.message : String(err)));
  }
  const runtime = new Set<string>(WRAPPER_RUNTIME_FILES);
  for (const name of entries) {
    const p = path.join(resolvedState, name);
    if ((ROOT_ONLY_STATE_SUBDIRS as readonly string[]).includes(name) || name === "renewal.json" || name === "privkey.pem" || name === "promotion-journal.json") {
      result.skippedRootOnly.push(p);
      continue;
    }
    // Runtime files + leftover .promoting-* temp files + leaf-cert.pem.tmp.* renewal temps.
    if (runtime.has(name) || name.startsWith(".promoting-") || name.startsWith("leaf-cert.pem.tmp.")) restore(p);
  }
  return result;
}

export interface ProvisionServiceUserResult {
  serviceUser: string;
  serviceGroup: string;
  webServerGroup?: string | null;
  groupCreated: boolean;
  userCreated: boolean;
  chownedPaths: string[];
  rootProtectedPaths: string[];
  commandsRun: string[];
  warnings: string[];
}

/**
 * Idempotently create the unprivileged elysiumx2-pqc system user & group, add it to the
 * web server group (so the wrapper can chgrp its Unix socket for Nginx/Apache/Caddy access),
 * and scope ownership ONLY to wrapper runtime files + logDir while keeping certs/, account/,
 * tls/, privkey.pem, and renewal.json strictly root:root 0700/0600.
 */
export function provisionServiceUser(options: {
  stateDir: string;
  logDir?: string;
  serviceUser?: string;
  serviceGroup?: string;
  webServerGroup?: string | null;
  rootDir?: string;
  execFn?: (cmd: string, args: string[]) => void;
}): ProvisionServiceUserResult {
  const serviceUser = options.serviceUser ?? DEFAULT_SERVICE_USER;
  const serviceGroup = options.serviceGroup ?? serviceUser;
  const webServerGroup = options.webServerGroup !== undefined ? options.webServerGroup : detectWebServerGroup(options.rootDir ?? "/");
  const logDir = options.logDir ?? PORT_SHIELD_LOG_DIR;
  const exec =
    options.execFn ??
    ((cmd: string, args: string[]) => {
      execFileSync(cmd, args, { stdio: "pipe", timeout: 10_000 });
    });

  const commandsRun: string[] = [];
  const warnings: string[] = [];
  let groupCreated = false;
  let userCreated = false;

  const run = (cmd: string, args: string[]) => {
    commandsRun.push(cmd + " " + args.join(" "));
    exec(cmd, args);
  };

  let groupExists = false;
  try {
    run("getent", ["group", serviceGroup]);
    groupExists = true;
  } catch {
    groupExists = false;
  }
  if (!groupExists) {
    try {
      run("groupadd", ["--system", serviceGroup]);
      groupCreated = true;
    } catch (err) {
      warnings.push("groupadd failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  let userExists = false;
  try {
    run("id", ["-u", serviceUser]);
    userExists = true;
  } catch {
    userExists = false;
  }
  if (!userExists) {
    try {
      run("useradd", [
        "--system",
        "--no-create-home",
        "--shell",
        "/usr/sbin/nologin",
        "-g",
        serviceGroup,
        serviceUser,
      ]);
      userCreated = true;
    } catch (err) {
      warnings.push("useradd failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  if (webServerGroup && webServerGroup !== serviceGroup) {
    try {
      run("usermod", ["-aG", webServerGroup, serviceUser]);
    } catch (err) {
      warnings.push("usermod -aG " + webServerGroup + " failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  const chownedPaths: string[] = [];
  const rootProtectedPaths: string[] = [];
  const resolvedState = path.resolve(options.stateDir);

  const isRootProc = typeof process.getuid === "function" && process.getuid() === 0;
  let svcIds: { uid: number; gid: number } | null = null;
  const resolveSvcIds = (): { uid: number; gid: number } => {
    if (!svcIds) svcIds = resolveUidGid(serviceUser, serviceGroup);
    return svcIds;
  };

  /**
   * Symlink-safe chown for provisioning. Never follows a symlink at `target` (lstat pre-check +
   * O_NOFOLLOW open + fchown on the pinned inode as root), so a planted symlink inside stateDir can
   * never re-own a file outside stateDir. When a custom execFn is supplied and the process is not
   * root (unit tests), the equivalent `chown --no-dereference` command is routed through execFn.
   */
  const safeChownToService = (target: string): boolean => {
    let st: fs.Stats;
    try {
      st = fs.lstatSync(target);
    } catch {
      return false;
    }
    if (st.isSymbolicLink()) {
      warnings.push("skip symlink " + target + " (never chown through symlinks)");
      return false;
    }
    if (isRootProc) {
      // Keep the provisioning command log observable for callers that inject execFn (unit tests).
      if (options.execFn) run("chown", ["--no-dereference", serviceUser + ":" + serviceGroup, target]);
      else commandsRun.push("chown --no-dereference " + serviceUser + ":" + serviceGroup + " " + target);
      const ids = resolveSvcIds();
      if (!chownNoFollow(target, ids.uid, ids.gid)) {
        warnings.push("skip symlink " + target + " (never chown through symlinks)");
        return false;
      }
      return true;
    }
    run("chown", ["--no-dereference", serviceUser + ":" + serviceGroup, target]);
    return true;
  };

  // 1. stateDir top-level ONLY (NEVER recursive chown -R on stateDir!)
  try {
    fs.mkdirSync(resolvedState, { recursive: true, mode: 0o750 });
    if (safeChownToService(resolvedState)) chownedPaths.push(resolvedState);
  } catch (err) {
    warnings.push("stateDir setup " + resolvedState + " failed: " + (err instanceof Error ? err.message : String(err)));
  }

  // 2. Chown ONLY the explicit wrapper runtime files inside stateDir (symlinks are skipped, never followed)
  for (const filename of WRAPPER_RUNTIME_FILES) {
    const filePath = path.join(resolvedState, filename);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(filePath);
    } catch {
      continue;
    }
    if (st.isSymbolicLink()) {
      warnings.push("skip symlink " + filePath + " (never chown through symlinks)");
      continue;
    }
    if (!st.isFile()) continue;
    try {
      if (safeChownToService(filePath)) chownedPaths.push(filePath);
    } catch (err) {
      warnings.push("chown " + filePath + " failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  const isSymlinkPath = (p: string): boolean => {
    try {
      return fs.lstatSync(p).isSymbolicLink();
    } catch {
      return false;
    }
  };

  // 3. Explicitly enforce root:root 0700 on sensitive subdirectories (certs/, account/, tls/) and 0600 on renewal.json/privkey.pem
  for (const sub of ROOT_ONLY_STATE_SUBDIRS) {
    const subPath = path.join(resolvedState, sub);
    if (!fs.existsSync(subPath) && !isSymlinkPath(subPath)) continue;
    if (isSymlinkPath(subPath)) {
      warnings.push("skip symlink " + subPath + " (never chown through symlinks)");
      continue;
    }
    try {
      run("chown", ["-R", "--no-dereference", "root:root", subPath]);
      run("chmod", ["0700", subPath]);
      rootProtectedPaths.push(subPath);
    } catch (err) {
      warnings.push("protect " + subPath + " failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }
  const topRenewal = path.join(resolvedState, "renewal.json");
  if (isSymlinkPath(topRenewal)) {
    warnings.push("skip symlink " + topRenewal + " (never chown through symlinks)");
  } else if (fs.existsSync(topRenewal)) {
    try {
      run("chown", ["--no-dereference", "root:root", topRenewal]);
      run("chmod", ["0600", topRenewal]);
      rootProtectedPaths.push(topRenewal);
    } catch (err) {
      warnings.push("protect " + topRenewal + " failed: " + (err instanceof Error ? err.message : String(err)));
    }
  }

  // 4. Port Shield logDir (recursive is safe; contains only ban logs)
  try {
    fs.mkdirSync(logDir, { recursive: true, mode: 0o750 });
    run("chown", ["-R", serviceUser + ":" + serviceGroup, logDir]);
    chownedPaths.push(logDir);
  } catch (err) {
    warnings.push("logDir setup " + logDir + " failed: " + (err instanceof Error ? err.message : String(err)));
  }

  return {
    serviceUser,
    serviceGroup,
    webServerGroup,
    groupCreated,
    userCreated,
    chownedPaths,
    rootProtectedPaths,
    commandsRun,
    warnings,
  };
}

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
  webServerGroup?: string | null;
  logDir?: string;
  rootDir?: string;
}

export interface GeneratedWrapArtifacts {
  configPath: string;
  leafCertPath: string;
  keyringPath: string;
  delegationPath: string | null;
  systemdUnitPath: string;
  sysusersConfPath: string;
  tmpfilesConfPath: string;
  webServerGroup: string | null;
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
  sysusersConf: string;
  tmpfilesConf: string;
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
  webServerGroup?: string | null;
  logDir?: string;
}): string {
  const user = options.serviceUser ?? DEFAULT_SERVICE_USER;
  const group = options.serviceGroup ?? user;
  const logDir = options.logDir ?? PORT_SHIELD_LOG_DIR;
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
  const rwList = [options.stateDir, logDir];
  if (options.socketPath) rwList.push(path.dirname(options.socketPath));
  const rwPaths = Array.from(new Set(rwList)).join(" ");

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
    "InaccessiblePaths=-/etc/letsencrypt/live -/etc/letsencrypt/archive -/etc/pki/tls/private -/etc/ssl/private -" + path.join(path.resolve(options.stateDir), "certs") + " -" + path.join(path.resolve(options.stateDir), "account") + " -" + path.join(path.resolve(options.stateDir), "tls"),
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
    '    RequestHeader set X-Real-IP "expr=%{REMOTE_ADDR}"',
    '    RequestHeader set X-Forwarded-For "expr=%{REMOTE_ADDR}"',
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
    "        header_up X-Real-IP {remote_host}",
    "        header_up X-Forwarded-For {remote_host}",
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

  const kemSuite: KemSuite = options.kemSuite ?? readExistingKeyringSuite(options.stateDir) ?? "ML-KEM-768";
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

  // Explicit null means "do not chgrp the socket"; only auto-detect when undefined.
  const socketGroupForConfig: string | null =
    options.webServerGroup !== undefined ? options.webServerGroup : detectWebServerGroup(options.rootDir ?? "/");

  // Strictly zero-parent-key runtime config: NEVER writes keyPath
  const config: WrapperConfig = {
    certPath: path.resolve(leafCertPath),
    ...(delegationPath ? { delegationPath: path.resolve(delegationPath) } : {}),
    domain,
    upstreamUrl: options.upstreamUrl,
    listenHost,
    listenPort,
    ...(options.socketPath ? { socketPath: options.socketPath } : {}),
    ...(options.socketPath && socketGroupForConfig
      ? { socketGroup: socketGroupForConfig }
      : {}),
    ...(normFirewall ? { endpointFirewall: normFirewall } : {}),
    stateDir: path.resolve(options.stateDir),
    kemSuite,
    defaultAead,
    tlsMode: false,
  };

  const configPath = path.join(options.stateDir, "wrapper.json");
  fs.writeFileSync(configPath, JSON.stringify(config, null, 2) + "\n", { mode: 0o600 });

  const webServerGroup =
    options.webServerGroup !== undefined ? options.webServerGroup : detectWebServerGroup(options.rootDir ?? "/");
  const serviceUser = options.serviceUser ?? DEFAULT_SERVICE_USER;
  const systemdUnit = renderSystemdUnit({
    configPath: path.resolve(configPath),
    stateDir: path.resolve(options.stateDir),
    socketPath: options.socketPath,
    serviceUser,
    webServerGroup,
    logDir: options.logDir,
  });
  const systemdUnitPath = path.join(options.stateDir, "elysiumx2-pqc-wrapper.service");
  fs.writeFileSync(systemdUnitPath, systemdUnit, { mode: 0o644 });

  const sysusersConf = renderSysusersConf(serviceUser, serviceUser);
  const sysusersConfPath = path.join(options.stateDir, "elysiumx2-pqc.sysusers.conf");
  fs.writeFileSync(sysusersConfPath, sysusersConf, { mode: 0o644 });

  const tmpfilesConf = renderTmpfilesConf({
    stateDir: path.resolve(options.stateDir),
    logDir: options.logDir,
    serviceUser,
    serviceGroup: serviceUser,
  });
  const tmpfilesConfPath = path.join(options.stateDir, "elysiumx2-pqc.tmpfiles.conf");
  fs.writeFileSync(tmpfilesConfPath, tmpfilesConf, { mode: 0o644 });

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
    sysusersConfPath,
    tmpfilesConfPath,
    webServerGroup,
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
    sysusersConf,
    tmpfilesConf,
    nginxSnippet,
    apacheSnippet,
    caddySnippet,
  };
}
