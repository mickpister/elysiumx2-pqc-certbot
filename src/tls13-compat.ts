/**
 * Dual-layer TLS 1.3 reverse-compatibility snippets for Nginx / Apache / Caddy.
 *
 * Transport layer (Chrome, Safari, Firefox, Edge AND ElysiumX²):
 *   - TLS 1.3 only, hybrid post-quantum key exchange X25519MLKEM768 (NIST FIPS 203 / RFC 10024)
 *   - Standard WebPKI ECDSA P-384 leaf certificate (trusted everywhere; ahead of Chrome's
 *     March 15, 2027 deprecation of ECDSA P-256 CA chains)
 * ElysiumX² PQC layer rides alongside via /.well-known/elysiumx2-pqc and /.well-known/elysiumx2-anchor,
 * proxied to the Unix-socket-only responder. Ordinary browsers ignore it and load the site normally.
 */
import { execFileSync } from "node:child_process";

export const PQ_TLS_GROUP = "X25519MLKEM768";
export const WEBPKI_LEAF_CURVE = "secp384r1";
export const ANCHOR_PATH = "/.well-known/elysiumx2-anchor";
export const PQC_PATH_PREFIX = "/.well-known/elysiumx2-pqc";

function unixUpstream(socketPath: string): string {
  return "http://unix:" + socketPath + ":";
}

export function renderTls13NginxSnippet(socketPath = "/run/elysiumx2-pqc/wrapper.sock"): string {
  return [
    "# ElysiumX2 dual-layer TLS 1.3 reverse-compatibility include for Nginx (requires OpenSSL >= 3.5)",
    "# Place inside your HTTPS server {} block. Keep your existing certificate directives, but use an ECDSA P-384 certificate.",
    "ssl_protocols TLSv1.3;",
    "ssl_ecdh_curve " + PQ_TLS_GROUP + ":X25519:secp384r1;",
    "",
    "location ^~ " + PQC_PATH_PREFIX + " {",
    "    proxy_pass " + unixUpstream(socketPath) + ";",
    "    proxy_http_version 1.1;",
    "    proxy_set_header Host $host;",
    "    proxy_set_header X-Real-IP $remote_addr;",
    "    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;",
    "    proxy_set_header X-Forwarded-Host $host;",
    "    proxy_set_header X-Forwarded-Port $server_port;",
    "    proxy_set_header X-Forwarded-Proto $scheme;",
    "    proxy_buffering off;",
    "}",
    "",
    "location = " + ANCHOR_PATH + " {",
    "    proxy_pass " + unixUpstream(socketPath) + ";",
    "    proxy_http_version 1.1;",
    "    proxy_set_header Host $host;",
    "    proxy_buffering off;",
    "}",
    "",
  ].join("\n");
}

export function renderTls13ApacheSnippet(socketPath = "/run/elysiumx2-pqc/wrapper.sock"): string {
  const up = "unix:" + socketPath + "|http://localhost";
  return [
    "# ElysiumX2 dual-layer TLS 1.3 reverse-compatibility include for Apache httpd (requires OpenSSL >= 3.5)",
    "# Place inside your <VirtualHost *:443> block and use an ECDSA P-384 certificate.",
    "SSLProtocol -all +TLSv1.3",
    "SSLOpenSSLConfCmd Curves " + PQ_TLS_GROUP + ":X25519:secp384r1",
    "",
    "<IfModule mod_proxy.c>",
    "    ProxyPreserveHost On",
    "    ProxyPass " + PQC_PATH_PREFIX + " " + up + PQC_PATH_PREFIX,
    "    ProxyPassReverse " + PQC_PATH_PREFIX + " " + up + PQC_PATH_PREFIX,
    "    ProxyPass " + ANCHOR_PATH + " " + up + ANCHOR_PATH,
    "    ProxyPassReverse " + ANCHOR_PATH + " " + up + ANCHOR_PATH,
    "</IfModule>",
    "",
  ].join("\n");
}

export function renderTls13CaddySnippet(socketPath = "/run/elysiumx2-pqc/wrapper.sock"): string {
  return [
    "# ElysiumX2 dual-layer TLS 1.3 reverse-compatibility snippet for Caddy (Go crypto/tls offers X25519MLKEM768 by default)",
    "{",
    "    servers {",
    "        protocols h1 h2",
    "    }",
    "}",
    "",
    "example.com {",
    "    tls {",
    "        protocols tls1.3 tls1.3",
    "        curves " + PQ_TLS_GROUP.toLowerCase().replace("x25519mlkem768", "x25519mlkem768") + " x25519 secp384r1",
    "    }",
    "    handle " + PQC_PATH_PREFIX + "* {",
    "        reverse_proxy unix" + socketPath,
    "    }",
    "    handle " + ANCHOR_PATH + " {",
    "        reverse_proxy unix" + socketPath,
    "    }",
    "}",
    "",
  ].join("\n");
}

/** Generate a standard WebPKI ECDSA P-384 key + CSR command set (for any public CA issuance flow). */
export function ecdsaP384CsrCommands(domain: string): string[] {
  return [
    "openssl ecparam -name secp384r1 -genkey -noout -out " + domain + ".p384.key",
    'openssl req -new -key ' + domain + ".p384.key -out " + domain + '.p384.csr -subj "/CN=' + domain + '" -addext "subjectAltName=DNS:' + domain + ",DNS:*." + domain + '"',
  ];
}

export interface Tls13CompatReport {
  opensslVersion: string | null;
  opensslSupportsX25519MlKem768: boolean;
  certificateCurve: string | null;
  certificateIsEcdsaP384: boolean;
  liveNegotiatedGroup: string | null;
  liveTlsProtocol: string | null;
  ok: boolean;
  notes: string[];
}

/** Verification helper: checks local OpenSSL support, certificate curve, and optionally a live endpoint's negotiated group. */
export function verifyTls13Compat(options: { certPath?: string; connect?: string; servername?: string } = {}): Tls13CompatReport {
  const notes: string[] = [];
  let opensslVersion: string | null = null;
  let supports = false;
  try {
    opensslVersion = execFileSync("openssl", ["version"], { encoding: "utf8" }).trim();
    const groups = execFileSync("openssl", ["list", "-tls-groups"], { encoding: "utf8" });
    supports = groups.includes(PQ_TLS_GROUP);
  } catch {
    notes.push("openssl not available");
  }
  if (!supports) notes.push("Local OpenSSL does not list " + PQ_TLS_GROUP + " (OpenSSL >= 3.5 required for Nginx/Apache)");
  let curve: string | null = null;
  if (options.certPath) {
    try {
      const text = execFileSync("openssl", ["x509", "-in", options.certPath, "-noout", "-text"], { encoding: "utf8" });
      const m = text.match(/(?:ASN1 OID|NIST CURVE):\s*(\S+)/) || text.match(/Public Key Algorithm:\s*(\S+)/);
      curve = m ? m[1] : null;
      if (!/Public Key Algorithm:\s*id-ecPublicKey/.test(text)) curve = curve ?? "non-EC";
    } catch (err) {
      notes.push("Could not read certificate: " + (err instanceof Error ? err.message : String(err)));
    }
  }
  const isP384 = curve === "secp384r1" || curve === "P-384";
  if (options.certPath && !isP384) notes.push("Leaf certificate is not ECDSA P-384 (found " + String(curve) + ")");
  let group: string | null = null;
  let proto: string | null = null;
  if (options.connect) {
    try {
      const out = execFileSync(
        "openssl",
        ["s_client", "-connect", options.connect, "-servername", options.servername ?? options.connect.split(":")[0], "-tls1_3", "-groups", PQ_TLS_GROUP],
        { encoding: "utf8", input: "", timeout: 10_000, stdio: ["pipe", "pipe", "pipe"] },
      );
      group = out.match(/Negotiated TLS1\.3 group:\s*(\S+)/)?.[1] ?? null;
      proto = out.match(/Protocol:\s*(\S+)/)?.[1] ?? out.match(/New,\s*(TLSv1\.3)/)?.[1] ?? null;
    } catch (err) {
      notes.push("Live TLS probe failed: " + (err instanceof Error ? err.message : String(err)));
    }
    if (group !== PQ_TLS_GROUP) notes.push("Live endpoint did not negotiate " + PQ_TLS_GROUP + " (got " + String(group) + ")");
  }
  const ok = supports && (!options.certPath || isP384) && (!options.connect || group === PQ_TLS_GROUP);
  return {
    opensslVersion,
    opensslSupportsX25519MlKem768: supports,
    certificateCurve: curve,
    certificateIsEcdsaP384: isP384,
    liveNegotiatedGroup: group,
    liveTlsProtocol: proto,
    ok,
    notes,
  };
}
