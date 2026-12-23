import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { pkTlsSha3Hex, spkiFromCertificate } from "../src/bytes.js";
import { detectEnvironment } from "../src/detect.js";

const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

function generateSelfSignedCert(certPath: string, keyPath: string, cn: string, san: string): void {
  fs.mkdirSync(path.dirname(certPath), { recursive: true });
  fs.mkdirSync(path.dirname(keyPath), { recursive: true });
  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-keyout",
      keyPath,
      "-out",
      certPath,
      "-days",
      "30",
      "-nodes",
      "-subj",
      "/CN=" + cn,
      "-addext",
      "subjectAltName=" + san,
    ],
    { stdio: "pipe" },
  );
}

afterEach(() => {
  while (tmpDirs.length) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Linux OS, web server, and X.509 certificate auto-detection", () => {
  it("detects Ubuntu 24.04 + Nginx + Let's Encrypt & custom cert roots non-destructively", () => {
    const rootDir = makeTempDir("elysium-ubuntu-");
    fs.mkdirSync(path.join(rootDir, "etc/nginx/sites-enabled"), { recursive: true });
    fs.mkdirSync(path.join(rootDir, "etc/systemd/system"), { recursive: true });
    fs.mkdirSync(path.join(rootDir, "usr/sbin"), { recursive: true });

    fs.writeFileSync(
      path.join(rootDir, "etc/os-release"),
      [
        'PRETTY_NAME="Ubuntu 24.04.1 LTS"',
        'NAME="Ubuntu"',
        'VERSION_ID="24.04"',
        "ID=ubuntu",
        "ID_LIKE=debian",
      ].join("\n") + "\n",
    );
    fs.writeFileSync(path.join(rootDir, "usr/sbin/nginx"), "#!/bin/sh\n");
    fs.writeFileSync(path.join(rootDir, "etc/systemd/system/nginx.service"), "[Unit]\n");

    const leCert = path.join(rootDir, "etc/letsencrypt/live/example.com/fullchain.pem");
    const leKey = path.join(rootDir, "etc/letsencrypt/live/example.com/privkey.pem");
    generateSelfSignedCert(leCert, leKey, "example.com", "DNS:example.com,DNS:www.example.com");

    const extraCert = path.join(rootDir, "etc/nginx/ssl/internal.crt");
    const extraKey = path.join(rootDir, "etc/nginx/ssl/internal.key");
    generateSelfSignedCert(extraCert, extraKey, "internal.example.com", "DNS:internal.example.com");

    const nginxConf = [
      "server {",
      "    listen 443 ssl;",
      "    server_name example.com www.example.com;",
      "    ssl_certificate /etc/letsencrypt/live/example.com/fullchain.pem;",
      "    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;",
      "}",
    ].join("\n");
    const nginxConfPath = path.join(rootDir, "etc/nginx/sites-enabled/example.com.conf");
    fs.writeFileSync(nginxConfPath, nginxConf);

    const certBefore = fs.readFileSync(leCert, "utf8");
    const report = detectEnvironment({ root: rootDir });

    expect(report.os.id).toBe("ubuntu");
    expect(report.os.family).toBe("debian");
    expect(report.os.packageManager).toBe("apt");
    expect(report.os.serviceManager).toBe("systemd");

    const nginx = report.webServers.find((w) => w.kind === "nginx");
    expect(nginx).toBeDefined();
    expect(nginx!.binaryFound).toBe(true);
    expect(nginx!.systemdUnitFound).toBe(true);
    expect(nginx!.directives).toHaveLength(1);
    expect(nginx!.directives[0].certPath).toBe("/etc/letsencrypt/live/example.com/fullchain.pem");

    expect(report.certificates.length).toBe(2);
    const detectedLe = report.certificates.find(
      (c) => c.certPath === "/etc/letsencrypt/live/example.com/fullchain.pem",
    );
    expect(detectedLe).toBeDefined();
    expect(detectedLe!.keyPath).toBe("/etc/letsencrypt/live/example.com/privkey.pem");
    expect(detectedLe!.servers).toContain("nginx");
    expect(detectedLe!.subjectAltNames).toContain("DNS:example.com");
    expect(detectedLe!.pkTlsSha3_256).toBe(pkTlsSha3Hex(spkiFromCertificate(certBefore)));
    expect(detectedLe!.isExpired).toBe(false);

    const detectedInternal = report.certificates.find((c) => c.certPath === "/etc/nginx/ssl/internal.crt");
    expect(detectedInternal).toBeDefined();
    expect(detectedInternal!.keyPath).toBe("/etc/nginx/ssl/internal.key");

    // Non-destructive verification: original cert and config are completely untouched
    expect(fs.readFileSync(leCert, "utf8")).toBe(certBefore);
    expect(fs.readFileSync(nginxConfPath, "utf8")).toBe(nginxConf);
  });

  it("detects Red Hat Enterprise Linux (RHEL 9) + httpd + /etc/pki/tls/certs", () => {
    const rootDir = makeTempDir("elysium-rhel-");
    fs.mkdirSync(path.join(rootDir, "etc/httpd/conf.d"), { recursive: true });
    fs.mkdirSync(path.join(rootDir, "usr/bin"), { recursive: true });
    fs.mkdirSync(path.join(rootDir, "usr/sbin"), { recursive: true });
    fs.mkdirSync(path.join(rootDir, "usr/lib/systemd/system"), { recursive: true });

    fs.writeFileSync(
      path.join(rootDir, "etc/os-release"),
      [
        'NAME="Red Hat Enterprise Linux"',
        'VERSION="9.4 (Plow)"',
        'ID="rhel"',
        'ID_LIKE="fedora"',
        'VERSION_ID="9.4"',
        'PRETTY_NAME="Red Hat Enterprise Linux 9.4 (Plow)"',
      ].join("\n") + "\n",
    );
    fs.writeFileSync(path.join(rootDir, "usr/bin/dnf"), "#!/bin/sh\n");
    fs.writeFileSync(path.join(rootDir, "usr/sbin/httpd"), "#!/bin/sh\n");
    fs.writeFileSync(path.join(rootDir, "usr/lib/systemd/system/httpd.service"), "[Unit]\n");

    const rhelCert = path.join(rootDir, "etc/pki/tls/certs/portal.example.org.crt");
    const rhelKey = path.join(rootDir, "etc/pki/tls/private/portal.example.org.key");
    generateSelfSignedCert(rhelCert, rhelKey, "portal.example.org", "DNS:portal.example.org");

    fs.writeFileSync(
      path.join(rootDir, "etc/httpd/conf.d/ssl.conf"),
      [
        "<VirtualHost *:443>",
        "    ServerName portal.example.org",
        "    SSLCertificateFile /etc/pki/tls/certs/portal.example.org.crt",
        "    SSLCertificateKeyFile /etc/pki/tls/private/portal.example.org.key",
        "</VirtualHost>",
      ].join("\n"),
    );

    const report = detectEnvironment({ root: rootDir });
    expect(report.os.id).toBe("rhel");
    expect(report.os.family).toBe("rhel");
    expect(report.os.packageManager).toBe("dnf");
    expect(report.os.serviceManager).toBe("systemd");

    const httpd = report.webServers.find((w) => w.kind === "httpd");
    expect(httpd).toBeDefined();
    expect(httpd!.directives).toHaveLength(1);

    const detected = report.certificates.find(
      (c) => c.certPath === "/etc/pki/tls/certs/portal.example.org.crt",
    );
    expect(detected).toBeDefined();
    expect(detected!.keyPath).toBe("/etc/pki/tls/private/portal.example.org.key");
    expect(detected!.servers).toContain("httpd");
    expect(detected!.pkTlsSha3_256).toHaveLength(64);
  });

  it("detects Caddy and HAProxy TLS directives", () => {
    const rootDir = makeTempDir("elysium-proxy-");
    fs.mkdirSync(path.join(rootDir, "etc/caddy"), { recursive: true });
    fs.mkdirSync(path.join(rootDir, "etc/haproxy"), { recursive: true });
    fs.writeFileSync(path.join(rootDir, "etc/os-release"), 'ID=rocky\nID_LIKE="rhel centos fedora"\n');

    const caddyCert = path.join(rootDir, "etc/caddy/site.crt");
    const caddyKey = path.join(rootDir, "etc/caddy/site.key");
    generateSelfSignedCert(caddyCert, caddyKey, "caddy.local", "DNS:caddy.local");

    fs.writeFileSync(
      path.join(rootDir, "etc/caddy/Caddyfile"),
      "caddy.local {\n  tls /etc/caddy/site.crt /etc/caddy/site.key\n}\n",
    );

    const haPem = path.join(rootDir, "etc/haproxy/combined.pem");
    fs.writeFileSync(haPem, fs.readFileSync(caddyCert, "utf8") + "\n" + fs.readFileSync(caddyKey, "utf8"));
    fs.writeFileSync(
      path.join(rootDir, "etc/haproxy/haproxy.cfg"),
      "frontend https_in\n  bind *:443 ssl crt /etc/haproxy/combined.pem\n",
    );

    const report = detectEnvironment({ root: rootDir });
    expect(report.os.family).toBe("rhel");
    expect(report.webServers.map((w) => w.kind).sort()).toEqual(["caddy", "haproxy"]);
    expect(report.certificates.some((c) => c.servers.includes("caddy"))).toBe(true);
    expect(report.certificates.some((c) => c.servers.includes("haproxy"))).toBe(true);
  });
});
