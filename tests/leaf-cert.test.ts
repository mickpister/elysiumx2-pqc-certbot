import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import {
  detectExistingLeafCerts,
  detectLinuxDistro,
  generateStandaloneP384LeafCert,
  planFreePublicP384Issuance,
  issueFreePublicP384Cert,
} from "../src/leaf-cert.js";
import { pkTlsSha3Hex, spkiFromCertificate } from "../src/bytes.js";
import { startWizardDaemon } from "../src/wizard.js";
import { renderWizardHtml } from "../src/wizard-ui.js";
import { HELP_TOPICS, renderCliHelp, renderGuiHelpDrawer } from "../src/help.js";

const tempDirs: string[] = [];
function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length) fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
});

const OS_RELEASES: Record<string, string> = {
  ubuntu: 'PRETTY_NAME="Ubuntu 24.04.3 LTS"\nNAME="Ubuntu"\nVERSION_ID="24.04"\nID=ubuntu\nID_LIKE=debian\n',
  debian: 'PRETTY_NAME="Debian GNU/Linux 13 (trixie)"\nNAME="Debian GNU/Linux"\nVERSION_ID="13"\nID=debian\n',
  rhel: 'NAME="Red Hat Enterprise Linux"\nVERSION_ID="9.5"\nID="rhel"\nID_LIKE="fedora"\nPRETTY_NAME="Red Hat Enterprise Linux 9.5 (Plow)"\n',
  fedora: 'NAME="Fedora Linux"\nVERSION_ID="42"\nID=fedora\nPRETTY_NAME="Fedora Linux 42 (Workstation Edition)"\n',
  rocky: 'NAME="Rocky Linux"\nVERSION_ID="9.5"\nID="rocky"\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="Rocky Linux 9.5 (Blue Onyx)"\n',
  alma: 'NAME="AlmaLinux"\nVERSION_ID="9.5"\nID="almalinux"\nID_LIKE="rhel centos fedora"\nPRETTY_NAME="AlmaLinux 9.5 (Sage Margay)"\n',
  suse: 'NAME="openSUSE Leap"\nVERSION_ID="15.6"\nID="opensuse-leap"\nID_LIKE="suse opensuse"\nPRETTY_NAME="openSUSE Leap 15.6"\n',
  arch: 'NAME="Arch Linux"\nPRETTY_NAME="Arch Linux"\nID=arch\nBUILD_ID=rolling\n',
  alpine: 'NAME="Alpine Linux"\nID=alpine\nVERSION_ID=3.21.0\nPRETTY_NAME="Alpine Linux v3.21"\nHOME_URL="https://alpinelinux.org/"\n',
};

describe("detectLinuxDistro (/etc/os-release parsing)", () => {
  it("classifies Ubuntu and Debian as debian-ubuntu / apt", () => {
    for (const k of ["ubuntu", "debian"]) {
      const d = detectLinuxDistro(OS_RELEASES[k]);
      expect(d.family).toBe("debian-ubuntu");
      expect(d.packageManager).toBe("apt");
      expect(d.tlsCertDirs).toContain("/etc/ssl/certs");
      expect(d.tlsCertDirs).toContain("/etc/ssl/private");
    }
    expect(detectLinuxDistro(OS_RELEASES.ubuntu).prettyName).toBe("Ubuntu 24.04.3 LTS");
  });

  it("classifies RHEL, Fedora, Rocky and AlmaLinux as rhel-fedora with /etc/pki/tls paths", () => {
    for (const k of ["rhel", "fedora", "rocky", "alma"]) {
      const d = detectLinuxDistro(OS_RELEASES[k]);
      expect(d.family).toBe("rhel-fedora");
      expect(["dnf", "yum"]).toContain(d.packageManager);
      expect(d.tlsCertDirs).toContain("/etc/pki/tls/certs");
      expect(d.tlsCertDirs).toContain("/etc/pki/tls/private");
    }
  });

  it("classifies SUSE, Arch and Alpine", () => {
    expect(detectLinuxDistro(OS_RELEASES.suse)).toMatchObject({ family: "suse", packageManager: "zypper" });
    expect(detectLinuxDistro(OS_RELEASES.arch)).toMatchObject({ family: "arch", packageManager: "pacman" });
    expect(detectLinuxDistro(OS_RELEASES.alpine)).toMatchObject({ family: "alpine", packageManager: "apk" });
  });

  it("falls back to other for unknown distros and always lists common paths", () => {
    const d = detectLinuxDistro('ID=gentoo\nPRETTY_NAME="Gentoo"\n');
    expect(d.family).toBe("other");
    for (const p of [
      "/etc/letsencrypt/live",
      "/etc/nginx/ssl",
      "/etc/apache2/ssl",
      "/etc/httpd/ssl",
      "/var/lib/caddy/.local/share/caddy/certificates",
      "/etc/elysiumx2-pqc/tls",
    ]) {
      expect(d.tlsCertDirs).toContain(p);
    }
    expect(d.webServerConfigDirs).toContain("/etc/nginx");
  });

  it("reads the live host when no content is given", () => {
    const d = detectLinuxDistro();
    expect(typeof d.id).toBe("string");
    expect(d.tlsCertDirs.length).toBeGreaterThan(3);
  });
});

function write(root: string, logicalPath: string, content: string | Buffer): string {
  const full = path.join(root, logicalPath.replace(/^\/+/, ""));
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
  return full;
}

describe("detectExistingLeafCerts (cross-distro scanning)", () => {
  it("returns found: false on an empty root", () => {
    const root = makeTempDir("leaf-empty-");
    write(root, "/etc/os-release", OS_RELEASES.rocky);
    const r = detectExistingLeafCerts("example.com", { root });
    expect(r.found).toBe(false);
    expect(r.certs).toEqual([]);
    expect(r.distro.family).toBe("rhel-fedora");
  });

  it("finds a Let's Encrypt style certificate with its private key", () => {
    const root = makeTempDir("leaf-le-");
    write(root, "/etc/os-release", OS_RELEASES.ubuntu);
    const gen = generateStandaloneP384LeafCert({ domain: "example.com", outDir: path.join(root, "etc/letsencrypt/live/example.com") });
    expect(fs.existsSync(gen.certPath)).toBe(true);
    const r = detectExistingLeafCerts("example.com", { root });
    expect(r.found).toBe(true);
    expect(r.certs[0].certPath).toBe("/etc/letsencrypt/live/example.com/fullchain.pem");
    expect(r.certs[0].keyPath).toBe("/etc/letsencrypt/live/example.com/privkey.pem");
    expect(r.certs[0].source).toBe("letsencrypt");
    expect(r.certs[0].subject).toContain("example.com");
    expect(r.certs[0].expiresAt).toBeTruthy();
  });

  it("finds RHEL /etc/pki/tls certificates and pairs /etc/pki/tls/private keys", () => {
    const root = makeTempDir("leaf-rhel-");
    write(root, "/etc/os-release", OS_RELEASES.rhel);
    const tmp = makeTempDir("leaf-rhel-src-");
    const gen = generateStandaloneP384LeafCert({ domain: "rhel.example.org", outDir: tmp });
    write(root, "/etc/pki/tls/certs/rhel.example.org.crt", fs.readFileSync(gen.certPath));
    write(root, "/etc/pki/tls/private/rhel.example.org.key", fs.readFileSync(gen.keyPath));
    const r = detectExistingLeafCerts("rhel.example.org", { root });
    expect(r.found).toBe(true);
    expect(r.certs[0].certPath).toBe("/etc/pki/tls/certs/rhel.example.org.crt");
    expect(r.certs[0].keyPath).toBe("/etc/pki/tls/private/rhel.example.org.key");
    expect(detectExistingLeafCerts("other.example.org", { root }).found).toBe(false);
  });

  it("finds Debian /etc/ssl certificates, Caddy storage and ElysiumX2 bootstrap output", () => {
    const root = makeTempDir("leaf-deb-");
    write(root, "/etc/os-release", OS_RELEASES.debian);
    const tmp = makeTempDir("leaf-deb-src-");
    const a = generateStandaloneP384LeafCert({ domain: "deb.example.net", outDir: tmp });
    write(root, "/etc/ssl/certs/deb.example.net.pem", fs.readFileSync(a.certPath));
    write(root, "/etc/ssl/private/deb.example.net.key", fs.readFileSync(a.keyPath));
    const r = detectExistingLeafCerts("deb.example.net", { root });
    expect(r.found).toBe(true);
    expect(r.certs[0].keyPath).toBe("/etc/ssl/private/deb.example.net.key");

    const b = generateStandaloneP384LeafCert({ domain: "caddy.example.net", outDir: tmp + "/b" });
    write(
      root,
      "/var/lib/caddy/.local/share/caddy/certificates/letsencrypt/caddy.example.net/caddy.example.net.crt",
      fs.readFileSync(b.certPath),
    );
    const rc = detectExistingLeafCerts("caddy.example.net", { root });
    expect(rc.found).toBe(true);
    expect(rc.certs[0].source).toBe("caddy");

    const c = generateStandaloneP384LeafCert({ domain: "boot.example.net", outDir: path.join(root, "etc/elysiumx2-pqc/tls/boot.example.net") });
    expect(c.certPath).toBeTruthy();
    const rb = detectExistingLeafCerts("boot.example.net", { root });
    expect(rb.found).toBe(true);
    expect(rb.certs[0].source).toBe("elysiumx2-bootstrap");
  });

  it("parses Nginx ssl_certificate and Apache SSLCertificateFile directives", () => {
    const root = makeTempDir("leaf-cfg-");
    write(root, "/etc/os-release", OS_RELEASES.alpine);
    const tmp = makeTempDir("leaf-cfg-src-");
    const n = generateStandaloneP384LeafCert({ domain: "nginx.example.com", outDir: tmp });
    write(root, "/srv/nginx/nginx.example.com.pem", fs.readFileSync(n.certPath));
    write(root, "/srv/nginx/nginx.example.com.key", fs.readFileSync(n.keyPath));
    write(
      root,
      "/etc/nginx/sites-enabled/site.conf",
      "server {\n  listen 443 ssl;\n  server_name nginx.example.com;\n  ssl_certificate /srv/nginx/nginx.example.com.pem;\n  ssl_certificate_key /srv/nginx/nginx.example.com.key;\n}\n",
    );
    const rn = detectExistingLeafCerts("nginx.example.com", { root });
    expect(rn.found).toBe(true);
    expect(rn.certs[0].certPath).toBe("/srv/nginx/nginx.example.com.pem");
    expect(rn.certs[0].keyPath).toBe("/srv/nginx/nginx.example.com.key");
    expect(rn.certs[0].source).toContain("nginx-config:");
    expect(rn.parsedConfigs).toContain("/etc/nginx/sites-enabled/site.conf");

    const a = generateStandaloneP384LeafCert({ domain: "apache.example.com", outDir: tmp + "/a" });
    write(root, "/srv/apache/apache.example.com.crt", fs.readFileSync(a.certPath));
    write(
      root,
      "/etc/httpd/conf.d/ssl.conf",
      "<VirtualHost *:443>\n  ServerName apache.example.com\n  SSLCertificateFile /srv/apache/apache.example.com.crt\n</VirtualHost>\n",
    );
    const ra = detectExistingLeafCerts("apache.example.com", { root });
    expect(ra.found).toBe(true);
    expect(ra.certs[0].source).toContain("apache-config:");
  });

  it("matches wildcard SANs and ignores certificates for other domains", () => {
    const root = makeTempDir("leaf-wild-");
    const gen = generateStandaloneP384LeafCert({ domain: "example.com", allowedHosts: ["*.example.com"], outDir: path.join(root, "etc/nginx/ssl") });
    expect(gen.sans).toContain("DNS:*.example.com");
    expect(detectExistingLeafCerts("shop.example.com", { root }).found).toBe(true);
    expect(detectExistingLeafCerts("example.org", { root }).found).toBe(false);
  });
});

describe("generateStandaloneP384LeafCert", () => {
  it("creates a real ECDSA P-384 + SHA-384 leaf with SANs and a 0600 private key", () => {
    const out = makeTempDir("leaf-gen-");
    const g = generateStandaloneP384LeafCert({
      domain: "example.com",
      allowedHosts: ["www.example.com"],
      boundIpv4: ["203.0.113.10", "10.0.0.0/24"],
      boundIpv6: ["2001:db8::10"],
      outDir: out,
    });
    expect(g.algorithm).toBe("ECDSA-P384");
    expect(g.selfSigned).toBe(true);
    expect(g.validDays).toBe(365);
    const text = execFileSync("openssl", ["x509", "-in", g.certPath, "-noout", "-text"], { encoding: "utf8" });
    expect(text).toMatch(/Signature Algorithm: ecdsa-with-SHA384/);
    expect(text).toMatch(/ASN1 OID: secp384r1/);
    expect(text).toMatch(/NIST CURVE: P-384/);
    expect(text).toContain("DNS:example.com");
    expect(text).toContain("DNS:www.example.com");
    expect(text).toContain("IP Address:203.0.113.10");
    expect(text).toMatch(/IP Address:2001:DB8:0:0:0:0:0:10/);
    expect(text).not.toContain("10.0.0.0/24");
    expect(text).toMatch(/CA:FALSE/);
    expect(text).toMatch(/Digital Signature/);
    expect(text).toMatch(/TLS Web Server Authentication/);
    expect((fs.statSync(g.keyPath).mode & 0o777).toString(8)).toBe("600");
    expect(execFileSync("openssl", ["pkey", "-in", g.keyPath, "-noout", "-text"], { encoding: "utf8" })).toMatch(/secp384r1|P-384/);
    expect(g.pkTlsSha3Hex).toMatch(/^[0-9a-f]{64}$/);
    expect(g.pkTlsSha3Hex).toBe(pkTlsSha3Hex(spkiFromCertificate(fs.readFileSync(g.certPath, "utf8"))));
    expect(execFileSync("openssl", ["verify", "-CAfile", g.certPath, g.certPath], { encoding: "utf8" })).toContain("OK");
  });

  it("caps validity at 730 days and defaults to 365", () => {
    const out = makeTempDir("leaf-days-");
    expect(generateStandaloneP384LeafCert({ domain: "a.example", outDir: out, validDays: 5000 }).validDays).toBe(730);
    expect(generateStandaloneP384LeafCert({ domain: "a.example", outDir: out }).validDays).toBe(365);
    expect(generateStandaloneP384LeafCert({ domain: "a.example", outDir: out, validDays: 90 }).validDays).toBe(90);
  });
});

describe("planFreePublicP384Issuance", () => {
  it("builds the non-destructive built-in native ECDSA P-384 issuance plan (no external client)", () => {
    const plan = planFreePublicP384Issuance({
      domain: "example.com",
      allowedHosts: ["www.example.com"],
      email: "admin@example.com",
      distro: detectLinuxDistro(OS_RELEASES.ubuntu),
      installedClients: [],
      root: fs.mkdtempSync(path.join(os.tmpdir(), "plan-root-")),
    });
    expect(plan.client).toBe("native");
    expect(plan.commandLine).toContain("elysiumx2-pqc-certbot issue-public --domain example.com --key-type ecdsa --elliptic-curve secp384r1");
    expect(plan.commandLine).toContain("--san www.example.com");
    expect(plan.commandLine).toContain("--standalone");
    expect(plan.commandLine).toContain("--agree-tos");
    expect(plan.expectedCertPath).toBe("/etc/elysiumx2-pqc/certs/example.com/fullchain.pem");
    expect(plan.installCommand).toBeNull();
    expect(plan.notes.join(" ")).toContain("native free public-CA issuance");
    expect(plan.fallback.mode).toBe("self-signed");
    expect(plan.fallback.reason).toContain("offline / localhost / LAN-only");
  });

  it("never asks to install an external client on any distro", () => {
    for (const k of ["ubuntu", "debian", "rocky", "fedora", "suse", "arch", "alpine"]) {
      const plan = planFreePublicP384Issuance({ domain: "example.com", distro: detectLinuxDistro(OS_RELEASES[k]), installedClients: [], root: fs.mkdtempSync(path.join(os.tmpdir(), "plan-root-")) });
      expect(plan.client).toBe("native");
      expect(plan.installCommand).toBeNull();
      expect(plan.commandLine).not.toContain("apt-get");
    }
  });

  it("supports webroot, standalone override and staging", () => {
    const w = planFreePublicP384Issuance({ domain: "example.com", webroot: "/var/www/html", distro: detectLinuxDistro(OS_RELEASES.debian), installedClients: [] });
    expect(w.challengeMode).toBe("webroot");
    expect(w.commandLine).toContain("--webroot /var/www/html");
    const st = planFreePublicP384Issuance({ domain: "example.com", webroot: "/var/www/html", mode: "standalone", staging: true, distro: detectLinuxDistro(OS_RELEASES.debian), installedClients: [] });
    expect(st.challengeMode).toBe("standalone");
    expect(st.commandLine).toContain("--standalone");
    expect(st.commandLine).toContain("--staging");
  });

  it("offers the standalone fallback when the Terms of Service are not agreed", async () => {
    const r = await issueFreePublicP384Cert({ domain: "example.com", distro: detectLinuxDistro(OS_RELEASES.ubuntu), installedClients: [] });
    expect(r.ok).toBe(false);
    expect(r.fallbackOffered).toBe(true);
    expect(r.error).toContain("Terms of Service");
    expect(r.plan.client).toBe("native");
  });
});

function wizardRequest(
  port: number,
  reqPath: string,
  options: { method?: string; token?: string; body?: unknown } = {},
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const payload = options.body !== undefined ? JSON.stringify(options.body) : undefined;
    const req = https.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method: options.method ?? "GET",
        rejectUnauthorized: false,
        headers: {
          ...(options.token ? { "x-elysiumx2-token": options.token } : {}),
          ...(payload ? { "content-type": "application/json", "content-length": String(Buffer.byteLength(payload)) } : {}),
        },
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (c: Buffer) => chunks.push(c));
        res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

describe("Wizard zero-certificate bootstrap", () => {
  it("renders the 'No Existing TLS Certificate Detected' panel with both one-click paths", () => {
    const html = renderWizardHtml({ mode: "first-run", port: 9598, dnsTimeoutSeconds: 7200, scrubTimeoutSeconds: 450, modifyUploadTimeoutSeconds: 150 });
    expect(html).toContain('id="leafBootstrapPanel"');
    expect(html).toContain("No Existing TLS Certificate Detected");
    expect(html).toContain("Free Publicly Trusted ECDSA P-384 + ElysiumX&sup2; PQC Wrap");
    expect(html).toContain("Standalone Self-Signed ECDSA P-384 + ElysiumX&sup2; PQC Wrap");
    expect(html).toContain("/api/bootstrap-leaf");
    expect(html).toContain("/api/leaf-detect");
    // The wizard client script must be syntactically valid JavaScript.
    for (const m of html.matchAll(/<script>([\s\S]*?)<\/script>/g)) {
      expect(() => new Function(m[1])).not.toThrow();
    }
  });

  it("detects a missing certificate and bootstraps a standalone ECDSA P-384 leaf via POST /api/bootstrap-leaf", async () => {
    const dir = makeTempDir("leaf-wiz-");
    const root = path.join(dir, "root");
    fs.mkdirSync(root, { recursive: true });
    const stateDir = path.join(dir, "state");
    const wizard = await startWizardDaemon({ stateDir, rootDir: root, host: "127.0.0.1", port: 0 });
    try {
      expect(wizard.mode).toBe("first-run");
      const page = await wizardRequest(wizard.port, "/", { token: wizard.token });
      expect(page.status).toBe(200);
      expect(page.body).toContain("No Existing TLS Certificate Detected");

      const det = await wizardRequest(wizard.port, "/api/leaf-detect?domain=zero.example", { token: wizard.token });
      expect(det.status).toBe(200);
      const detJson = JSON.parse(det.body);
      expect(detJson.found).toBe(false);
      expect(detJson.needsBootstrap).toBe(true);
      expect(detJson.publicPlan.commandLine).toContain("secp384r1");

      const bad = await wizardRequest(wizard.port, "/api/bootstrap-leaf", { method: "POST", token: wizard.token, body: { mode: "nope", domain: "zero.example" } });
      expect(bad.status).toBe(400);

      const boot = await wizardRequest(wizard.port, "/api/bootstrap-leaf", {
        method: "POST",
        token: wizard.token,
        body: { mode: "self-signed", domain: "zero.example", allowedHosts: ["zero.example", "www.zero.example"], boundIpv4: ["203.0.113.10"], boundIpv6: [] },
      });
      expect(boot.status).toBe(200);
      const b = JSON.parse(boot.body);
      expect(b.ok).toBe(true);
      expect(b.algorithm).toBe("ECDSA-P384");
      expect(b.selfSigned).toBe(true);
      expect(b.certPath).toBe(path.join(stateDir, "tls", "zero.example", "fullchain.pem"));
      expect(fs.existsSync(b.certPath)).toBe(true);
      expect((fs.statSync(b.keyPath).mode & 0o777).toString(8)).toBe("600");
      const text = execFileSync("openssl", ["x509", "-in", b.certPath, "-noout", "-text"], { encoding: "utf8" });
      expect(text).toContain("NIST CURVE: P-384");
      expect(text).toContain("DNS:www.zero.example");
      expect(text).toContain("IP Address:203.0.113.10");

      const det2 = JSON.parse((await wizardRequest(wizard.port, "/api/leaf-detect?domain=zero.example", { token: wizard.token })).body);
      expect(det2.found).toBe(true);
      expect(det2.bootstrapped.mode).toBe("self-signed");

      const pub = await wizardRequest(wizard.port, "/api/bootstrap-leaf", {
        method: "POST",
        token: wizard.token,
        body: { mode: "public-free", domain: "pub.example", allowedHosts: ["pub.example"], dryRun: true },
      });
      expect(pub.status).toBe(200);
      const pj = JSON.parse(pub.body);
      if (!pj.ok) {
        expect(pj.fallbackOffered).toBe(true);
        expect(pj.plan.commandLine).toContain("--elliptic-curve secp384r1");
      }
    } finally {
      await wizard.scrubAndClose("test cleanup");
    }
  });
});

describe("Help and docs for leaf bootstrap", () => {
  it("documents zero-cert bootstrapping and cross-distro detection", () => {
    const tls = renderCliHelp("tls") + renderCliHelp("leaf-cert");
    expect(tls).toContain("No Existing TLS Certificate Detected");
    expect(renderCliHelp("leaf-cert")).toContain("ECDSA P-384");
    expect(renderGuiHelpDrawer()).toContain("No Existing TLS Certificate Detected");
    expect(HELP_TOPICS).toContain("leaf-cert");
  });

  it("has 0 forbidden terms in source, help, README and every wiki page", () => {
    const forbidden = [
      new RegExp(["a", "cme"].join(""), "i"),
      new RegExp(["sha", "512"].join("-"), "i"),
      new RegExp(["md6", "128"].join("-"), "i"),
      new RegExp(["50", "rounds"].join(" "), "i"),
      new RegExp("\\b" + ["x", "50"].join("") + "\\b", "i"),
    ];
    const root = path.resolve(import.meta.dirname, "..");
    const files: string[] = [];
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else files.push(p);
      }
    };
    walk(path.join(root, "src"));
    walk(path.join(root, "docs"));
    files.push(path.join(root, "README.md"));
    for (const f of files) {
      const text = fs.readFileSync(f, "utf8");
      for (const re of forbidden) if (re.test(text)) throw new Error("Forbidden term " + re + " in " + path.relative(root, f));
    }
    for (const t of [undefined, ...HELP_TOPICS]) for (const re of forbidden) expect(renderCliHelp(t)).not.toMatch(re);
  });
});
