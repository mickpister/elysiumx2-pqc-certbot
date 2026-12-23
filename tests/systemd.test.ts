import { execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { generateWrapArtifacts } from "../src/systemd.js";

const tmpDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length) {
    const dir = tmpDirs.pop()!;
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

describe("Systemd unit, Nginx/Apache snippet, and wrapper config generator", () => {
  it("generates hardened zero-parent-key wrapper artifacts without altering the original certificate", () => {
    const dir = makeTempDir("elysium-systemd-");
    const certPath = path.join(dir, "fullchain.pem");
    const keyPath = path.join(dir, "privkey.pem");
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
        "/CN=wrap.example.com",
      ],
      { stdio: "pipe" },
    );

    const certShaBefore = crypto.createHash("sha256").update(fs.readFileSync(certPath)).digest("hex");
    const stateDir = path.join(dir, "etc-elysiumx2-pqc");

    const artifacts = generateWrapArtifacts({
      certPath,
      keyPath,
      upstreamUrl: "http://127.0.0.1:8080",
      listenHost: "127.0.0.1",
      listenPort: 8443,
      stateDir,
      kemSuite: "ML-KEM-768",
    });

    expect(fs.existsSync(artifacts.configPath)).toBe(true);
    expect(fs.existsSync(artifacts.leafCertPath)).toBe(true);
    expect(fs.existsSync(artifacts.keyringPath)).toBe(true);
    expect(artifacts.delegationPath && fs.existsSync(artifacts.delegationPath)).toBe(true);
    expect(fs.existsSync(artifacts.systemdUnitPath)).toBe(true);
    expect(fs.existsSync(artifacts.nginxSnippetPath)).toBe(true);
    expect(fs.existsSync(artifacts.apacheSnippetPath)).toBe(true);

    // Zero-parent-key guarantees
    expect(artifacts.config.keyPath).toBeUndefined();
    expect(fs.readFileSync(artifacts.configPath, "utf8")).not.toContain("privkey.pem");

    // Hardened unprivileged systemd unit (F8: dedicated static user/group, no DynamicUser or ReadOnlyPaths conflict)
    expect(artifacts.systemdUnit).toContain("User=elysiumx2-pqc");
    expect(artifacts.systemdUnit).toContain("Group=elysiumx2-pqc");
    expect(artifacts.systemdUnit).toContain("StateDirectory=elysiumx2-pqc");
    expect(artifacts.systemdUnit).not.toContain("DynamicUser=yes");
    expect(artifacts.systemdUnit).not.toContain("ReadOnlyPaths=");
    expect(artifacts.systemdUnit).toContain("ProtectSystem=strict");
    expect(artifacts.systemdUnit).toContain(
      "InaccessiblePaths=-/etc/letsencrypt/live -/etc/letsencrypt/archive -/etc/pki/tls/private -/etc/ssl/private",
    );
    expect(artifacts.systemdUnit).toContain("ExecStart=/usr/bin/env elysiumx2-certbot serve --config");

    expect(artifacts.nginxSnippet).toContain("location ^~ /.well-known/elysiumx2-pqc");
    expect(artifacts.nginxSnippet).toContain("X-ElysiumX2-PQC");
    expect(artifacts.apacheSnippet).toContain("ProxyPass /.well-known/elysiumx2-pqc");
    expect(artifacts.apacheSnippet).toContain("X-ElysiumX2-PQC");

    // Existing certificate untouched
    const certShaAfter = crypto.createHash("sha256").update(fs.readFileSync(certPath)).digest("hex");
    expect(certShaAfter).toBe(certShaBefore);
  });
});
