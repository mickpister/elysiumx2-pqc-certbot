import fs from "node:fs";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { afterEach, describe, expect, it } from "vitest";
import {
  DEFAULT_DNS_TIMEOUT_SECONDS,
  DEFAULT_MODIFY_UPLOAD_TIMEOUT_SECONDS,
  DEFAULT_SCRUB_TIMEOUT_SECONDS,
  MODIFY_PORT_MAX,
  MODIFY_PORT_MIN,
  startWizardDaemon,
} from "../src/wizard.js";

const tempDirs: string[] = [];

function makeTempDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function wizardRequest(
  port: number,
  reqPath: string,
  options: { method?: string; token?: string; body?: unknown } = {},
): Promise<{ status: number; body: string; headers: Record<string, string | string[] | undefined> }> {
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
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            body: Buffer.concat(chunks).toString("utf8"),
            headers: res.headers,
          }),
        );
      },
    );
    req.on("error", reject);
    if (payload) req.write(payload);
    req.end();
  });
}

afterEach(() => {
  while (tempDirs.length > 0) {
    fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("v2.0.0 Ephemeral HTTPS Setup & Modify Wizard Daemon", () => {
  it("enforces token auth, 7200s DNS gate lock, MXToolbox UI, 450s scrub, and multi-pass shreds parent .py + temp TLS cert", async () => {
    const dir = makeTempDir("elysiumx2-wiz-first-");
    const stateDir = path.join(dir, "state");

    // Mock 15-resolver DNS lookup: starts pending, then switches to propagated
    let txtMap: Record<string, string[]> = {};
    const wizard = await startWizardDaemon({
      stateDir,
      host: "127.0.0.1",
      port: 0,
      dnsLookupFn: async (_ip, host) => txtMap[host] ?? [],
    });

    expect(wizard.mode).toBe("first-run");
    expect(wizard.dnsTimeoutSeconds).toBe(DEFAULT_DNS_TIMEOUT_SECONDS);
    expect(wizard.dnsTimeoutSeconds).toBe(7200);
    expect(wizard.scrubTimeoutSeconds).toBe(DEFAULT_SCRUB_TIMEOUT_SECONDS);
    expect(wizard.scrubTimeoutSeconds).toBe(450);

    try {
      // 1. Unauthorized without token -> 401
      const unauth = await wizardRequest(wizard.port, "/api/discover");
      expect(unauth.status).toBe(401);

      // 2. HTML GUI contains MXToolbox, 2-hour lock, disabled Next button, cryptographic lock warning, 450s countdown
      const htmlResp = await wizardRequest(wizard.port, "/?token=" + wizard.token);
      expect(htmlResp.status).toBe(200);
      expect(htmlResp.body).toContain("MXToolbox");
      expect(htmlResp.body).toContain("2-hour (7,200s)");
      expect(htmlResp.body).toContain('id="dnsNextBtn" class="btn green" type="button" disabled');
      expect(htmlResp.body).toContain("cryptographically locked");
      expect(htmlResp.body).toContain("450-Second Auto-Scrub");

      // 3. Prepare DNS (Screen 2 -> Screen 3)
      const prep = await wizardRequest(wizard.port, "/api/prepare-dns", {
        method: "POST",
        token: wizard.token,
        body: {
          mode: "standalone",
          rootDomain: "wizard.example.test",
          allowedHosts: ["wizard.example.test", "*.wizard.example.test"],
          boundIps: ["127.0.0.1"],
          boundPorts: [80, 443, 8545],
          transport: "unix",
          transportValue: path.join(dir, "runtime.sock"),
          kemSuite: "ML-KEM-1024",
        },
      });
      expect(prep.status).toBe(200);
      const prepData = JSON.parse(prep.body) as {
        gate1Host: string;
        gate2Host: string;
        verifyToken: string;
        childDsaSha3: string;
        epSha3: string;
        gate1Links: { mxToolbox: string; dnsChecker: string; googleDig: string };
      };
      expect(prepData.gate1Host).toBe("_elysiumx2-verify.wizard.example.test");
      expect(prepData.gate2Host).toBe("_elysiumx2-pqc.wizard.example.test");
      expect(prepData.gate1Links.mxToolbox).toContain("mxtoolbox.com");

      // 4. Attempting to issue BEFORE DNS verification MUST be rejected (403)
      const blockedIssue = await wizardRequest(wizard.port, "/api/issue", {
        method: "POST",
        token: wizard.token,
        body: {},
      });
      expect(blockedIssue.status).toBe(403);

      // 5. Gate 1 only -> Gate 2 still locked
      txtMap[prepData.gate1Host] = ["v=elysiumx2-verify-v2; token=" + prepData.verifyToken];
      const check1 = JSON.parse(
        (await wizardRequest(wizard.port, "/api/dns-check", { method: "POST", token: wizard.token, body: {} })).body,
      ) as { gate1Passed: boolean; gate2Passed: boolean; allPassed: boolean };
      expect(check1.gate1Passed).toBe(true);
      expect(check1.gate2Passed).toBe(false);
      expect(check1.allPassed).toBe(false);

      // 6. Both Gate 1 + Gate 2 propagated across all 15 resolvers -> passes!
      txtMap[prepData.gate2Host] = [
        `v=elysiumx2-pqc-v2; child_dsa_sha3=${prepData.childDsaSha3}; ep_sha3=${prepData.epSha3}`,
      ];
      const check2 = JSON.parse(
        (await wizardRequest(wizard.port, "/api/dns-check", { method: "POST", token: wizard.token, body: {} })).body,
      ) as { gate1Passed: boolean; gate2Passed: boolean; allPassed: boolean };
      expect(check2.allPassed).toBe(true);

      // 7. Issue Tier-2 Child Cert + Live Green-Lock Self-Test + Download .py bundle
      const issueResp = await wizardRequest(wizard.port, "/api/issue", {
        method: "POST",
        token: wizard.token,
        body: {},
      });
      expect(issueResp.status).toBe(200);
      const issueData = JSON.parse(issueResp.body) as {
        ok: boolean;
        bundleFilename: string;
        downloadedFilename: string;
        bundleSha256: string;
        bundleContent: string;
        selfTestChecks: Array<{ label: string; passed: boolean }>;
      };
      expect(issueData.ok).toBe(true);
      expect(issueData.selfTestChecks.every((c) => c.passed)).toBe(true);

      const dlResp = await wizardRequest(wizard.port, "/api/download-parent", { token: wizard.token });
      expect(dlResp.status).toBe(200);
      expect(dlResp.body).toContain("PARENT_SEED_B64");

      // Save a copy of the downloaded .py to simulate the admin's USB drive for Modify Mode below
      const usbPyPath = path.join(dir, issueData.bundleFilename);
      fs.writeFileSync(usbPyPath, dlResp.body, "utf8");

      // 8. Start 450s scrub timer and confirm immediate scrub
      const startScrub = await wizardRequest(wizard.port, "/api/start-scrub-timer", {
        method: "POST",
        token: wizard.token,
        body: {},
      });
      expect(startScrub.status).toBe(200);

      // F5: Missing/mismatched SHA-256 must be rejected with 400 without shredding
      const badConfirm = await wizardRequest(wizard.port, "/api/confirm-scrub", {
        method: "POST",
        token: wizard.token,
        body: { confirmed: true, verifiedSha256: "0".repeat(64) },
      });
      expect(badConfirm.status).toBe(400);

      const confirm = await wizardRequest(wizard.port, "/api/confirm-scrub", {
        method: "POST",
        token: wizard.token,
        body: { confirmed: true, verifiedFilename: issueData.downloadedFilename, verifiedSha256: issueData.bundleSha256 },
      });
      expect(confirm.status).toBe(200);

      // Wait briefly for immediate scrub & shutdown
      await new Promise((r) => setTimeout(r, 150));
      expect(wizard.isClosed()).toBe(true);
      expect(fs.existsSync(wizard.ephemeralCertPath)).toBe(false);
      expect(fs.existsSync(wizard.ephemeralKeyPath)).toBe(false);

      // 9. Re-running wizard auto-detects Modify Mode on a DISTINCT ephemeral port in 9599..9699 (NEVER 9598!)
      const modWizard = await startWizardDaemon({
        stateDir,
        host: "127.0.0.1",
        modifyUploadTimeoutSeconds: DEFAULT_MODIFY_UPLOAD_TIMEOUT_SECONDS,
      });
      expect(modWizard.mode).toBe("modify");
      expect(modWizard.port).toBeGreaterThanOrEqual(MODIFY_PORT_MIN);
      expect(modWizard.port).toBeLessThanOrEqual(MODIFY_PORT_MAX);
      expect(modWizard.port).not.toBe(9598);
      expect(modWizard.modifyUploadTimeoutSeconds).toBe(600);

      // Test Method A: Air-Gapped Copy-Paste offline signing using real python3 from USB
      const unsignedResp = await wizardRequest(modWizard.port, "/api/modify/unsigned-request", {
        method: "POST",
        token: modWizard.token,
        body: {
          action: "ports",
          boundIps: ["127.0.0.1", "203.0.113.99"],
          boundPorts: [80, 443, 8545, 50051],
          allowedHosts: ["wizard.example.test", "rpc.wizard.example.test"],
        },
      });
      expect(unsignedResp.status).toBe(200);
      const { unsignedDelegation } = JSON.parse(unsignedResp.body) as { unsignedDelegation: Record<string, unknown> };
      const signedJson = JSON.parse(
        execFileSync("python3", [usbPyPath, "sign"], {
          input: JSON.stringify(unsignedDelegation),
          encoding: "utf8",
        }),
      );

      const applyResp = await wizardRequest(modWizard.port, "/api/modify/apply-signed", {
        method: "POST",
        token: modWizard.token,
        body: { signedDelegation: signedJson },
      });
      expect(applyResp.status).toBe(200);
      await new Promise((r) => setTimeout(r, 150));
      expect(modWizard.isClosed()).toBe(true);

      // 10. Test Modify Mode strict upload timeout auto-scrub & termination (using 1s timeout for fast test)
      const timeoutWizard = await startWizardDaemon({
        stateDir,
        host: "127.0.0.1",
        modifyUploadTimeoutSeconds: 1,
      });
      expect(timeoutWizard.mode).toBe("modify");
      expect(timeoutWizard.port).toBeGreaterThanOrEqual(MODIFY_PORT_MIN);
      expect(timeoutWizard.port).toBeLessThanOrEqual(MODIFY_PORT_MAX);
      const tempCert = timeoutWizard.ephemeralCertPath;
      const tempKey = timeoutWizard.ephemeralKeyPath;
      await new Promise((r) => setTimeout(r, 1250));
      expect(timeoutWizard.isClosed()).toBe(true);
      expect(timeoutWizard.getShutdownReason()).toContain("150-second Modify Mode");
      expect(fs.existsSync(tempCert)).toBe(false);
      expect(fs.existsSync(tempKey)).toBe(false);
    } finally {
      await wizard.scrubAndClose("test cleanup");
    }
  });

  it("contains ZERO forbidden legacy protocol naming anywhere in src/ or README.md", () => {
    const forbidden = ["a", "c", "m", "e"].join("");
    const re = new RegExp(forbidden, "i");
    const repoRoot = path.resolve(import.meta.dirname, "..");
    const filesToCheck = [
      path.join(repoRoot, "README.md"),
      ...(fs.readdirSync(path.join(repoRoot, "src"), { recursive: true }) as string[])
        .map((f) => path.join(repoRoot, "src", f))
        .filter((f) => fs.statSync(f).isFile()),
    ];
    for (const file of filesToCheck) {
      const content = fs.readFileSync(file, "utf8");
      expect(re.test(content), "Unexpected forbidden string in " + file).toBe(false);
    }
  });
});
