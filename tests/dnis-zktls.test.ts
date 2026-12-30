import { execFile } from "node:child_process";
import { promisify } from "node:util";
const execFileAsync = promisify(execFile);
import { generateKeyPairSync } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  computeDualMatchBundle,
  domainHash,
  generateDnisHybridKeyPair,
  issueDnisZkTlsCert,
  issueFromLiveContainer,
  PUBLIC_DNIS_SWARM,
  renewDnisZkTlsCert,
  saveDnisZkTlsBundle,
  sha512Squared,
  signContainerRoleRecord,
  verifyContainerRoleChain,
  verifyContainerRoleRecord,
  verifyDnisZkTlsCert,
  type ContainerRoleRecord,
  type DnisZkTlsCertificate,
} from "../src/dnis-zktls.js";

const tempDirs: string[] = [];

function mkTmpDir(prefix: string): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    try {
      fs.rmSync(d, { recursive: true, force: true });
    } catch {
      // best effort cleanup
    }
  }
});

function makeNodeFixture(address = "maxim.KUz9JL2g3AFo1F") {
  const nodeKeyPair = generateDnisHybridKeyPair();
  const icFingerprintHex = sha512Squared(`ic:${address}:${nodeKeyPair.pqcPublicKeyHex}`).toString("hex");
  const dual = computeDualMatchBundle(
    PUBLIC_DNIS_SWARM,
    "dnis-web",
    address,
    Buffer.from(icFingerprintHex, "hex")
  );
  const genesisAnchor = dual.genesisAnchorHex.slice(0, 64);
  const ceremonyDigest = domainHash("ElysiumX2/TestCeremony/v1", address, icFingerprintHex).toString("hex");
  return { address, nodeKeyPair, icFingerprintHex, genesisAnchor, ceremonyDigest };
}

function makeIrcSigner(ircHostAddress: string) {
  const ed = generateKeyPairSync("ed25519");
  const ml = generateDnisHybridKeyPair();
  const pubPem = ed.publicKey.export({ type: "spki", format: "pem" }).toString();
  const privPem = ed.privateKey.export({ type: "pkcs8", format: "pem" }).toString();
  const spkiDer = ed.publicKey.export({ type: "spki", format: "der" });
  const rawHex = spkiDer.subarray(spkiDer.length - 32).toString("hex");
  return {
    ircHostAddress,
    ircRootClassicalPublicKeyPem: pubPem,
    ircRootClassicalPrivateKeyPem: privPem,
    ircRootEd25519PublicKeyHex: rawHex,
    mlDsaPublicKeyHex: ml.pqcPublicKeyHex,
    mlDsaSecretSeedHex: ml.pqcSecretSeedHex,
  };
}

describe("DNIS High-Level ZK-TLS Issuance, Renewal & Padlock Verification (CONTRACT-v2 §1 & §4.3)", () => {
  it("issues and verifies GREEN padlock across all 3 container modes (web-server, private-desktop, irc-forum)", () => {
    const cases: Array<{
      role: "linux-kernel" | "irc-forum";
      mode: "web-server" | "private-desktop" | "irc-forum";
      visibility: "public" | "private";
      inputVariant: string;
    }> = [
      { role: "linux-kernel", mode: "web-server", visibility: "public", inputVariant: "elysium://maxim.KUz9JL2g3AFo1F.elysium" },
      { role: "linux-kernel", mode: "web-server", visibility: "private", inputVariant: "ELYSIUM://MAXIM.KUz9JL2g3AFo1F.ELYSIUM." },
      { role: "linux-kernel", mode: "private-desktop", visibility: "private", inputVariant: "elysium:maxim.KUz9JL2g3AFo1F" },
      { role: "irc-forum", mode: "irc-forum", visibility: "public", inputVariant: "elysium-irc://maxim.KUz9JL2g3AFo1F.elysium" },
      { role: "irc-forum", mode: "irc-forum", visibility: "private", inputVariant: "maxim.KUz9JL2g3AFo1F" },
    ];

    for (const c of cases) {
      const fx = makeNodeFixture("maxim.KUz9JL2g3AFo1F");
      const roleRecord = signContainerRoleRecord({
        role: c.role,
        mode: c.mode,
        visibility: c.visibility,
        genesisAnchor: fx.genesisAnchor,
        nodeAddress: fx.address,
        ceremonyDigest: fx.ceremonyDigest,
        issuerKeyPair: fx.nodeKeyPair,
        ircCrossSigner: c.role === "irc-forum" ? makeIrcSigner(fx.address) : undefined,
      });

      expect(verifyContainerRoleRecord(roleRecord, fx.address).valid).toBe(true);

      const issued = issueDnisZkTlsCert({
        address: c.inputVariant,
        icFingerprintHex: fx.icFingerprintHex,
        nodeKeyPair: fx.nodeKeyPair,
        roleRecord,
      });

      expect(issued.canonicalAddress).toBe("maxim.KUz9JL2g3AFo1F");
      expect(issued.certificate.distributedId).toBe("maxim.KUz9JL2g3AFo1F");
      expect(issued.certificate.roleRecordDigestHex).toBe(roleRecord.recordDigestHex);

      // Verify against multiple address variants
      for (const variant of [
        "elysium://maxim.KUz9JL2g3AFo1F.elysium",
        "elysium://maxim.KUz9JL2g3AFo1F",
        "maxim.KUz9JL2g3AFo1F.elysium",
        "maxim.KUz9JL2g3AFo1F",
        "elysium:maxim.KUz9JL2g3AFo1F",
        "dnis://MAXIM.KUz9JL2g3AFo1F.elysium.",
        "gopher://maxim.KUz9JL2g3AFo1F/1/",
      ]) {
        const res = verifyDnisZkTlsCert({
          certificate: issued.certificate,
          expectedAddress: variant,
          roleRecord,
          expectedRole: c.role,
          expectedMode: c.mode,
          expectedVisibility: c.visibility,
          epochContext: issued.epochContext,
        });
        expect(res.ok).toBe(true);
        expect(res.valid).toBe(true);
        expect(res.lockState).toBe("green");
        expect(res.greenFavicon).toBe(true);
        expect(res.failClosedScope).toBe("target-only");
        expect(res.checks).toEqual({
          ecdsaP384Valid: true,
          hybridBindingValid: true,
          dualMatchValid: true,
          icPinValid: true,
          timeWindowValid: true,
          zkRollupSettled: true,
          roleBindingValid: true,
        });
      }
    }
  });

  it("rejects disallowed role combinations (public private-desktop, irc-forum without cross-signature)", () => {
    const fx = makeNodeFixture();
    expect(() =>
      signContainerRoleRecord({
        role: "linux-kernel",
        mode: "private-desktop",
        visibility: "public",
        genesisAnchor: fx.genesisAnchor,
        nodeAddress: fx.address,
        ceremonyDigest: fx.ceremonyDigest,
        issuerKeyPair: fx.nodeKeyPair,
      })
    ).toThrow(/Invalid container role combination/);

    expect(() =>
      signContainerRoleRecord({
        role: "irc-forum",
        mode: "irc-forum",
        visibility: "public",
        genesisAnchor: fx.genesisAnchor,
        nodeAddress: fx.address,
        ceremonyDigest: fx.ceremonyDigest,
        issuerKeyPair: fx.nodeKeyPair,
      })
    ).toThrow(/ircCrossSigner/);
  });

  it("rejects every cryptographic attack & tamper case fail-closed (RED, target-only)", () => {
    const fx = makeNodeFixture("maxim.KUz9JL2g3AFo1F");
    const roleRecord = signContainerRoleRecord({
      role: "linux-kernel",
      mode: "web-server",
      visibility: "public",
      genesisAnchor: fx.genesisAnchor,
      nodeAddress: fx.address,
      ceremonyDigest: fx.ceremonyDigest,
      issuerKeyPair: fx.nodeKeyPair,
    });
    const issued = issueDnisZkTlsCert({
      address: "elysium://maxim.KUz9JL2g3AFo1F.elysium",
      icFingerprintHex: fx.icFingerprintHex,
      nodeKeyPair: fx.nodeKeyPair,
      roleRecord,
    });

    // 1. Wrong case on nodeId MUST fail closed
    const wrongCase = verifyDnisZkTlsCert({
      certificate: issued.certificate,
      expectedAddress: "elysium://maxim.kuz9jL2g3afo1f.elysium",
    });
    expect(wrongCase.lockState).toBe("red");
    expect(wrongCase.greenFavicon).toBe(false);
    expect(wrongCase.checks.icPinValid).toBe(false);
    expect(wrongCase.failClosedScope).toBe("target-only");

    // 2. Tampered ECDSA P-384 signature
    const badEcdsa: DnisZkTlsCertificate = structuredClone(issued.certificate);
    const sigBuf = Buffer.from(badEcdsa.ecdsaP384SignatureBase64, "base64");
    sigBuf[0] ^= 0xff;
    badEcdsa.ecdsaP384SignatureBase64 = sigBuf.toString("base64");
    const rEcdsa = verifyDnisZkTlsCert({ certificate: badEcdsa, expectedAddress: fx.address });
    expect(rEcdsa.lockState).toBe("red");
    expect(rEcdsa.checks.ecdsaP384Valid).toBe(false);

    // 3. Tampered ML-DSA-65 PQC signature
    const badMlDsa: DnisZkTlsCertificate = structuredClone(issued.certificate);
    const firstByte = parseInt(badMlDsa.hybridBindingSignature.pqcSignatureHex.slice(0, 2), 16) ^ 0xff;
    badMlDsa.hybridBindingSignature.pqcSignatureHex =
      firstByte.toString(16).padStart(2, "0") + badMlDsa.hybridBindingSignature.pqcSignatureHex.slice(2);
    const rMlDsa = verifyDnisZkTlsCert({ certificate: badMlDsa, expectedAddress: fx.address });
    expect(rMlDsa.lockState).toBe("red");
    expect(rMlDsa.checks.hybridBindingValid).toBe(false);

    // 4. Tampered Ed25519 classical signature
    const badEd: DnisZkTlsCertificate = structuredClone(issued.certificate);
    const edBuf = Buffer.from(badEd.hybridBindingSignature.classicalSigBase64, "base64");
    edBuf[0] ^= 0x55;
    badEd.hybridBindingSignature.classicalSigBase64 = edBuf.toString("base64");
    const rEd = verifyDnisZkTlsCert({ certificate: badEd, expectedAddress: fx.address });
    expect(rEd.lockState).toBe("red");
    expect(rEd.checks.hybridBindingValid).toBe(false);

    // 5. Tampered PCH dual-match commitment
    const badPch: DnisZkTlsCertificate = structuredClone(issued.certificate);
    badPch.dualBindHex = "ff" + badPch.dualBindHex.slice(2);
    const rPch = verifyDnisZkTlsCert({ certificate: badPch, expectedAddress: fx.address });
    expect(rPch.lockState).toBe("red");
    expect(rPch.checks.dualMatchValid).toBe(false);

    // 6. Tampered containerMode / visibility (role downgrade attack)
    const badRole: DnisZkTlsCertificate = structuredClone(issued.certificate);
    badRole.visibility = "private";
    const rRole = verifyDnisZkTlsCert({ certificate: badRole, expectedAddress: fx.address });
    expect(rRole.lockState).toBe("red");
    expect(rRole.checks.ecdsaP384Valid).toBe(false);
    expect(rRole.checks.hybridBindingValid).toBe(false);

    // 7. Tampered ZK Acceptance Proof witness response
    const badZk: DnisZkTlsCertificate = structuredClone(issued.certificate);
    badZk.zkAcceptanceProof.zkWitnessResponseHex =
      (parseInt(badZk.zkAcceptanceProof.zkWitnessResponseHex.slice(0, 2), 16) ^ 0xff)
        .toString(16)
        .padStart(2, "0") + badZk.zkAcceptanceProof.zkWitnessResponseHex.slice(2);
    const rZk = verifyDnisZkTlsCert({ certificate: badZk, expectedAddress: fx.address });
    expect(rZk.lockState).toBe("red");
    expect(rZk.checks.zkRollupSettled).toBe(false);

    // 8. Expired certificate -> RED; nearing expiry (<7 days) -> AMBER
    const rExpired = verifyDnisZkTlsCert({
      certificate: issued.certificate,
      expectedAddress: fx.address,
      nowMs: issued.certificate.notAfter + 60_000,
    });
    expect(rExpired.lockState).toBe("red");
    expect(rExpired.checks.timeWindowValid).toBe(false);

    const rAmber = verifyDnisZkTlsCert({
      certificate: issued.certificate,
      expectedAddress: fx.address,
      roleRecord,
      nowMs: issued.certificate.notAfter - 3 * 86_400_000,
    });
    expect(rAmber.lockState).toBe("amber");
    expect(rAmber.greenFavicon).toBe(false);

    // 8b. CRYPTO-VERIFY V7: unpinned role digest (neither roleRecord nor expectedRoleRecordDigestHex) -> AMBER, never GREEN
    const rUnpinned = verifyDnisZkTlsCert({
      certificate: issued.certificate,
      expectedAddress: fx.address,
    });
    expect(rUnpinned.lockState).toBe("amber");
    expect(rUnpinned.checks.roleBindingValid).toBe(false);
    expect(rUnpinned.greenFavicon).toBe(false);

    // 8c. CRYPTO-VERIFY V7: stale/mismatched expectedRoleRecordDigestHex -> RED
    const rStaleDigest = verifyDnisZkTlsCert({
      certificate: issued.certificate,
      expectedAddress: fx.address,
      expectedRoleRecordDigestHex: "f".repeat(64),
    });
    expect(rStaleDigest.lockState).toBe("red");
    expect(rStaleDigest.checks.roleBindingValid).toBe(false);

    // 8d. Forged role record signed by attacker key -> RED
    const attackerKp = generateDnisHybridKeyPair();
    const attackerRole = signContainerRoleRecord({
      role: "linux-kernel",
      mode: "web-server",
      visibility: "public",
      genesisAnchor: fx.genesisAnchor,
      nodeAddress: fx.address,
      ceremonyDigest: fx.ceremonyDigest,
      issuerKeyPair: attackerKp,
    });
    const rForgedRole = verifyDnisZkTlsCert({
      certificate: issued.certificate,
      expectedAddress: fx.address,
      roleRecord: attackerRole,
    });
    expect(rForgedRole.lockState).toBe("red");
    expect(rForgedRole.checks.roleBindingValid).toBe(false);

    // 9. Per-target isolation: second valid node still verifies GREEN
    const fx2 = makeNodeFixture("other.99999999999999");
    const role2 = signContainerRoleRecord({
      role: "linux-kernel",
      mode: "private-desktop",
      visibility: "private",
      genesisAnchor: fx2.genesisAnchor,
      nodeAddress: fx2.address,
      ceremonyDigest: fx2.ceremonyDigest,
      issuerKeyPair: fx2.nodeKeyPair,
    });
    const issued2 = issueDnisZkTlsCert({
      address: fx2.address,
      icFingerprintHex: fx2.icFingerprintHex,
      nodeKeyPair: fx2.nodeKeyPair,
      roleRecord: role2,
    });
    const r2 = verifyDnisZkTlsCert({ certificate: issued2.certificate, expectedAddress: fx2.address, roleRecord: role2 });
    expect(r2.lockState).toBe("green");
    expect(r2.greenFavicon).toBe(true);
  });

  it("handles renewal, leaf key rotation, role chain advancement, and anti-rollback", () => {
    const fx = makeNodeFixture();
    const role1 = signContainerRoleRecord({
      role: "linux-kernel",
      mode: "web-server",
      visibility: "public",
      sequence: 1,
      genesisAnchor: fx.genesisAnchor,
      nodeAddress: fx.address,
      ceremonyDigest: fx.ceremonyDigest,
      issuerKeyPair: fx.nodeKeyPair,
    });
    const initial = issueDnisZkTlsCert({
      address: fx.address,
      icFingerprintHex: fx.icFingerprintHex,
      nodeKeyPair: fx.nodeKeyPair,
      roleRecord: role1,
      ttlDays: 90,
    });

    // Not due yet
    const skip = renewDnisZkTlsCert({
      existingCert: initial.certificate,
      nodeKeyPair: fx.nodeKeyPair,
      nowMs: initial.certificate.notBefore + 10 * 86_400_000,
    });
    expect(skip.renewed).toBe(false);

    // Role reformatted to private-desktop (sequence 2) -> triggers renewal
    const role2 = signContainerRoleRecord({
      role: "linux-kernel",
      mode: "private-desktop",
      visibility: "private",
      sequence: 2,
      previousDigest: role1.recordDigestHex,
      genesisAnchor: fx.genesisAnchor,
      nodeAddress: fx.address,
      ceremonyDigest: fx.ceremonyDigest,
      issuedAt: role1.issuedAt + 1000,
      issuerKeyPair: fx.nodeKeyPair,
    });
    expect(verifyContainerRoleChain([role1, role2], role2, fx.address).valid).toBe(true);
    // Rollback check on chain
    expect(verifyContainerRoleChain([role1, role2], role1, fx.address).valid).toBe(false);

    const renewed = renewDnisZkTlsCert({
      existingCert: initial.certificate,
      nodeKeyPair: fx.nodeKeyPair,
      roleRecord: role2,
      previousRoleSequence: 1,
    });
    expect(renewed.renewed).toBe(true);
    expect(renewed.nextSequence).toBe(2);
    expect(renewed.bundle!.certificate.previousCertFingerprintHex).toBe(initial.certificate.certFingerprintHex);
    expect(renewed.bundle!.certificate.ecdsaP384PublicKeyPem).not.toBe(initial.certificate.ecdsaP384PublicKeyPem);

    const vRenewed = verifyDnisZkTlsCert({
      certificate: renewed.bundle!.certificate,
      expectedAddress: fx.address,
      roleRecord: role2,
      previousCert: initial.certificate,
    });
    expect(vRenewed.lockState).toBe("green");
    expect(vRenewed.containerMode).toBe("private-desktop");
    expect(vRenewed.visibility).toBe("private");

    // Role rollback rejected
    expect(() =>
      renewDnisZkTlsCert({
        existingCert: renewed.bundle!.certificate,
        nodeKeyPair: fx.nodeKeyPair,
        roleRecord: role1,
        previousRoleSequence: 2,
        force: true,
      })
    ).toThrow(/rollback/);

    // Wrong keypair rejected
    expect(() =>
      renewDnisZkTlsCert({
        existingCert: initial.certificate,
        nodeKeyPair: generateDnisHybridKeyPair(),
        force: true,
      })
    ).toThrow(/does not match/);
  });

  it("performs live container HTTP issuance & CLI verification (dist/cli.js dnis-issue, dnis-renew, dnis-verify)", async () => {
    const tmp = mkTmpDir("elysium-certbot-live-");
    const stateDir = path.join(tmp, "state");
    fs.mkdirSync(stateDir, { recursive: true });

    const fx = makeNodeFixture("live-node.KUz9JL2g3AFo1F");
    const roleRecord: ContainerRoleRecord = signContainerRoleRecord({
      role: "linux-kernel",
      mode: "web-server",
      visibility: "public",
      genesisAnchor: fx.genesisAnchor,
      nodeAddress: fx.address,
      ceremonyDigest: fx.ceremonyDigest,
      issuerKeyPair: fx.nodeKeyPair,
    });

    fs.writeFileSync(path.join(stateDir, "ceremony-keypair.json"), JSON.stringify(fx.nodeKeyPair, null, 2));
    fs.writeFileSync(path.join(stateDir, "container-role.json"), JSON.stringify(roleRecord, null, 2));
    fs.writeFileSync(path.join(stateDir, "container-role-chain.json"), JSON.stringify([roleRecord], null, 2));
    fs.writeFileSync(
      path.join(stateDir, "ceremony-bundle.json"),
      JSON.stringify({ icFingerprintHex: fx.icFingerprintHex }, null, 2)
    );

    let servedCert: DnisZkTlsCertificate | null = null;
    let roleVerifiedFlag = true;
    const server = http.createServer((req, res) => {
      if (req.url === "/health") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            ok: true,
            service: "dnis-container",
            contractVersion: 2,
            localAddress: fx.address,
            canonicalAddress: fx.address,
            icFingerprintHex: fx.icFingerprintHex,
            containerRole: roleRecord.role,
            containerMode: roleRecord.mode,
            visibility: roleRecord.visibility,
            roleVerified: roleVerifiedFlag,
            roleRecordDigestHex: roleRecord.recordDigestHex,
          })
        );
        return;
      }
      if (req.url === `/dnis/${encodeURIComponent(fx.address)}/.well-known/elysium-zktls-cert.json` && servedCert) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify(servedCert));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });

    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", () => resolve()));
    const port = (server.address() as { port: number }).port;
    const containerUrl = `http://127.0.0.1:${port}`;

    try {
      const certOut = path.join(tmp, "out", "zktls-cert.json");
      const keyOut = path.join(tmp, "out", "zktls-leaf.key.pem");
      const cliPath = path.resolve(process.cwd(), "dist/cli.js");

      // 1. Live CLI issuance against local container using variant address
      const { stdout: issueStdout } = await execFileAsync(
        process.execPath,
        [
          cliPath,
          "dnis-issue",
          "--container-url",
          containerUrl,
          "--address",
          "ELYSIUM://LIVE-NODE.KUz9JL2g3AFo1F.ELYSIUM",
          "--state-dir",
          stateDir,
          "--out",
          certOut,
          "--key-out",
          keyOut,
          "--json",
        ],
        { encoding: "utf8" }
      );
      const issueJson = JSON.parse(issueStdout);
      expect(issueJson.ok).toBe(true);
      expect(issueJson.distributedId).toBe(fx.address);
      expect(issueJson.roleRecordDigestHex).toBe(roleRecord.recordDigestHex);
      expect(fs.existsSync(certOut)).toBe(true);
      expect(fs.statSync(keyOut).mode & 0o777).toBe(0o600);

      // Publish cert on the container's .well-known endpoint
      servedCert = JSON.parse(fs.readFileSync(certOut, "utf8")) as DnisZkTlsCertificate;

      // 2. Live CLI verification over HTTP -> exit 0, lockState green
      const { stdout: verifyStdout } = await execFileAsync(
        process.execPath,
        [
          cliPath,
          "dnis-verify",
          "--container-url",
          containerUrl,
          "--address",
          "elysium:live-node.KUz9JL2g3AFo1F",
          "--role-record",
          path.join(stateDir, "container-role.json"),
          "--json",
        ],
        { encoding: "utf8" }
      );
      const verifyJson = JSON.parse(verifyStdout);
      expect(verifyJson.ok).toBe(true);
      expect(verifyJson.valid).toBe(true);
      expect(verifyJson.lockState).toBe("green");
      expect(verifyJson.greenFavicon).toBe(true);
      expect(verifyJson.checks.roleBindingValid).toBe(true);

      // 3. CLI renewal (--force)
      const { stdout: renewStdout } = await execFileAsync(
        process.execPath,
        [
          cliPath,
          "dnis-renew",
          "--cert",
          certOut,
          "--state-dir",
          stateDir,
          "--force",
          "--json",
        ],
        { encoding: "utf8" }
      );
      const renewJson = JSON.parse(renewStdout);
      expect(renewJson.ok).toBe(true);
      expect(renewJson.renewed).toBe(true);
      expect(renewJson.sequence).toBe(2);
      expect(renewJson.previousCertFingerprintHex).toBe(issueJson.certFingerprintHex);

      // 4. Fail-closed when container reports roleVerified=false
      roleVerifiedFlag = false;
      await expect(
        issueFromLiveContainer({ containerUrl, stateDir })
      ).rejects.toThrow(/roleVerified=false/);

      // 5. Fail-closed on non-loopback container URL
      await expect(
        issueFromLiveContainer({ containerUrl: "http://example.com:17777", stateDir })
      ).rejects.toThrow(/loopback/);
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });
});
