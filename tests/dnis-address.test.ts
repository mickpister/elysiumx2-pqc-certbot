import fs from "node:fs";
import path from "node:path";
import { describe, expect, it } from "vitest";
import { normalizeDnisAddress, parseDnisAddress } from "../src/dnis-address.js";

interface VectorFile {
  schema: string;
  version: number;
  vectors: Array<{
    id: string;
    input: string;
    expected: Record<string, unknown>;
  }>;
}

const vectorPath = path.resolve(process.cwd(), "test-vectors/elysium-address-v1.json");
const vectorFile = JSON.parse(fs.readFileSync(vectorPath, "utf8")) as VectorFile;

describe("Canonical ElysiumX2 DNIS Address Parser (CONTRACT-v2 §3)", () => {
  it("loads all 48 shared conformance vectors", () => {
    expect(vectorFile.vectors.length).toBe(48);
  });

  for (const vec of vectorFile.vectors) {
    it(`${vec.id}: ${JSON.stringify(vec.input)}`, () => {
      const actual = parseDnisAddress(vec.input);
      expect(actual.kind).toBe(vec.expected.kind);

      if (vec.expected.kind === "node") {
        if (actual.kind !== "node") throw new Error("Expected node");
        expect(actual.scheme).toBe(vec.expected.scheme);
        expect(actual.label).toBe(vec.expected.label);
        expect(actual.nodeId).toBe(vec.expected.nodeId);
        expect(actual.canonicalAddress).toBe(vec.expected.canonicalAddress);
        expect(actual.displayAddress).toBe(vec.expected.displayAddress);
        expect(actual.plane).toBe(vec.expected.plane);
        expect(actual.port).toBe(vec.expected.port);
        expect(actual.path).toBe(vec.expected.path);
        expect(actual.query).toBe(vec.expected.query);
        expect(actual.fragment).toBe(vec.expected.fragment);
        expect(actual.canonicalAddress.endsWith(".elysium")).toBe(false);
        expect(normalizeDnisAddress(vec.input)).toBe(vec.expected.canonicalAddress);
      } else if (vec.expected.kind === "internal-page") {
        if (actual.kind !== "internal-page") throw new Error("Expected internal-page");
        expect(actual.scheme).toBe(vec.expected.scheme);
        expect(actual.page).toBe(vec.expected.page);
        expect(actual.path).toBe(vec.expected.path);
        expect(actual.query).toBe(vec.expected.query);
        expect(actual.fragment).toBe(vec.expected.fragment);
      } else if (vec.expected.kind === "blocked") {
        if (actual.kind !== "blocked") throw new Error("Expected blocked");
        expect(actual.reason).toBe(vec.expected.reason);
        expect(actual.failClosedScope).toBe("target-only");
        expect(() => normalizeDnisAddress(vec.input)).toThrow();
      } else if (vec.expected.kind === "passthrough") {
        expect(actual.kind).toBe("passthrough");
        expect(() => normalizeDnisAddress(vec.input)).toThrow();
      }
    });
  }

  it("preserves case-sensitivity of nodeId and never collides differing cases", () => {
    const upper = normalizeDnisAddress("ELYSIUM://MAXIM.KUz9JL2g3AFo1F.ELYSIUM");
    const lower = normalizeDnisAddress("elysium://maxim.kuz9jL2g3afo1f.elysium");
    expect(upper).toBe("maxim.KUz9JL2g3AFo1F");
    expect(lower).toBe("maxim.kuz9jL2g3afo1f");
    expect(upper).not.toBe(lower);
  });

  it("rejects userinfo, Cyrillic homographs, and IPv6 literals on explicit schemes (target-only)", () => {
    const userinfo = parseDnisAddress("elysium://evil@maxim.KUz9JL2g3AFo1F");
    expect(userinfo.kind).toBe("blocked");
    if (userinfo.kind === "blocked") expect(userinfo.failClosedScope).toBe("target-only");

    // Cyrillic 'а' (U+0430) in label
    const homograph = parseDnisAddress("elysium://mаxim.KUz9JL2g3AFo1F");
    expect(homograph.kind).toBe("blocked");

    const ipv6 = parseDnisAddress("elysium://[::1]:17777");
    expect(ipv6.kind).toBe("blocked");
  });
});
