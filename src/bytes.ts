import crypto from "node:crypto";
import { sha3_256 } from "@noble/hashes/sha3.js";

export function utf8(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

export function decodeUtf8(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

export function concat(...parts: Uint8Array[]): Uint8Array {
  const total = parts.reduce((sum, p) => sum + p.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function uint64be(value: number | bigint): Uint8Array {
  const big = typeof value === "bigint" ? value : BigInt(value);
  if (big < 0n) throw new RangeError("uint64be value must be non-negative");
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  view.setBigUint64(0, big, false);
  return out;
}

export function sha3(data: Uint8Array): Uint8Array {
  return sha3_256(data);
}

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("hex");
}

export function fromHex(str: string): Uint8Array {
  const clean = str.trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  return new Uint8Array(Buffer.from(clean, "hex"));
}

export function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

export function fromBase64(str: string): Uint8Array {
  return new Uint8Array(Buffer.from(str, "base64"));
}

export function randomBytes(length: number): Uint8Array {
  return new Uint8Array(crypto.randomBytes(length));
}

export function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

export function zeroize(...buffers: Array<Uint8Array | null | undefined>): void {
  for (const buf of buffers) {
    if (buf) buf.fill(0);
  }
}

/** Extract SubjectPublicKeyInfo (DER) from an X.509 certificate PEM or DER buffer. */
export function spkiFromCertificate(certPemOrDer: string | Buffer | Uint8Array): Uint8Array {
  const input =
    typeof certPemOrDer === "string"
      ? certPemOrDer
      : Buffer.isBuffer(certPemOrDer)
        ? certPemOrDer
        : Buffer.from(certPemOrDer);
  const x509 = new crypto.X509Certificate(input);
  const spki = x509.publicKey.export({ type: "spki", format: "der" });
  return new Uint8Array(spki);
}

/** Compute SHA3-256 fingerprint of pk_TLS (SPKI DER) as lowercase hex. */
export function pkTlsSha3Hex(pkTls: Uint8Array): string {
  return hex(sha3(pkTls));
}

/**
 * Extract the leaf PEM block from a certificate file that may contain a full chain.
 */
export function extractLeafCertPem(pemBundle: string): string | null {
  const match = pemBundle.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/);
  return match ? match[0] : null;
}

/**
 * Extract all PEM certificate blocks from a bundle.
 */
export function extractAllCertPems(pemBundle: string): string[] {
  const matches = pemBundle.match(/-----BEGIN CERTIFICATE-----[\s\S]+?-----END CERTIFICATE-----/g);
  return matches ?? [];
}
