/**
 * Canonical ElysiumX² DNIS address parser & normalizer (CONTRACT-v2 §3).
 *
 * Rules:
 * - nodeId: exactly 14 chars Bitcoin Base58, case-sensitive, NO checksum.
 * - label:  ^[a-z0-9][a-z0-9-]{0,30}[a-z0-9]?$ (1..32 chars, lowercased before check).
 * - Optional case-insensitive scheme: elysium | dnis | elysium-irc | https | gopher.
 *   Explicit schemes (elysium, dnis, elysium-irc) also accept scheme:host without "//".
 * - Optional ".elysium" suffix and optional trailing dot "." (both case-insensitive).
 * - Lowercase scheme, label, and ".elysium" ONLY — NEVER lowercase nodeId.
 * - Preserve port, path (defaults to "/"), query, fragment.
 * - Dotless elysium:// (or elysium:) host => kind: "internal-page".
 * - Invalid id with explicit elysium/dnis/elysium-irc scheme => kind: "blocked" (target-only fail-closed).
 * - Invalid bare / https / gopher input => kind: "passthrough".
 * - Wire/storage canonical form: "<label>.<nodeId>" (suffix NEVER in signed transcripts).
 * - Display form: "elysium://<label>.<nodeId>.elysium" (or "elysium-irc://<label>.<nodeId>.elysium").
 */

export const BASE58_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export const NODE_ID_REGEX = /^[1-9A-HJ-NP-Za-km-z]{14}$/;
export const LABEL_REGEX = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;
const INTERNAL_PAGE_REGEX = /^[a-z0-9][a-z0-9-]{0,31}$/;

const COMMON_CLEARNET_TLDS = new Set([
  "com", "net", "org", "edu", "gov", "mil", "int", "io", "co", "ai", "dev", "app",
  "xyz", "info", "biz", "me", "uk", "de", "fr", "au", "br", "ca", "jp", "cn", "ru",
  "local", "localhost", "lan", "internal", "test", "invalid", "example",
]);

export type DnisScheme = "elysium" | "dnis" | "elysium-irc" | "https" | "gopher";
export type DnisPlane = "auto" | "irc" | "gopher";

const EXPLICIT_DNIS_SCHEMES = new Set<string>(["elysium", "dnis", "elysium-irc"]);
const OPTIONAL_SCHEMES = new Set<string>(["elysium", "dnis", "elysium-irc", "https", "gopher"]);

export interface ParsedDnisNodeAddress {
  kind: "node";
  /** Wire/storage canonical form: <label>.<nodeId> (never includes .elysium) */
  canonicalAddress: string;
  label: string;
  /** Case-sensitive 14-char Bitcoin Base58 nodeId */
  nodeId: string;
  scheme: DnisScheme | null;
  plane: DnisPlane;
  /** Canonical display form: elysium://<label>.<nodeId>.elysium (or elysium-irc://...) */
  displayAddress: string;
  hasElysiumSuffix: boolean;
  port: number | null;
  path: string;
  query: string;
  fragment: string;
  raw: string;
}

export interface ParsedDnisInternalPage {
  kind: "internal-page";
  scheme: "elysium";
  page: string;
  path: string;
  query: string;
  fragment: string;
  raw: string;
}

export interface ParsedDnisBlocked {
  kind: "blocked";
  scheme: DnisScheme;
  reason: string;
  failClosedScope: "target-only";
  target: string;
  raw: string;
}

export interface ParsedDnisPassthrough {
  kind: "passthrough";
  reason: string;
  raw: string;
}

export type ParsedDnisAddress =
  | ParsedDnisNodeAddress
  | ParsedDnisInternalPage
  | ParsedDnisBlocked
  | ParsedDnisPassthrough;

function splitRest(authorityAndRest: string): {
  hostPort: string;
  path: string;
  query: string;
  fragment: string;
} {
  let idx = authorityAndRest.length;
  for (const ch of ["/", "?", "#"]) {
    const pos = authorityAndRest.indexOf(ch);
    if (pos !== -1 && pos < idx) idx = pos;
  }
  const hostPort = authorityAndRest.slice(0, idx);
  let tail = authorityAndRest.slice(idx);

  let fragment = "";
  const hashIdx = tail.indexOf("#");
  if (hashIdx !== -1) {
    fragment = tail.slice(hashIdx);
    tail = tail.slice(0, hashIdx);
  }

  let query = "";
  const qIdx = tail.indexOf("?");
  if (qIdx !== -1) {
    query = tail.slice(qIdx);
    tail = tail.slice(0, qIdx);
  }

  const path = tail.length > 0 ? tail : "/";
  return { hostPort, path, query, fragment };
}

function splitHostPort(hostPort: string): { host: string; port: number | null; portInvalid: boolean } {
  if (hostPort.startsWith("[") || hostPort.includes("]")) {
    return { host: hostPort, port: null, portInvalid: true };
  }
  const colonIdx = hostPort.lastIndexOf(":");
  if (colonIdx === -1) {
    return { host: hostPort, port: null, portInvalid: false };
  }
  const host = hostPort.slice(0, colonIdx);
  const portStr = hostPort.slice(colonIdx + 1);
  if (!/^\d{1,5}$/.test(portStr)) {
    return { host: hostPort, port: null, portInvalid: true };
  }
  const port = Number(portStr);
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return { host: hostPort, port: null, portInvalid: true };
  }
  return { host, port, portInvalid: false };
}

/**
 * Parse any ElysiumX² DNIS address variant into its canonical form.
 * Never lowercases the 14-char Base58 nodeId.
 */
export function parseDnisAddress(input: string): ParsedDnisAddress {
  const raw = typeof input === "string" ? input : "";
  const trimmed = raw.trim();
  if (!trimmed) {
    return { kind: "passthrough", reason: "empty-input", raw };
  }

  if (/[\s\u0000-\u001f\u007f]/.test(trimmed)) {
    return { kind: "passthrough", reason: "whitespace-or-control", raw };
  }

  let scheme: DnisScheme | null = null;
  let authorityAndRest = trimmed;

  const schemeMatch = /^([a-zA-Z][a-zA-Z0-9+-]*):(.*)$/.exec(trimmed);
  if (schemeMatch) {
    const candidateScheme = schemeMatch[1]!.toLowerCase();
    const afterColon = schemeMatch[2]!;
    if (OPTIONAL_SCHEMES.has(candidateScheme)) {
      if (afterColon.startsWith("//")) {
        scheme = candidateScheme as DnisScheme;
        authorityAndRest = afterColon.slice(2);
      } else if (EXPLICIT_DNIS_SCHEMES.has(candidateScheme)) {
        scheme = candidateScheme as DnisScheme;
        authorityAndRest = afterColon;
      } else {
        return { kind: "passthrough", reason: "unsupported-scheme-form", raw };
      }
    } else if (afterColon.startsWith("//")) {
      return { kind: "passthrough", reason: "non-dnis-scheme", raw };
    }
  }

  const isExplicit = scheme !== null && EXPLICIT_DNIS_SCHEMES.has(scheme);
  const fail = (reason: string): ParsedDnisBlocked | ParsedDnisPassthrough =>
    isExplicit
      ? {
          kind: "blocked",
          scheme: scheme!,
          reason,
          failClosedScope: "target-only",
          target: trimmed,
          raw,
        }
      : { kind: "passthrough", reason, raw };

  const { hostPort, path, query, fragment } = splitRest(authorityAndRest);
  if (!hostPort) {
    return fail("empty-host");
  }
  if (hostPort.includes("@")) {
    return fail("invalid-host");
  }

  const { host: rawHost, port, portInvalid } = splitHostPort(hostPort);
  if (portInvalid) {
    return fail("invalid-host");
  }

  let host = rawHost;
  if (host.endsWith(".")) {
    host = host.slice(0, -1);
  }
  if (!host) {
    return fail("empty-host");
  }
  if (host.endsWith(".") || host.startsWith(".") || host.includes("..")) {
    return fail("invalid-host");
  }

  // Dotless elysium:// (or elysium:) host is an internal browser page
  if (scheme === "elysium" && !host.includes(".")) {
    const page = host.toLowerCase();
    if (!INTERNAL_PAGE_REGEX.test(page)) {
      return fail("invalid-host");
    }
    return {
      kind: "internal-page",
      scheme: "elysium",
      page,
      path,
      query,
      fragment,
      raw,
    };
  }

  // Reject IPv4 addresses explicitly
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    return fail("invalid-host");
  }

  const parts = host.split(".");
  if (parts.length !== 2 && parts.length !== 3) {
    return fail("invalid-host");
  }

  let hasElysiumSuffix = false;
  if (parts.length === 3) {
    if (parts[2]!.toLowerCase() !== "elysium") {
      return fail("invalid-tld");
    }
    hasElysiumSuffix = true;
  }

  const label = parts[0]!.toLowerCase();
  const nodeId = parts[1]!; // NEVER lowercase nodeId!

  if (!LABEL_REGEX.test(label)) {
    return fail("invalid-label");
  }

  if (parts.length === 2 && COMMON_CLEARNET_TLDS.has(nodeId.toLowerCase())) {
    return fail("invalid-host");
  }

  if (nodeId.length !== 14) {
    return fail("invalid-node-id-length");
  }

  if (!NODE_ID_REGEX.test(nodeId)) {
    return fail("invalid-base58-char");
  }

  const canonicalAddress = label + "." + nodeId;
  const plane: DnisPlane =
    scheme === "elysium-irc" ? "irc" : scheme === "gopher" ? "gopher" : "auto";
  const displayScheme = scheme === "elysium-irc" ? "elysium-irc://" : "elysium://";
  const displayAddress = displayScheme + canonicalAddress + ".elysium";

  return {
    kind: "node",
    canonicalAddress,
    label,
    nodeId,
    scheme,
    plane,
    displayAddress,
    hasElysiumSuffix,
    port,
    path,
    query,
    fragment,
    raw,
  };
}

/**
 * Normalize any DNIS address variant to canonical wire/storage form "<label>.<nodeId>".
 * Throws on blocked, internal-page, or passthrough inputs (per-target fail-closed).
 */
export function normalizeDnisAddress(input: string): string {
  const parsed = parseDnisAddress(input);
  if (parsed.kind !== "node") {
    const detail =
      parsed.kind === "internal-page" ? "internal-page '" + parsed.page + "'" : parsed.reason;
    throw new Error("Invalid DNIS node address '" + input + "': " + detail);
  }
  return parsed.canonicalAddress;
}
