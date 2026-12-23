import { Resolver } from "node:dns/promises";

export interface ExternalDnsResolverInfo {
  id: string;
  name: string;
  ip: string;
}

export const EXTERNAL_DNS_RESOLVERS: ExternalDnsResolverInfo[] = [
  { id: "cf-1", name: "Cloudflare Primary", ip: "1.1.1.1" },
  { id: "cf-2", name: "Cloudflare Secondary", ip: "1.0.0.1" },
  { id: "google-1", name: "Google Primary", ip: "8.8.8.8" },
  { id: "google-2", name: "Google Secondary", ip: "8.8.4.4" },
  { id: "quad9-1", name: "Quad9 Primary", ip: "9.9.9.9" },
  { id: "quad9-2", name: "Quad9 Secondary", ip: "149.112.112.112" },
  { id: "opendns-1", name: "OpenDNS Primary", ip: "208.67.222.222" },
  { id: "opendns-2", name: "OpenDNS Secondary", ip: "208.67.220.220" },
  { id: "adguard-1", name: "AdGuard Primary", ip: "94.140.14.14" },
  { id: "adguard-2", name: "AdGuard Secondary", ip: "94.140.15.15" },
  { id: "controld-1", name: "Control D Primary", ip: "76.76.2.0" },
  { id: "controld-2", name: "Control D Secondary", ip: "76.76.10.0" },
  { id: "cleanbrowsing", name: "CleanBrowsing", ip: "185.228.168.9" },
  { id: "comodo", name: "Comodo Secure DNS", ip: "8.26.56.26" },
  { id: "neustar", name: "Vercara UltraDNS", ip: "64.6.64.6" },
];

export interface ResolverCheckResult {
  resolver: ExternalDnsResolverInfo;
  status: "matched" | "pending" | "error";
  records: string[];
  error?: string;
  latencyMs: number;
}

export interface GateCheckResult {
  recordHost: string;
  expectedSubstring: string;
  matchedCount: number;
  totalResolvers: number;
  quorumRequired: number;
  passed: boolean;
  resolvers: ResolverCheckResult[];
  thirdPartyLinks: {
    dnsChecker: string;
    googleDig: string;
    mxToolbox: string;
  };
}

export interface TwoGateVerificationResult {
  gate1: GateCheckResult;
  gate2: GateCheckResult;
  gate1Passed: boolean;
  gate2Passed: boolean;
  allPassed: boolean;
  checkedAt: string;
}

export type TxtLookupFn = (resolverIp: string, recordHost: string) => Promise<string[]>;

export function buildThirdPartyDnsLinks(recordHost: string): {
  dnsChecker: string;
  googleDig: string;
  mxToolbox: string;
} {
  const encoded = encodeURIComponent(recordHost);
  return {
    dnsChecker: `https://dnschecker.org/#TXT/${encoded}`,
    googleDig: `https://toolbox.googleapps.com/apps/dig/#TXT/${encoded}`,
    mxToolbox: `https://mxtoolbox.com/SuperTool.aspx?action=txt%3a${encoded}&run=toolpage`,
  };
}

export async function defaultTxtLookup(resolverIp: string, recordHost: string, timeoutMs = 2500): Promise<string[]> {
  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  resolver.setServers([resolverIp]);
  const timer = new Promise<never>((_, reject) =>
    setTimeout(() => reject(new Error("DNS timeout")), timeoutMs + 250),
  );
  const rows = await Promise.race([resolver.resolveTxt(recordHost), timer]);
  return rows.map((chunks) => chunks.join(""));
}

export async function checkDnsTxtQuorum(input: {
  recordHost: string;
  expectedSubstring: string;
  quorumRequired?: number;
  resolvers?: ExternalDnsResolverInfo[];
  lookupFn?: TxtLookupFn;
}): Promise<GateCheckResult> {
  const resolvers = input.resolvers ?? EXTERNAL_DNS_RESOLVERS;
  const quorumRequired = input.quorumRequired ?? Math.min(12, resolvers.length);
  const lookup = input.lookupFn ?? ((ip, host) => defaultTxtLookup(ip, host));

  const results = await Promise.all(
    resolvers.map(async (resolver): Promise<ResolverCheckResult> => {
      const t0 = Date.now();
      try {
        const records = await lookup(resolver.ip, input.recordHost);
        const matched = records.some((r) => r.includes(input.expectedSubstring));
        return {
          resolver,
          status: matched ? "matched" : "pending",
          records,
          latencyMs: Date.now() - t0,
        };
      } catch (err) {
        return {
          resolver,
          status: "error",
          records: [],
          error: err instanceof Error ? err.message : String(err),
          latencyMs: Date.now() - t0,
        };
      }
    }),
  );

  const matchedCount = results.filter((r) => r.status === "matched").length;
  return {
    recordHost: input.recordHost,
    expectedSubstring: input.expectedSubstring,
    matchedCount,
    totalResolvers: resolvers.length,
    quorumRequired,
    passed: matchedCount >= quorumRequired,
    resolvers: results,
    thirdPartyLinks: buildThirdPartyDnsLinks(input.recordHost),
  };
}

/**
 * Enforce strict two-gate ElysiumX² DNS verification:
 * - Gate 1: _elysiumx2-verify.<root_domain> ownership challenge
 * - Gate 2: _elysiumx2-pqc.<root_domain> PQC child + endpoint firewall anchor
 * Gate 2 is only unlocked after Gate 1 achieves quorum.
 */
export async function checkTwoGateDnsVerification(input: {
  rootDomain: string;
  verifyToken: string;
  childDsaSha3: string;
  epSha3?: string;
  quorumRequired?: number;
  lookupFn?: TxtLookupFn;
}): Promise<TwoGateVerificationResult> {
  const cleanDomain = input.rootDomain.trim().toLowerCase().replace(/^\*\./, "");
  const gate1Host = `_elysiumx2-verify.${cleanDomain}`;
  const gate2Host = `_elysiumx2-pqc.${cleanDomain}`;

  const gate1 = await checkDnsTxtQuorum({
    recordHost: gate1Host,
    expectedSubstring: input.verifyToken,
    quorumRequired: input.quorumRequired,
    lookupFn: input.lookupFn,
  });

  const gate2Expected = input.epSha3
    ? `ep_sha3=${input.epSha3}`
    : `child_dsa_sha3=${input.childDsaSha3}`;

  const gate2Raw = await checkDnsTxtQuorum({
    recordHost: gate2Host,
    expectedSubstring: gate2Expected,
    quorumRequired: input.quorumRequired,
    lookupFn: input.lookupFn,
  });

  // Also ensure child_dsa_sha3 is present when epSha3 was checked
  const gate2Passed =
    gate1.passed &&
    gate2Raw.passed &&
    gate2Raw.resolvers.filter(
      (r) => r.status === "matched" && r.records.some((rec) => rec.includes(input.childDsaSha3)),
    ).length >= gate2Raw.quorumRequired;

  return {
    gate1,
    gate2: {
      ...gate2Raw,
      passed: gate2Passed,
    },
    gate1Passed: gate1.passed,
    gate2Passed,
    allPassed: gate1.passed && gate2Passed,
    checkedAt: new Date().toISOString(),
  };
}

// ---------------------------------------------------------------------------
// v2.0.1 Parallel IPv6 verification (Gate 2): domain AAAA + _elysiumx2-pqc-v6 TXT
// ---------------------------------------------------------------------------

export type AaaaResolverLookupFn = (resolverIp: string, domain: string) => Promise<string[]>;

export async function defaultAaaaResolverLookup(resolverIp: string, domain: string, timeoutMs = 2500): Promise<string[]> {
  const resolver = new Resolver({ timeout: timeoutMs, tries: 1 });
  resolver.setServers([resolverIp]);
  const timer = new Promise<never>((_, reject) =>
    setTimeout(() => reject(new Error("DNS timeout")), timeoutMs + 250),
  );
  return Promise.race([resolver.resolve6(domain), timer]);
}

function canonicalIpForCompare(ip: string): string {
  const clean = ip.trim().toLowerCase().replace(/^\[/, "").replace(/\]$/, "").split("%")[0];
  if (!clean.includes(":")) return clean;
  // Expand IPv6 so 2001:db8::1 and 2001:0db8:0000:...:0001 compare equal
  const halves = clean.split("::");
  if (halves.length > 2) return clean;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const groups = halves.length === 2 ? [...head, ...Array(Math.max(0, 8 - head.length - tail.length)).fill("0"), ...tail] : head;
  if (groups.length !== 8) return clean;
  return groups.map((g) => g.padStart(4, "0")).join(":");
}

export function buildAaaaThirdPartyDnsLinks(domain: string): {
  dnsChecker: string;
  googleDig: string;
  mxToolbox: string;
} {
  const encoded = encodeURIComponent(domain);
  return {
    dnsChecker: `https://dnschecker.org/#AAAA/${encoded}`,
    googleDig: `https://toolbox.googleapps.com/apps/dig/#AAAA/${encoded}`,
    mxToolbox: `https://mxtoolbox.com/SuperTool.aspx?action=aaaa%3a${encoded}&run=toolpage`,
  };
}

export interface Ipv6GateCheckResult {
  enabled: true;
  aaaa: GateCheckResult;
  txtV6: GateCheckResult;
  boundIpv6: string[];
  tcp6Ports: number[];
  ipv6Sha3: string;
  aaaaPassed: boolean;
  txtV6Passed: boolean;
  passed: boolean;
}

/**
 * Parallel IPv6 Gate 2 verification:
 *  - the domain's AAAA record(s) must include the bound IPv6 address(es) across a resolver quorum
 *  - _elysiumx2-pqc-v6.<root_domain> TXT must carry ipv6_sha3 + child_dsa_sha3 across a resolver quorum
 */
export async function checkIpv6ParallelVerification(input: {
  rootDomain: string;
  boundIpv6: string[];
  tcp6Ports: number[];
  ipv6Sha3: string;
  childDsaSha3: string;
  quorumRequired?: number;
  lookupFn?: TxtLookupFn;
  aaaaLookupFn?: AaaaResolverLookupFn;
}): Promise<Ipv6GateCheckResult> {
  const cleanDomain = input.rootDomain.trim().toLowerCase().replace(/^\*\./, "");
  const v6Host = `_elysiumx2-pqc-v6.${cleanDomain}`;
  const resolvers = EXTERNAL_DNS_RESOLVERS;
  const quorumRequired = input.quorumRequired ?? Math.min(12, resolvers.length);
  const bound = input.boundIpv6.map(canonicalIpForCompare);
  const aaaaLookup = input.aaaaLookupFn ?? ((ip, d) => defaultAaaaResolverLookup(ip, d));

  const aaaaResults = await Promise.all(
    resolvers.map(async (resolver): Promise<ResolverCheckResult> => {
      const t0 = Date.now();
      try {
        const records = await aaaaLookup(resolver.ip, cleanDomain);
        const canon = records.map(canonicalIpForCompare);
        // Every bound IPv6 must be published in AAAA (bound CIDRs match on their base address)
        const matched = bound.length > 0 && bound.every((b) => canon.includes(b.split("/")[0]));
        return { resolver, status: matched ? "matched" : "pending", records, latencyMs: Date.now() - t0 };
      } catch (err) {
        return {
          resolver,
          status: "error",
          records: [],
          error: err instanceof Error ? err.message : String(err),
          latencyMs: Date.now() - t0,
        };
      }
    }),
  );
  const aaaaMatched = aaaaResults.filter((r) => r.status === "matched").length;
  const aaaa: GateCheckResult = {
    recordHost: cleanDomain,
    expectedSubstring: "AAAA " + input.boundIpv6.join(", "),
    matchedCount: aaaaMatched,
    totalResolvers: resolvers.length,
    quorumRequired,
    passed: aaaaMatched >= quorumRequired,
    resolvers: aaaaResults,
    thirdPartyLinks: buildAaaaThirdPartyDnsLinks(cleanDomain),
  };

  const txtRaw = await checkDnsTxtQuorum({
    recordHost: v6Host,
    expectedSubstring: `ipv6_sha3=${input.ipv6Sha3}`,
    quorumRequired,
    lookupFn: input.lookupFn,
  });
  const txtV6Passed =
    txtRaw.passed &&
    txtRaw.resolvers.filter(
      (r) => r.status === "matched" && r.records.some((rec) => rec.includes(input.childDsaSha3)),
    ).length >= txtRaw.quorumRequired;

  return {
    enabled: true,
    aaaa,
    txtV6: { ...txtRaw, passed: txtV6Passed },
    boundIpv6: input.boundIpv6,
    tcp6Ports: input.tcp6Ports,
    ipv6Sha3: input.ipv6Sha3,
    aaaaPassed: aaaa.passed,
    txtV6Passed,
    passed: aaaa.passed && txtV6Passed,
  };
}
