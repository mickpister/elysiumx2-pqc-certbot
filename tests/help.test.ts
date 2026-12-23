import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { HELP_TOPICS, WIKI_URL, WIKI_PAGES_URL, renderCliHelp, renderGuiHelpDrawer } from "../src/help.js";
import { renderWizardHtml } from "../src/wizard-ui.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cliSource = path.join(root, "src", "cli.ts");

function runCli(args: string[]): { stdout: string; status: number } {
  try {
    const stdout = execFileSync(process.execPath, [path.join(root, "node_modules", ".bin", "vite-node"), cliSource, ...args], {
      cwd: root,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return { stdout, status: 0 };
  } catch (err) {
    const e = err as { stdout?: string; status?: number };
    return { stdout: e.stdout ?? "", status: e.status ?? 1 };
  }
}

// Patterns are assembled from parts so this test file itself contains no forbidden literal.
const FORBIDDEN = [
  new RegExp(["a", "cme"].join(""), "i"),
  new RegExp(["sha", "512"].join("-"), "i"),
  new RegExp(["md6", "128"].join("-"), "i"),
  new RegExp(["50", "rounds"].join(" "), "i"),
  new RegExp("\b" + ["x", "50"].join("") + "\b", "i"),
];

function expectClean(text: string): void {
  for (const re of FORBIDDEN) expect(text).not.toMatch(re);
}

describe("Built-in CLI help", () => {
  it("--help prints the exhaustive plain-English reference", () => {
    const out = renderCliHelp();
    expect(out).toContain("Help & Plain-English Guide");
    expect(out).toContain("WHAT IS THIS?");
    for (const cmd of ["wizard", "detect", "wrap", "serve", "verify", "tls13-compat"]) expect(out).toContain(cmd);
    for (const flag of ["--port", "--state-dir", "--cert", "--upstream", "--socket", "--ips", "--ports", "--kem", "--json", "--help, -h"]) {
      expect(out).toContain(flag);
    }
    for (const topic of HELP_TOPICS) expect(out).toContain("help " + topic);
    expect(out).toContain(WIKI_URL);
  });

  it("renders every topic and reports unknown topics", () => {
    for (const topic of HELP_TOPICS) {
      const out = renderCliHelp(topic);
      expect(out).toContain("TOPIC: " + topic);
      expect(out).toContain(WIKI_URL);
    }
    expect(renderCliHelp("nonsense")).toContain("Unknown help topic: nonsense");
    expect(renderCliHelp("shield")).toContain("TOPIC: port-shield");
  });

  it("CLI entry point answers --help, -h, help <topic>, --help <topic> and <command> --help", () => {
    const long = runCli(["--help"]);
    expect(long.status).toBe(0);
    expect(long.stdout).toContain("COMMANDS (what you can type)");
    const short = runCli(["-h"]);
    expect(short.status).toBe(0);
    expect(short.stdout).toContain("HELP TOPICS");
    expect(runCli(["help", "port-shield"]).stdout).toContain("TOPIC: port-shield");
    expect(runCli(["--help", "ipfs"]).stdout).toContain("TOPIC: ipfs");
    expect(runCli(["-h", "firewall"]).stdout).toContain("TOPIC: firewall");
    expect(runCli(["verify", "--help"]).stdout).toContain("TOPIC: status");
    expect(runCli(["wizard", "-h"]).stdout).toContain("TOPIC: setup");
  });
});

describe("Built-in GUI Help drawer", () => {
  const html = renderWizardHtml({
    mode: "first-run",
    port: 9598,
    dnsTimeoutSeconds: 7200,
    scrubTimeoutSeconds: 450,
    modifyUploadTimeoutSeconds: 150,
  });
  const modifyHtml = renderWizardHtml({
    mode: "modify",
    port: 9612,
    dnsTimeoutSeconds: 7200,
    scrubTimeoutSeconds: 450,
    modifyUploadTimeoutSeconds: 150,
  });

  it("is present in first-run and modify wizard HTML", () => {
    for (const h of [html, modifyHtml]) {
      expect(h).toContain('id="ex2helpDrawer"');
      expect(h).toContain("Help &amp; Plain-English Guide");
      expect(h).toContain('id="ex2helpSearch"');
    }
  });

  it("contains every tabbed section and the Wiki links", () => {
    const drawer = renderGuiHelpDrawer();
    for (const title of [
      "Quick Start",
      "ElysiumX² Port Shield",
      "IPFS Cybersecurity Lock",
      "IPv6 &amp; Endpoint Firewall",
      "TLS 1.3 Reverse Compatibility",
      "Offline Key Custody",
    ]) {
      expect(drawer).toContain(title);
    }
    expect(drawer).toContain(WIKI_PAGES_URL + "/150-Questions-and-Answers.md");
    expect(drawer).toContain('target="_blank"');
  });
});

describe("Forbidden-term scrub", () => {
  it("has 0 forbidden terms in help, GUI, source and docs", () => {
    expectClean(renderCliHelp());
    for (const topic of HELP_TOPICS) expectClean(renderCliHelp(topic));
    expectClean(renderGuiHelpDrawer());
    const files: string[] = [];
    const walk = (dir: string) => {
      if (!fs.existsSync(dir)) return;
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const p = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(p);
        else if (/\.(ts|md|json|yml)$/.test(entry.name)) files.push(p);
      }
    };
    walk(path.join(root, "src"));
    walk(path.join(root, "docs"));
    for (const f of fs.readdirSync(root)) if (f.endsWith(".md")) files.push(path.join(root, f));
    expect(files.length).toBeGreaterThan(5);
    for (const f of files) {
      const text = fs.readFileSync(f, "utf8");
      for (const re of FORBIDDEN) {
        if (re.test(text)) throw new Error("Forbidden term " + re + " in " + path.relative(root, f));
      }
    }
  });
});
