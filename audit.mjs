#!/usr/bin/env node
/**
 * audit-cli — AI Smart Contract Auditor
 *
 * Usage:
 *   node audit.mjs <address> [--chain ethereum|base|arbitrum|optimism]
 *   node audit.mjs <file.sol>
 *   node audit.mjs <github-url>
 *   node audit.mjs <directory> --dir
 *
 * Output: Markdown audit report to stdout (pipe to file with > report.md)
 */

import { readFileSync, readdirSync, statSync, existsSync } from "fs";
import { join, extname } from "path";
import { scanSource } from "./src/patterns.mjs";
import { generateReport } from "./src/report.mjs";
import { fetchContractSource, fetchFromGitHub } from "./src/fetch-contract.mjs";

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0) {
    console.error("Usage: node audit.mjs <address|file.sol|github-url|directory> [--chain chain] [--dir]");
    process.exit(1);
  }

  const target = args[0];
  const chainIdx = args.indexOf("--chain");
  const chain = chainIdx !== -1 ? args[chainIdx + 1] : "ethereum";
  const isDir = args.includes("--dir");

  let sources = [];

  if (target.startsWith("0x") && target.length === 42) {
    // On-chain contract
    console.error(`Fetching contract ${target} from ${chain}...`);
    sources = await fetchContractSource(target, chain);
  } else if (target.startsWith("https://github.com")) {
    // GitHub URL
    console.error(`Fetching from GitHub: ${target}`);
    sources = await fetchFromGitHub(target);
  } else if (isDir || (existsSync(target) && statSync(target).isDirectory())) {
    // Directory of .sol files
    console.error(`Scanning directory: ${target}`);
    sources = scanDirectory(target);
  } else if (existsSync(target)) {
    // Local file
    console.error(`Scanning file: ${target}`);
    sources = [{ name: target, source: readFileSync(target, "utf-8") }];
  } else {
    console.error(`Error: Cannot resolve target "${target}". Provide an address, file, URL, or directory.`);
    process.exit(1);
  }

  console.error(`Found ${sources.length} source file(s). Analyzing...`);

  const allFindings = [];
  for (const src of sources) {
    const findings = scanSource(src.source, src.name);
    allFindings.push(...findings);
  }

  const report = generateReport(allFindings, { target, chain });
  console.log(report);

  // Summary to stderr
  const critical = allFindings.filter(f => f.severity === "CRITICAL").length;
  const high = allFindings.filter(f => f.severity === "HIGH").length;
  console.error(`\nDone. ${allFindings.length} findings (${critical} critical, ${high} high)`);
}

function scanDirectory(dir) {
  const sources = [];
  const entries = readdirSync(dir, { withFileTypes: true });

  for (const entry of entries) {
    const fullPath = join(dir, entry.name);
    if (entry.isDirectory() && !entry.name.startsWith(".") && entry.name !== "node_modules" && entry.name !== "lib") {
      sources.push(...scanDirectory(fullPath));
    } else if (entry.isFile() && extname(entry.name) === ".sol") {
      sources.push({
        name: fullPath,
        source: readFileSync(fullPath, "utf-8"),
      });
    }
  }

  return sources;
}

main().catch(err => {
  console.error(`Error: ${err.message}`);
  process.exit(1);
});
