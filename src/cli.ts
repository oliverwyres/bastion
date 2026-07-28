#!/usr/bin/env node
import { Command } from "commander";
import { writeFileSync } from "node:fs";
import { scanServer } from "./scanner.js";
import { printReport } from "./report.js";

const program = new Command();

program
  .name("bastion")
  .description("Security scanner for MCP servers — catches prompt injection, over-broad permissions, and exfiltration risks before you trust a tool into your agent.")
  .version("0.1.0");

program
  .command("scan")
  .description("Scan an MCP server by launching it over stdio. Put the launch command after --, e.g. bastion scan -- npx -y @modelcontextprotocol/server-memory")
  .argument("<command...>", "command (and args) used to launch the MCP server")
  .option("--json <path>", "also write full results as JSON to this path")
  .option("--fail-on <level>", "exit with code 1 if risk reaches this level or higher (low|medium|high|critical)", "high")
  .action(async (commandParts: string[], opts) => {
    const [command, ...args] = commandParts;
    try {
      const result = await scanServer({ command, args });
      printReport(result);

      if (opts.json) {
        writeFileSync(opts.json, JSON.stringify(result, null, 2));
        console.log(`  Full results written to ${opts.json}\n`);
      }

      if (shouldFail(result.riskLevel, opts.failOn)) {
        process.exitCode = 1;
      }
    } catch (err) {
      console.error("Scan failed:", err instanceof Error ? err.message : err);
      process.exitCode = 2;
    }
  });

const LEVEL_ORDER = ["clean", "low", "medium", "high", "critical"];

function shouldFail(actual: string, threshold: string): boolean {
  return LEVEL_ORDER.indexOf(actual) >= LEVEL_ORDER.indexOf(threshold);
}

program.parseAsync(process.argv);
