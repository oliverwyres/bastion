import chalk from "chalk";
import { ScanResult } from "./scanner.js";
import { Severity } from "./rules.js";

const SEVERITY_COLOR: Record<Severity, (s: string) => string> = {
  low: chalk.gray,
  medium: chalk.yellow,
  high: chalk.hex("#ff8800"),
  critical: chalk.red.bold,
};

const RISK_BADGE: Record<ScanResult["riskLevel"], string> = {
  clean: chalk.bgGreen.black(" CLEAN "),
  low: chalk.bgGray.white(" LOW "),
  medium: chalk.bgYellow.black(" MEDIUM "),
  high: chalk.bgHex("#ff8800").black(" HIGH "),
  critical: chalk.bgRed.white.bold(" CRITICAL "),
};

export function printReport(result: ScanResult): void {
  const line = chalk.dim("─".repeat(60));

  console.log();
  console.log(chalk.bold.cyan("  BASTION") + chalk.dim("  ·  MCP server security scan"));
  console.log(line);
  console.log(`  Server:      ${chalk.bold(result.serverName)}`);
  console.log(`  Tools found: ${result.toolCount}`);
  console.log(`  Risk score:  ${result.score}   ${RISK_BADGE[result.riskLevel]}`);
  console.log(line);

  if (result.findings.length === 0) {
    console.log(chalk.green("  No issues detected across " + result.toolCount + " tool(s)."));
    console.log();
    return;
  }

  const bySeverityOrder: Severity[] = ["critical", "high", "medium", "low"];
  const grouped = new Map<Severity, typeof result.findings>();
  for (const sev of bySeverityOrder) grouped.set(sev, []);
  for (const f of result.findings) grouped.get(f.severity)!.push(f);

  for (const sev of bySeverityOrder) {
    const findings = grouped.get(sev)!;
    if (findings.length === 0) continue;
    console.log();
    console.log(`  ${SEVERITY_COLOR[sev](sev.toUpperCase())} ${chalk.dim(`(${findings.length})`)}`);
    for (const f of findings) {
      console.log(`    ${chalk.bold(f.target)} ${chalk.dim("[" + f.ruleId + "]")}`);
      console.log(`      ${f.message}`);
      console.log(`      ${chalk.dim("evidence:")} ${chalk.italic(truncate(f.evidence, 100))}`);
    }
  }

  console.log();
  console.log(line);
  console.log(
    chalk.dim("  Findings are heuristic signals, not proof of malice. Review flagged tools before trusting them.")
  );
  console.log();
}

function truncate(s: string, max: number): string {
  return s.length > max ? s.slice(0, max) + "…" : s;
}
