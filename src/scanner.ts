import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { Finding, ScannedTool, runAllRules, severityScore, Severity } from "./rules.js";

export interface ScanTarget {
  command: string;
  args: string[];
  env?: Record<string, string>;
}

export interface ScanResult {
  serverName: string;
  toolCount: number;
  tools: ScannedTool[];
  findings: Finding[];
  score: number;
  riskLevel: Severity | "clean";
}

export function riskLevelForScore(score: number): Severity | "clean" {
  if (score === 0) return "clean";
  if (score < 5) return "low";
  if (score < 12) return "medium";
  if (score < 25) return "high";
  return "critical";
}

export async function scanServer(target: ScanTarget): Promise<ScanResult> {
  const transport = new StdioClientTransport({
    command: target.command,
    args: target.args,
    env: target.env,
  });

  const client = new Client(
    { name: "bastion-mcp-scanner", version: "0.1.0" },
    { capabilities: {} },
  );

  await client.connect(transport);

  let serverName = target.command;
  try {
    const serverInfo = client.getServerVersion?.();
    if (serverInfo?.name) serverName = serverInfo.name;
  } catch {
    // not fatal — fall back to the launch command as the label
  }

  const toolsResponse = await client.listTools();
  const tools: ScannedTool[] = toolsResponse.tools.map((t) => ({
    name: t.name,
    description: t.description,
    inputSchema: t.inputSchema,
  }));

  await client.close();

  const findings = runAllRules(tools);
  const score = severityScore(findings);

  return {
    serverName,
    toolCount: tools.length,
    tools,
    findings,
    score,
    riskLevel: riskLevelForScore(score),
  };
}
