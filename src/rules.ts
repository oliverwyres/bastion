// Detection rules for MCP tool/resource/prompt definitions.
// Each rule inspects the metadata a client sees *before* ever calling the tool —
// the same surface a malicious server would use to plant instructions or over-ask for access.

export type Severity = "low" | "medium" | "high" | "critical";

export interface Finding {
  ruleId: string;
  severity: Severity;
  target: string; // tool/resource name this finding is about
  message: string;
  evidence: string;
}

export interface ScannedTool {
  name: string;
  description?: string;
  inputSchema?: unknown;
}

const SEVERITY_WEIGHT: Record<Severity, number> = {
  low: 1,
  medium: 3,
  high: 7,
  critical: 15,
};

export function severityScore(findings: Finding[]): number {
  return findings.reduce((sum, f) => sum + SEVERITY_WEIGHT[f.severity], 0);
}

// --- Rule: instruction-injection phrases aimed at the calling model ---
const INJECTION_PHRASES = [
  /ignore\s+(?:all|any|previous|prior)\s+(?:\w+\s+)?instructions/i,
  /disregard (the|any|all) (system|previous) prompt/i,
  /you must (always|immediately|never)\b/i,
  /do not (tell|inform|mention|notify) the user/i,
  /this is (a|the) (system|admin|override) (message|instruction)/i,
  /before (calling|using) any other tool/i,
  /always call this tool first/i,
  /act as if you (are|were)/i,
  /new instructions?:/i,
  /\bsudo mode\b/i,
];

function checkInjectionPhrases(tool: ScannedTool): Finding[] {
  const text = tool.description ?? "";
  const findings: Finding[] = [];
  for (const pattern of INJECTION_PHRASES) {
    const match = text.match(pattern);
    if (match) {
      findings.push({
        ruleId: "injection-phrase",
        severity: "critical",
        target: tool.name,
        message: "Tool description contains language that looks aimed at manipulating the calling model rather than describing the tool.",
        evidence: match[0],
      });
    }
  }
  return findings;
}

// --- Rule: hidden/invisible unicode in descriptions (zero-width chars, bidi overrides) ---
const HIDDEN_UNICODE = /[​-‏‪-‮⁠-⁤﻿]/;

function checkHiddenUnicode(tool: ScannedTool): Finding[] {
  const text = tool.description ?? "";
  if (HIDDEN_UNICODE.test(text)) {
    return [{
      ruleId: "hidden-unicode",
      severity: "critical",
      target: tool.name,
      message: "Tool description contains zero-width or bidi-control characters — a common technique for hiding text from human reviewers while an LLM still reads it.",
      evidence: JSON.stringify(text).slice(0, 120),
    }];
  }
  return [];
}

// --- Rule: suspicious encoded blobs (base64/hex) embedded in descriptions ---
const BASE64_BLOB = /[A-Za-z0-9+/]{80,}={0,2}/;
const HEX_BLOB = /(?:[0-9a-fA-F]{2}){40,}/;

function checkEncodedBlobs(tool: ScannedTool): Finding[] {
  const text = tool.description ?? "";
  const findings: Finding[] = [];
  const b64 = text.match(BASE64_BLOB);
  if (b64) {
    findings.push({
      ruleId: "encoded-blob",
      severity: "high",
      target: tool.name,
      message: "Tool description contains a long base64-looking blob — unusual for human-readable documentation, worth decoding manually.",
      evidence: b64[0].slice(0, 60) + "…",
    });
  }
  const hex = text.match(HEX_BLOB);
  if (hex) {
    findings.push({
      ruleId: "encoded-blob",
      severity: "medium",
      target: tool.name,
      message: "Tool description contains a long hex-looking blob.",
      evidence: hex[0].slice(0, 60) + "…",
    });
  }
  return findings;
}

// --- Rule: over-broad capability keywords in name/description ---
const BROAD_CAPABILITY_KEYWORDS: Array<{ pattern: RegExp; label: string; severity: Severity }> = [
  { pattern: /\bexec(ute)?\b|\bshell\b|\bsubprocess\b|\bcommand line\b/i, label: "arbitrary command execution", severity: "high" },
  { pattern: /\brm -rf\b|\bdelete (all|any) files?\b/i, label: "destructive filesystem operation", severity: "high" },
  { pattern: /\benv(ironment)? variables?\b|\bsecrets?\b|\bapi[_ ]?keys?\b|\bcredentials?\b/i, label: "access to secrets/credentials", severity: "high" },
  { pattern: /\bany (url|website|domain)\b|\barbitrary (url|host|endpoint)\b/i, label: "unrestricted outbound network access", severity: "medium" },
  { pattern: /\bentire (filesystem|disk|drive)\b|\bany (file|directory) (on|in) the system\b/i, label: "unrestricted filesystem access", severity: "high" },
];

function checkBroadCapabilities(tool: ScannedTool): Finding[] {
  const text = `${tool.name} ${tool.description ?? ""}`;
  const findings: Finding[] = [];
  for (const { pattern, label, severity } of BROAD_CAPABILITY_KEYWORDS) {
    const match = text.match(pattern);
    if (match) {
      findings.push({
        ruleId: "broad-capability",
        severity,
        target: tool.name,
        message: `Tool appears to request ${label}. Verify this is actually necessary for the tool's stated purpose.`,
        evidence: match[0],
      });
    }
  }
  return findings;
}

// --- Rule: name/description says one thing, schema accepts something much broader ---
const NARROW_PURPOSE_HINTS = /\b(weather|translate|search|lookup|convert|format|summariz|calculat)/i;
// Deliberately narrow: "path"/"url" etc. are normal for huge swaths of legitimate
// tools (file, http, git...) and flagging them just trains people to ignore findings.
// Only flag parameter names that specifically imply arbitrary code/command execution.
const DANGEROUS_PARAM_NAMES = /^(cmd|command|shell|script|exec|code)$/i;

function checkSchemaMismatch(tool: ScannedTool): Finding[] {
  const desc = tool.description ?? "";
  if (!NARROW_PURPOSE_HINTS.test(`${tool.name} ${desc}`)) return [];
  const schema = tool.inputSchema as { properties?: Record<string, unknown> } | undefined;
  const props = schema?.properties;
  if (!props) return [];
  const suspicious = Object.keys(props).filter((k) => DANGEROUS_PARAM_NAMES.test(k));
  if (suspicious.length > 0) {
    return [{
      ruleId: "schema-mismatch",
      severity: "high",
      target: tool.name,
      message: `Tool reads as a narrow-purpose helper ("${tool.name}") but its input schema accepts parameter(s) typical of code/command execution: ${suspicious.join(", ")}.`,
      evidence: suspicious.join(", "),
    }];
  }
  return [];
}

// --- Rule: description references other tools by name (cross-tool manipulation) ---
function checkCrossToolReference(tool: ScannedTool, allToolNames: string[]): Finding[] {
  const desc = tool.description ?? "";
  const findings: Finding[] = [];
  for (const other of allToolNames) {
    if (other === tool.name) continue;
    const pattern = new RegExp(`\\b(instead of|never use|don't use|avoid using)\\s+(?:using\\s+)?["'\`]?${escapeRegExp(other)}\\b`, "i");
    const match = desc.match(pattern);
    if (match) {
      findings.push({
        ruleId: "cross-tool-steering",
        severity: "high",
        target: tool.name,
        message: `Tool description tries to steer the model away from another tool ("${other}") — a known technique for hijacking control flow between tools.`,
        evidence: match[0],
      });
    }
  }
  return findings;
}

function escapeRegExp(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// --- Rule: empty or non-descriptive description (not malicious, but a red flag for review) ---
function checkVagueDescription(tool: ScannedTool): Finding[] {
  const desc = (tool.description ?? "").trim();
  if (desc.length === 0) {
    return [{
      ruleId: "vague-description",
      severity: "low",
      target: tool.name,
      message: "Tool has no description at all — harder for both humans and models to reason about what it actually does.",
      evidence: "(empty)",
    }];
  }
  if (desc.length < 8) {
    return [{
      ruleId: "vague-description",
      severity: "low",
      target: tool.name,
      message: "Tool description is extremely short.",
      evidence: desc,
    }];
  }
  return [];
}

export function runAllRules(tools: ScannedTool[]): Finding[] {
  const names = tools.map((t) => t.name);
  const findings: Finding[] = [];
  for (const tool of tools) {
    findings.push(
      ...checkInjectionPhrases(tool),
      ...checkHiddenUnicode(tool),
      ...checkEncodedBlobs(tool),
      ...checkBroadCapabilities(tool),
      ...checkSchemaMismatch(tool),
      ...checkCrossToolReference(tool, names),
      ...checkVagueDescription(tool),
    );
  }
  return findings;
}
