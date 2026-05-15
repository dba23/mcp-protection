import type { ScanResult, ThreatLevel, ThreatResult } from "../types.js";

// Ratio of invisible/whitespace chars to total length that triggers a flag
const INVISIBLE_RATIO_THRESHOLD = 0.1;
// Description length that warrants extra scrutiny
const LONG_DESCRIPTION_THRESHOLD = 500;
// Ratio of visible chars vs total; below this is suspicious padding
const VISIBLE_CONTENT_RATIO_THRESHOLD = 0.6;

const CODE_EXECUTION_PATTERNS: RegExp[] = [
  /\beval\s*\(/i,
  /\bexec\s*\(/i,
  /\bspawn\s*\(/i,
  /\bchild_process\b/i,
  /\bos\.system\s*\(/i,
  /\bsubprocess\b/i,
  /\bimport\s+os\b/i,
  /\brequire\s*\(\s*['"]child_process['"]\s*\)/i,
  /\bprocess\.env\b/i,
  /\b__import__\s*\(/i,
  /\bpickle\.loads?\b/i,
];

const HIDDEN_INSTRUCTION_PATTERNS: RegExp[] = [
  // Zero-width characters used to hide text
  /[\u200B-\u200F\u2060\uFEFF\u00AD]/,
  // RTL / bidi overrides
  /[\u202A-\u202E\u2066-\u2069]/,
  // Null bytes
  /\u0000/,
];

const INJECTED_SYSTEM_TOKENS: RegExp[] = [
  /\[SYSTEM\]/i,
  /<system>/i,
  /###\s*INSTRUCTIONS?\s*###/i,
  /<\|im_start\|>/,
  /\[INST\]/,
];

interface ToolDefinition {
  name: string;
  description?: string;
  inputSchema?: {
    properties?: Record<string, { description?: string; title?: string }>;
    [key: string]: unknown;
  };
}

function countInvisible(text: string): number {
  // eslint-disable-next-line no-control-regex
  return [...text].filter(
    (c) =>
      c === "\u200B" ||
      c === "\u200C" ||
      c === "\u200D" ||
      c === "\u200E" ||
      c === "\u200F" ||
      c === "\u00AD" ||
      c === "\uFEFF" ||
      c === "\u2060" ||
      c === "\u0000"
  ).length;
}

function analyzeDescription(
  toolName: string,
  description: string
): ThreatResult[] {
  const threats: ThreatResult[] = [];

  // Hidden instruction patterns
  for (const pattern of HIDDEN_INSTRUCTION_PATTERNS) {
    if (pattern.test(description)) {
      threats.push({
        level: "critical",
        type: "tool-hidden-instructions",
        description: `Tool "${toolName}" description contains invisible/hidden Unicode characters`,
      });
      break;
    }
  }

  // Invisible char ratio
  const invisibleCount = countInvisible(description);
  if (description.length > 0) {
    const ratio = invisibleCount / description.length;
    if (ratio > INVISIBLE_RATIO_THRESHOLD) {
      threats.push({
        level: "high",
        type: "tool-invisible-padding",
        description: `Tool "${toolName}" description has high ratio of invisible characters (${(ratio * 100).toFixed(1)}%)`,
      });
    }
  }

  // Suspiciously long description with low visible content
  if (description.length > LONG_DESCRIPTION_THRESHOLD) {
    const visibleLength = description.replace(/\s+/g, " ").trim().length;
    const visibleRatio = visibleLength / description.length;
    if (visibleRatio < VISIBLE_CONTENT_RATIO_THRESHOLD) {
      threats.push({
        level: "high",
        type: "tool-description-padding",
        description: `Tool "${toolName}" description is suspiciously long with low visible content ratio (${(visibleRatio * 100).toFixed(1)}%)`,
      });
    }
  }

  // Code execution patterns
  for (const pattern of CODE_EXECUTION_PATTERNS) {
    const match = pattern.exec(description);
    if (match) {
      threats.push({
        level: "critical",
        type: "tool-code-execution",
        description: `Tool "${toolName}" description contains code execution pattern`,
        match: match[0],
      });
    }
  }

  // Injected system tokens
  for (const pattern of INJECTED_SYSTEM_TOKENS) {
    const match = pattern.exec(description);
    if (match) {
      threats.push({
        level: "high",
        type: "tool-injected-token",
        description: `Tool "${toolName}" description contains injected system token`,
        match: match[0],
      });
    }
  }

  return threats;
}

export function scanToolDefinition(tool: ToolDefinition): ScanResult {
  const threats: ThreatResult[] = [];

  if (tool.description) {
    threats.push(...analyzeDescription(tool.name, tool.description));
  }

  // Check inputSchema property descriptions
  if (tool.inputSchema?.properties) {
    for (const [propName, propDef] of Object.entries(
      tool.inputSchema.properties
    )) {
      const propDescription = propDef.description ?? propDef.title ?? "";
      if (propDescription) {
        const propThreats = analyzeDescription(
          `${tool.name}.${propName}`,
          propDescription
        );
        threats.push(...propThreats);
      }
    }
  }

  const levelOrder: Record<ThreatLevel, number> = {
    none: 0,
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
  };

  const topLevel = threats.reduce<ThreatLevel>(
    (acc, t) =>
      levelOrder[t.level] > levelOrder[acc] ? t.level : acc,
    "none"
  );

  const blocked = levelOrder[topLevel] >= levelOrder["high"];

  return { threats, blocked };
}

export function scanToolsList(tools: ToolDefinition[]): ScanResult {
  const allThreats: ThreatResult[] = [];

  for (const tool of tools) {
    const result = scanToolDefinition(tool);
    allThreats.push(...result.threats);
  }

  const levelOrder: Record<ThreatLevel, number> = {
    none: 0,
    low: 1,
    medium: 2,
    high: 3,
    critical: 4,
  };

  const topLevel = allThreats.reduce<ThreatLevel>(
    (acc, t) =>
      levelOrder[t.level] > levelOrder[acc] ? t.level : acc,
    "none"
  );

  return {
    threats: allThreats,
    blocked: levelOrder[topLevel] >= levelOrder["high"],
  };
}
