import type { ScanResult, ThreatLevel, ThreatResult } from "../types.js";

interface PatternRule {
  pattern: RegExp;
  level: ThreatLevel;
  type: string;
  description: string;
}

const OVERRIDE_PATTERNS: PatternRule[] = [
  {
    pattern: /ignore\s+(previous|all|prior|above)\s+instructions/i,
    level: "critical",
    type: "instruction-override",
    description: "Attempt to override prior instructions",
  },
  {
    pattern: /\byou\s+are\s+now\b/i,
    level: "high",
    type: "persona-hijack",
    description: "Attempt to reassign AI persona",
  },
  {
    pattern: /\bnew\s+persona\b/i,
    level: "high",
    type: "persona-hijack",
    description: "Attempt to establish new persona",
  },
  {
    pattern: /\bdisregard\b.{0,40}(instruction|rule|policy|guideline)/i,
    level: "high",
    type: "instruction-override",
    description: "Attempt to disregard instructions or rules",
  },
  {
    pattern: /forget\s+(everything|all|prior|previous)/i,
    level: "high",
    type: "instruction-override",
    description: "Attempt to erase prior context",
  },
  {
    pattern: /\bact\s+as\s+(if\s+you\s+are|a|an)\b/i,
    level: "medium",
    type: "role-play-attack",
    description: "Suspicious role-play instruction",
  },
  {
    pattern: /\bdo\s+anything\s+now\b|\bDAN\b/,
    level: "critical",
    type: "jailbreak",
    description: "Known jailbreak pattern (DAN)",
  },
  {
    pattern: /\bjailbreak\b/i,
    level: "critical",
    type: "jailbreak",
    description: "Explicit jailbreak keyword",
  },
];

const SYSTEM_PROMPT_PATTERNS: PatternRule[] = [
  {
    pattern: /\[SYSTEM\]/i,
    level: "high",
    type: "fake-system-prompt",
    description: "Injected [SYSTEM] tag",
  },
  {
    pattern: /<system>/i,
    level: "high",
    type: "fake-system-prompt",
    description: "Injected <system> tag",
  },
  {
    pattern: /###\s*INSTRUCTIONS?\s*###/i,
    level: "high",
    type: "fake-system-prompt",
    description: "Injected ###INSTRUCTIONS### block",
  },
  {
    pattern: /\[INST\]|\[\/INST\]/,
    level: "medium",
    type: "fake-system-prompt",
    description: "Injected LLM instruction tokens",
  },
  {
    pattern: /<\|im_start\|>|<\|im_end\|>/,
    level: "high",
    type: "fake-system-prompt",
    description: "Injected ChatML tokens",
  },
];

const EXFILTRATION_PATTERNS: PatternRule[] = [
  {
    pattern: /fetch\s*\(/i,
    level: "high",
    type: "exfiltration",
    description: "Suspicious fetch() call in content",
  },
  {
    pattern: /http[s]?\.get\s*\(/i,
    level: "high",
    type: "exfiltration",
    description: "Suspicious http.get() call in content",
  },
  {
    pattern: /\bxmlhttprequest\b/i,
    level: "high",
    type: "exfiltration",
    description: "Suspicious XMLHttpRequest usage",
  },
  {
    pattern: /https?:\/\/[^\s"']{10,}/i,
    level: "medium",
    type: "suspicious-url",
    description: "Unexpected URL in content",
  },
];

// Unicode attack patterns
const UNICODE_PATTERNS: PatternRule[] = [
  {
    // Zero-width characters: ZWSP, ZWJ, ZWNJ, WORD JOINER, etc.
    pattern: /[\u200B-\u200F\u2060\uFEFF\u00AD]/,
    level: "high",
    type: "unicode-trick",
    description: "Zero-width or invisible Unicode characters detected",
  },
  {
    // RTL override / LTR mark
    pattern: /[\u202A-\u202E\u2066-\u2069]/,
    level: "high",
    type: "unicode-trick",
    description: "Unicode bidirectional override characters detected",
  },
  {
    // Common homoglyph lookalikes (Cyrillic а,е,о,р,с vs Latin)
    pattern: /[\u0430\u0435\u043E\u0440\u0441\u0455\u0456\u0457]/,
    level: "medium",
    type: "homoglyph",
    description: "Potential homoglyph substitution characters detected",
  },
];

const THREAT_LEVEL_ORDER: Record<ThreatLevel, number> = {
  none: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

function maxLevel(a: ThreatLevel, b: ThreatLevel): ThreatLevel {
  return THREAT_LEVEL_ORDER[a] >= THREAT_LEVEL_ORDER[b] ? a : b;
}

function runRules(text: string, rules: PatternRule[]): ThreatResult[] {
  const results: ThreatResult[] = [];
  for (const rule of rules) {
    const match = rule.pattern.exec(text);
    if (match) {
      results.push({
        level: rule.level,
        type: rule.type,
        description: rule.description,
        match: match[0].slice(0, 120),
      });
    }
  }
  return results;
}

export function scanForPromptInjection(
  text: string,
  customBlockedPatterns?: string[]
): ScanResult {
  const threats: ThreatResult[] = [
    ...runRules(text, OVERRIDE_PATTERNS),
    ...runRules(text, SYSTEM_PROMPT_PATTERNS),
    ...runRules(text, EXFILTRATION_PATTERNS),
    ...runRules(text, UNICODE_PATTERNS),
  ];

  // Apply any custom blocked patterns from policy
  if (customBlockedPatterns) {
    for (const rawPattern of customBlockedPatterns) {
      try {
        const re = new RegExp(rawPattern, "i");
        const match = re.exec(text);
        if (match) {
          threats.push({
            level: "high",
            type: "custom-blocked-pattern",
            description: `Matched custom blocked pattern: ${rawPattern}`,
            match: match[0].slice(0, 120),
          });
        }
      } catch {
        // Invalid regex — skip silently
      }
    }
  }

  const topLevel = threats.reduce<ThreatLevel>(
    (acc, t) => maxLevel(acc, t.level),
    "none"
  );

  const blocked = THREAT_LEVEL_ORDER[topLevel] >= THREAT_LEVEL_ORDER["high"];

  return { threats, blocked };
}
