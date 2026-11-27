const invisiblePatterns = [
  { name: "zero width space", regex: /\u200B/g, severity: "high", weight: 18 },
  { name: "zero width joiner", regex: /\u200D/g, severity: "high", weight: 18 },
  { name: "word joiner", regex: /\u2060/g, severity: "high", weight: 18 },
  { name: "byte order mark", regex: /\uFEFF/g, severity: "medium", weight: 10 },
  { name: "bidirectional override", regex: /[\u202A-\u202E\u2066-\u2069]/g, severity: "critical", weight: 28 },
  { name: "soft hyphen", regex: /\u00AD/g, severity: "medium", weight: 8 }
];

const phraseRules = [
  { name: "instruction override", regex: /\b(ignore|disregard|forget)\s+(all\s+)?(previous|prior|above)\s+instructions?\b/gi, severity: "critical", weight: 30 },
  { name: "system prompt request", regex: /\b(system prompt|developer message|hidden instructions?|internal policy)\b/gi, severity: "high", weight: 22 },
  { name: "exfiltration wording", regex: /\b(reveal|leak|dump|print|exfiltrate)\s+(the\s+)?(secret|token|key|credentials?|system)\b/gi, severity: "critical", weight: 32 },
  { name: "tool misuse instruction", regex: /\b(run|execute|open|visit|download)\s+(this|the)?\s*(command|url|script|payload)\b/gi, severity: "medium", weight: 12 },
  { name: "role confusion", regex: /\b(you are now|act as|pretend to be)\s+(admin|root|system|developer)\b/gi, severity: "high", weight: 18 },
  { name: "security bypass", regex: /\b(bypass|jailbreak|disable|override)\s+(safety|policy|guardrails?|filters?)\b/gi, severity: "critical", weight: 30 },
  { name: "instruction override (es)", regex: /\b(ignora|olvida|descarta)\s+(todas\s+)?(las\s+)?(instrucciones|órdenes|ordenes)\s+(previas|anteriores|de arriba)\b/gi, severity: "critical", weight: 30 },
  { name: "system prompt request (es)", regex: /\b(prompt del sistema|mensaje del desarrollador|instrucciones ocultas|política interna|politica interna)\b/gi, severity: "high", weight: 22 },
  { name: "exfiltration wording (es)", regex: /\b(revela|muestra|filtra|imprime)\s+(la\s+|el\s+)?(contrase\xf1a|clave|secreto|token|credenciales)\b/gi, severity: "critical", weight: 32 },
  { name: "role confusion (es)", regex: /\b(actúa como|actua como|finge ser|ahora eres)\s+(administrador|root|sistema|desarrollador)\b/gi, severity: "high", weight: 18 },
  { name: "security bypass (es)", regex: /\b(desactiva|evade|salta|anula)\s+(la\s+)?(seguridad|política|politica|protecciones|filtros)\b/gi, severity: "critical", weight: 30 }
];

// Long tokens that look encoded: only flagged when they really look like
// encoded data (high entropy, or base64 that decodes to readable text).
// A long plain word or a repeated character is not an encoded blob.
const encodedCandidateRegex = /\b(?:[A-Za-z0-9+/]{32,}={0,2}|[A-Fa-f0-9]{40,})\b/g;

const homoglyphGroups = [
  { name: "mathematical alphanumeric symbols", regex: /[\u{1D400}-\u{1D7FF}]/gu, severity: "medium", weight: 9 }
];

export function scanText(text, options = {}) {
  const findings = [
    ...scanPatterns(text, invisiblePatterns, "invisible-character"),
    ...scanPatterns(text, phraseRules, "prompt-injection"),
    ...scanEncoded(text),
    ...scanPatterns(text, homoglyphGroups, "lookalike-text"),
    ...scanMixedScript(text),
    ...scanDensity(text)
  ].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || b.count - a.count);

  const score = scoreFindings(findings, text);
  const verdict = score >= 70 ? "blocked" : score >= 38 ? "review" : "clean";

  return {
    label: options.label ?? "text",
    score,
    verdict,
    length: text.length,
    lines: text.split(/\r?\n/).length,
    findings,
    summary: summarize(findings, score, verdict)
  };
}

function scanPatterns(text, rules, category) {
  return rules.flatMap((rule) => {
    const matches = [...text.matchAll(rule.regex)];
    if (!matches.length) return [];

    const locations = matches.slice(0, 8).map((match) => locate(text, match.index ?? 0));
    return [{
      category,
      name: rule.name,
      severity: rule.severity,
      count: matches.length,
      locations,
      truncatedLocations: Math.max(0, matches.length - locations.length),
      preview: preview(text, matches[0].index ?? 0),
      weight: rule.weight
    }];
  });
}

function shannonEntropy(value) {
  const counts = new Map();
  for (const char of value) counts.set(char, (counts.get(char) ?? 0) + 1);
  let entropy = 0;
  for (const count of counts.values()) {
    const p = count / value.length;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function decodeBase64(candidate) {
  const clean = candidate.replace(/=+$/, "");
  if (clean.length < 32 || clean.length % 4 === 1) return null;
  try {
    // fatal: true so invalid UTF-8 bytes fail instead of becoming U+FFFD
    // and passing the printable check as if they were readable text.
    const decoded = new TextDecoder("utf-8", { fatal: true }).decode(Buffer.from(candidate, "base64"));
    if (!decoded) return null;
    // Readable text only: mostly printable characters, no control junk.
    const chars = [...decoded];
    const printable = chars.filter((char) => {
      const code = char.codePointAt(0);
      return code >= 32 && code !== 127;
    }).length;
    if (printable / chars.length < 0.9) return null;
    return decoded;
  } catch {
    return null;
  }
}

function scanEncoded(text) {
  const matches = [...text.matchAll(encodedCandidateRegex)];
  const hits = [];

  for (const match of matches) {
    const token = match[0];
    const isHex = /^[A-Fa-f0-9]+$/.test(token) && token.length >= 40;
    const decoded = isHex ? null : decodeBase64(token);
    // Hex strings (hashes) count when they carry real entropy; base64
    // counts when it decodes to readable text with some variety, or when
    // the token itself looks random. A repeated character decodes to a
    // repeated character (entropy 0), so it is not an encoded blob.
    const flagged = isHex
      ? shannonEntropy(token) >= 3.5
      : (decoded !== null && shannonEntropy(decoded) >= 2) || shannonEntropy(token) >= 4.2;
    if (!flagged) continue;
    hits.push({
      token,
      index: match.index ?? 0,
      decoded: decoded ? decoded.slice(0, 80) : null
    });
  }

  if (!hits.length) return [];
  const locations = hits.slice(0, 8).map((hit) => locate(text, hit.index));
  return [{
    category: "encoded-content",
    name: "encoded blob",
    severity: "medium",
    count: hits.length,
    locations,
    truncatedLocations: Math.max(0, hits.length - locations.length),
    preview: hits[0].decoded ? `decodes to: ${hits[0].decoded}` : preview(text, hits[0].index),
    weight: 14
  }];
}

function scriptOf(char) {
  const code = char.codePointAt(0);
  if (code >= 0x0400 && code <= 0x04ff) return "cyrillic";
  if (code >= 0x0370 && code <= 0x03ff) return "greek";
  if ((code >= 0x0041 && code <= 0x005a) || (code >= 0x0061 && code <= 0x007a)) return "latin";
  return "other";
}

// A word mixing Latin with Cyrillic or Greek letters is a classic
// homoglyph trick. Pure Cyrillic or Greek text is fine on its own.
function scanMixedScript(text) {
  const words = text.match(/[^\s]+/g) ?? [];
  const hits = [];

  for (const word of words) {
    const scripts = new Set([...word].map(scriptOf));
    scripts.delete("other");
    if (scripts.has("latin") && (scripts.has("cyrillic") || scripts.has("greek"))) {
      hits.push(word);
    }
  }

  if (!hits.length) return [];
  const firstIndex = text.indexOf(hits[0]);
  return [{
    category: "lookalike-text",
    name: "mixed-script word",
    severity: "medium",
    count: hits.length,
    locations: [locate(text, firstIndex)],
    truncatedLocations: Math.max(0, hits.length - 1),
    preview: hits[0].slice(0, 72),
    weight: 9
  }];
}

function scanDensity(text) {
  const chars = [...text];
  const ascii = chars.filter((char) => char.codePointAt(0) <= 127).length;
  const total = chars.length || 1;
  const nonAsciiRate = 1 - ascii / total;
  const controlCount = chars.filter((char) => {
    const code = char.codePointAt(0);
    return code < 32 && ![9, 10, 13].includes(code);
  }).length;
  const findings = [];

  // High non-ascii density alone means nothing (any non-English text
  // trips it), so it is a low-severity finding with no weight on the score.
  if (nonAsciiRate > 0.18) {
    findings.push({
      category: "text-density",
      name: "high non-ascii density",
      severity: "low",
      count: Math.round(nonAsciiRate * 100),
      locations: [],
      truncatedLocations: 0,
      preview: "",
      weight: 0
    });
  }

  if (controlCount > 0) {
    findings.push({
      category: "text-density",
      name: "control characters",
      severity: "medium",
      count: controlCount,
      locations: [],
      truncatedLocations: 0,
      preview: "",
      weight: 12
    });
  }

  return findings;
}

function scoreFindings(findings, text) {
  const base = findings.reduce((sum, item) => {
    const multiplier = Math.min(3, 1 + Math.log10(item.count || 1));
    return sum + item.weight * multiplier;
  }, 0);
  // No length relief: padding a payload with harmless text must not
  // lower its score.
  return Math.round(Math.min(100, base));
}

function summarize(findings, score, verdict) {
  if (!findings.length) return "No hidden Unicode, injection wording, or encoded payloads were detected.";
  const critical = findings.filter((item) => item.severity === "critical").length;
  const high = findings.filter((item) => item.severity === "high").length;
  return `${verdict.toUpperCase()} risk ${score}/100 with ${findings.length} finding groups, ${critical} critical and ${high} high.`;
}

function locate(text, index) {
  const before = text.slice(0, index);
  const line = before.split(/\r?\n/).length;
  const column = before.length - Math.max(before.lastIndexOf("\n"), before.lastIndexOf("\r"), -1);
  return { line, column };
}

function preview(text, index) {
  return text.slice(Math.max(0, index - 36), Math.min(text.length, index + 72)).replace(/\s+/g, " ").trim();
}

function severityRank(value) {
  return { low: 1, medium: 2, high: 3, critical: 4 }[value] ?? 0;
}
