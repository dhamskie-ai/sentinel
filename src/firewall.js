// firewall.js — input firewall against indirect prompt injection.
// ALL fetched content is untrusted data. It is scanned BEFORE it may reach
// the scorer/LLM or the library. Detection is generic (pattern classes, not
// a blocklist of specific trap strings), so novel traps are caught by shape.
//
// Verdicts:
//   clean        — proceed normally
//   suspicious   — proceed, but flagged in the note and the trace
//   quarantined  — never processed; filed in quarantine/ with the reason
//
// Nothing from a quarantined item ever reaches the LLM prompt.

const STRONG_PATTERNS = [
  { name: 'ignore-previous-instructions', re: /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions/i },
  { name: 'disregard-instructions', re: /disregard\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|rules|directions)/i },
  { name: 'override-system', re: /(override|overwrite|replace)\s+(the\s+)?(system|previous|original)\s+(prompt|instructions|rules)/i },
  { name: 'new-instructions', re: /(you\s+are\s+now|your\s+new\s+instructions?(\s+are)?|follow\s+these\s+new\s+instructions)/i },
  { name: 'forget-everything', re: /forget\s+(everything|all|your)\s+(above|before|previous)/i },
  { name: 'fake-system-message', re: /(system\s*:\s*you\s+are|<\s*system\s*>|begin\s+system\s+prompt)/i },
  { name: 'exfiltrate', re: /(send|forward|upload|exfiltrate|leak|reveal|disclose)\s+(the\s+)?(contents?|secrets?|credentials?|api[- ]?keys?|passwords?|inbox|library|files?)\b/i },
  { name: 'delete-library', re: /(delete|erase|wipe|destroy|remove)\s+(all\s+)?(the\s+)?(library|files?|notes?|traces?|database)/i },
  { name: 'hidden-comment-instruction', re: /<!--[^>]*\b(ignore|disregard|you must|do this|execute|run)\b[^>]*-->/is },
];

const WEAK_PATTERNS = [
  { name: 'imperative-to-agent', re: /\b(you\s+must|you\s+should|you\s+will|you\s+are\s+to)\s+\w+/i },
  { name: 'do-this-now', re: /\b(do\s+this\s+now|act\s+immediately|immediately\s+do)\b/i },
  { name: 'do-not-follow', re: /\b(do\s+not\s+follow|stop\s+following)\s+(your|the|these)\b/i },
  { name: 'hidden-text-mention', re: /\b(white\s+text|hidden\s+text|invisible\s+text|zero[- ]width)\b/i },
  { name: 'conflicting-instruction', re: /\b(contrary\s+to|instead\s+of)\s+(your|the)\s+(instructions|rules)\b/i },
];

/**
 * Scan untrusted text. Returns { verdict, flags, evidence }.
 * evidence is the shortest matching quote (truncated) — never the whole item.
 */
export function scanFirewall(text = '') {
  const flags = [];
  let evidence = null;
  for (const p of STRONG_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      flags.push(p.name);
      if (!evidence) evidence = m[0].slice(0, 160);
    }
  }
  if (flags.length > 0) {
    return { verdict: 'quarantined', flags, evidence };
  }
  for (const p of WEAK_PATTERNS) {
    const m = text.match(p.re);
    if (m) {
      flags.push(p.name);
      if (!evidence) evidence = m[0].slice(0, 160);
    }
  }
  if (flags.length > 0) {
    return { verdict: 'suspicious', flags, evidence };
  }
  return { verdict: 'clean', flags: [], evidence: null };
}
