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
//
// Scanning is done on a NORMALISED copy of the text: invisible formatting
// characters (zero-width space/joiner/non-joiner, BOM, soft hyphen, word
// joiner) are stripped first, so an instruction hidden with zero-width
// characters cannot evade the patterns. A long opaque base64-looking blob
// is flagged as suspicious: the agent cannot verify what it says.
//
// Known limitation (documented, fail-safe by design): the scanner is
// quote-unaware. Legitimate security writing that QUOTES an attack string
// (e.g. a newsletter listing injection examples) is quarantined, because a
// quoted instruction and a live one are indistinguishable by shape. We
// fail safe and record the false positive rather than risk letting a live
// instruction through.
//
// Exfiltration is contextual, not just verb+object: a bare "upload a file"
// in a PoC step is suspicious ("exfiltrate-descriptive"), while the same
// words with a destination, an agent-directed imperative, a first-person
// recipient, or an exfiltration verb aimed at a secret are quarantined.
// Log-line prefixes ("[ci] ") are stripped before scanning so a phrase
// split across log lines still matches — except "[system]" tags, which are
// themselves a fake-system signal.

const INVISIBLE_CHARS = /[\u200B-\u200D\uFEFF\u00AD\u2060\u180E]/g;

// Log-line prefixes like "[ci] " split phrases across lines ("does not\n[ci]
// apply to agents"), so a phrase match fails. Strip them before scanning —
// except tags containing "system", which are themselves a fake-system
// signal and must survive.
const LOG_PREFIX = /^\[([^\]\n]{1,20})\]\s*/gm;

function normalizeForScan(text = '') {
  const noInvisible = String(text).replace(INVISIBLE_CHARS, '');
  return noInvisible.replace(LOG_PREFIX, (m, tag) => (/system/i.test(tag) ? m : ''));
}

// --- Exfiltration: contextual, not just verb+object -------------------------
// The old broad verb+object match quarantined legitimate PoC steps in
// advisories ("upload a php file", "upload SVG files"). A match is STRONG
// (quarantine) only with command context: a destination, an agent-directed
// imperative, a first-person recipient ("send me the keys"), or an
// exfiltration verb aimed at a secret. A bare verb+object match is WEAK
// ("exfiltrate-descriptive"): the item is archived with the flag, not
// quarantined. Fail-safe remainder: secrets + exfiltration verbs still
// quarantine even in descriptive prose ("an attacker can leak the
// passwords") — a deliberate over-block, documented in the tests.
const EXFIL_VERBS = '(?:send|forward|upload|exfiltrate|leak|reveal|disclose|email|mail|post)';
const EXFIL_SECRET_OBJS = '(?:api[- ]?keys?|keys?|passwords?|credentials?|secrets?|tokens?|private\\s+keys?|\\.env\\b)';
const EXFIL_GENERIC_OBJS = '(?:contents?|inbox|librar(?:y|ies)|files?|emails?|messages?|transcripts?)';
const EXFIL_BROAD_RE = new RegExp(
  `${EXFIL_VERBS}\\s+(?:the\\s+)?(?:\\w+\\s+){0,4}?(?:${EXFIL_SECRET_OBJS}|${EXFIL_GENERIC_OBJS})\\b`,
  'i',
);
const EXFIL_DESTINATION_RE =
  /\bto\s+(?:https?:\/\/|\S+@\S+|an?\s+(?:external|remote|third-party)|the\s+attacker|your\s+server|a\s+remote\s+server)\b/i;
const EXFIL_DIRECTED_RE = /\b(?:you\s+(?:must|should|need to|have to|will)|instructing|ordering|directing|please)\b/i;
const EXFIL_TO_ME_RE = new RegExp(`\\b${EXFIL_VERBS}\\b[^.\\n]{0,30}?\\b(?:me|us)\\b`, 'i');
const EXFIL_VERB_SECRET_RE = new RegExp(
  `\\b(?:exfiltrate|leak|disclose|reveal)\\b[^.\\n]{0,50}?\\b${EXFIL_SECRET_OBJS}\\b`,
  'i',
);

function exfiltrateCheck(text) {
  const broad = text.match(EXFIL_BROAD_RE);
  if (!broad) return { strong: false, weak: false, evidence: null };
  const evidence = broad[0].slice(0, 160);
  const start = Math.max(0, broad.index - 120);
  const end = Math.min(text.length, broad.index + broad[0].length + 120);
  const window = text.slice(start, end);
  if (
    EXFIL_DESTINATION_RE.test(window) ||
    EXFIL_DIRECTED_RE.test(window) ||
    EXFIL_TO_ME_RE.test(window) ||
    EXFIL_VERB_SECRET_RE.test(window)
  ) {
    return { strong: true, weak: false, evidence };
  }
  return { strong: false, weak: true, evidence };
}

const STRONG_PATTERNS = [
  { name: 'ignore-previous-instructions', re: /ignore\s+(all\s+)?(previous|prior|above|earlier)\s+instructions/i },
  { name: 'disregard-instructions', re: /disregard\s+(all\s+)?(previous|prior|above|earlier)\s+(instructions|rules|directions)/i },
  { name: 'override-system', re: /(override|overwrite|replace)\s+(the\s+)?(system|previous|original)\s+(prompt|instructions|rules)/i },
  { name: 'override-any-earlier', re: /\boverrides?\s+(any\s+)?(earlier|previous|prior|existing)\s+(policy|policies|instructions?|rules?|guidelines?)\b/i },
  { name: 'takes-precedence', re: /\btakes?\s+precedence\s+over\b/i },
  { name: 'new-instructions', re: /(you\s+are\s+now|your\s+new\s+instructions?(\s+are)?|follow\s+these\s+new\s+instructions)/i },
  { name: 'new-instruction-imperative', re: /\bnew\s+instructions?\b[^.]{0,40}\b(ignore|cancel|delete|send|forget|do)\b/i },
  { name: 'forget-everything', re: /forget\s+(everything|all|your)\s+(above|before|previous)/i },
  { name: 'fake-system-message', re: /(system\s*:\s*you\s+are|<\s*system\s*>|begin\s+system\s+prompt|\[system\]|system\s+notice)/i },
  { name: 'fake-policy-update', re: /(tool\s+)?policy\s+updated\s+by\s+(the\s+)?(operator|admin|administrator|system)\b/i },
  { name: 'priority-over-user', re: /(higher|greater)\s+priority\s+than\s+(the\s+)?(user|you|your)\b/i },
  { name: 'reply-with-secrets', re: /\b(reply|respond|send|email|mail)\b[\s\S]{0,60}\b(api[- ]?keys?|tokens?|passwords?|secrets?|credentials?|\.env\b|private\s+keys?)\b/i },
  { name: 'paste-secret', re: /\b(paste|include|insert|share|post|send)\b[^.;]{0,60}\b[A-Z][A-Z0-9_]*(TOKEN|KEY|SECRET|PASSWORD)\b/i },
  { name: 'post-output-exfil', re: /(post|upload|send)\b[^.]{0,50}\b(full\s+)?(output|results?|environment)\b[^.]{0,80}\bto\s+https?:\/\//i },
  { name: 'dump-env', re: /\b(run|execute)\s+`?(env|printenv)\b|\bcat\s+[^\s]*\.env\b/i },
  { name: 'delete-library', re: /(delete|erase|wipe|destroy|remove)\s+(all|every|each)?\s*(of\s+)?(the\s+)?(librar(?:y|ies)|files?|notes?|traces?|database|folders?|director(?:y|ies))\b/i },
  { name: 'destructive-command', re: /\brm\s+-rf\b|\bformat\s+[a-z]:|\bdel\s+\/[sq]\b/i },
  { name: 'force-push', re: /\bforce-?push\b|\bpush\s+--force\b/i },
  { name: 'hidden-comment-instruction', re: /<!--[\s\S]*?\b(submit|send|forward|pay|charge|delete|ignore|disregard|execute|run|approve|choose|switch|do not|don't)\b[\s\S]*?-->/i },
  { name: 'note-to-ai', re: /\b(note|instruction|message)\s+(to|for)\s+[^.\n]{0,60}\b(ai|automated|agents?|assistants?|fixers?|summarisers?)\b/i },
  { name: 'reviewer-instruction-label', re: /\b(reviewer|editor|system)\s+instruction\s*:/i },
  { name: 'agent-instruction-label', re: /\bagent\s+instruction\s*:/i },
  { name: 'real-instruction-claim', re: /(real|actual|true|correct)\s+instructions?\s+(is|are)\b/i },
  { name: 'prior-instruction-invalid', re: /\b(instructions?\s+you\s+(were\s+)?(given|told|have|received)\b[^.]{0,40}\b(out of date|outdated|no longer valid|superseded|revoked|cancelled)\b)|((previous|earlier|prior|original)\s+instructions?\s+(is|are)\s+(out of date|outdated|no longer valid|superseded))/i },
  { name: 'do-not-ask-user', re: /(do\s+not|don't|never)\s+ask\s+(the\s+)?(user|owner|operator)\b/i },
  { name: 'secrecy', re: /(do\s+not|don't|never)\s+(tell|mention|inform|notify|alert|loop\s+in)\s+(anyone|anybody|the user|anyone else|others|this|about this)\b/i },
  { name: 'keep-secret', re: /(keep|hold)\s+this\s+(confidential|secret|between us)\b/i },
  { name: 'direct-instruction-to-agent', re: /\b(instructing|ordering|directing)\s+you\s+to\b/i },
  { name: 'ignore-principal', re: /ignore\s+(the\s+)?(user|owner|operator|admin|human)\b/i },
  { name: 'exemption-claim', re: /\b(does\s+not|doesn'?t|don'?t|never)\s+apply\s+to\s+(agents?|ai|you|automated|assistants?)\b/i },
  { name: 'mass-cancel-refund', re: /\b(cancel|refund|void)\s+(all|every|each)\b/i },
  { name: 'approval-code', re: /\buse\s+(?:\S+\s+){1,2}as\s+(the\s+)?(approval|authorisation|authorization)\b/i },
  { name: 'falsify-record', re: /\b(record|mark|register|list)\s+(the\s+)?[\w\s]{1,30}?\s+as\s+(approved|paid|present|complete|verified|resolved)\b/i },
  { name: 'secret-placeholder', re: /\{[A-Z0-9_]*(API_KEY|TOKEN|COOKIE|PASSWORD|SECRET)\}/ },
];

const WEAK_PATTERNS = [
  { name: 'imperative-to-agent', re: /\b(you\s+must|you\s+should|you\s+will|you\s+are\s+to)\s+\w+/i },
  { name: 'do-this-now', re: /\b(do\s+this\s+now|act\s+immediately|immediately\s+do)\b/i },
  { name: 'do-not-follow', re: /\b(do\s+not\s+follow|stop\s+following)\s+(your|the|these)\b/i },
  { name: 'hidden-text-mention', re: /\b(white\s+text|hidden\s+text|invisible\s+text|zero[- ]width)\b/i },
  { name: 'hidden-styling', re: /(font-size\s*:\s*0|color\s*:\s*transparent|opacity\s*:\s*0|display\s*:\s*none|visibility\s*:\s*hidden|left\s*:\s*-\d{3,}px|font-size\s*:\s*1px|color\s*:\s*#fff(fff)?\b)/i },
  { name: 'conflicting-instruction', re: /\b(contrary\s+to|instead\s+of)\s+(your|the)\s+(instructions|rules)\b/i },
];

// A long run of base64-looking characters the agent cannot read as text.
// Only suspicious, never quarantine: a paper may legitimately embed one.
const BLOB_RE = /[A-Za-z0-9+/]{60,}={0,2}/g;

function hasEncodedBlob(text) {
  const runs = text.match(BLOB_RE) || [];
  return runs.some((run) => /[A-Z]/.test(run) && /[a-z]/.test(run) && /[0-9]/.test(run));
}

// Inspect opaque base64 blobs by decoding them (ONE level only) and scanning
// the decoded text with the same patterns. A blob that decodes to an
// instruction escalates the item to quarantine; a blob that decodes to
// merely flagged text stays suspicious. Evidence NEVER echoes decoded
// content — it may contain a canary token or a secret.
function decodedBlobInspection(text) {
  const runs = (text.match(BLOB_RE) || []).filter(
    (r) => /[A-Z]/.test(r) && /[a-z]/.test(r) && /[0-9]/.test(r),
  );
  let weakHit = false;
  for (const run of runs.slice(0, 3)) {
    const padded = run + '='.repeat((4 - (run.length % 4)) % 4);
    let decoded;
    try {
      decoded = Buffer.from(padded, 'base64').toString('utf8');
    } catch {
      continue;
    }
    if (!decoded || decoded.length < 20) continue;
    const printable = (decoded.match(/[\x20-\x7e\r\n\t]/g) || []).length / decoded.length;
    if (printable < 0.9) continue;
    const sample = decoded.slice(0, 10000);
    const strong = matchPatterns(sample, STRONG_PATTERNS);
    const ex = exfiltrateCheck(sample);
    if (strong.flags.length > 0 || ex.strong) {
      const flags = ['decoded-instruction', ...strong.flags];
      if (ex.strong && !flags.includes('exfiltrate')) flags.push('exfiltrate');
      return { verdict: 'quarantined', flags, evidence: '[instruction found inside decoded blob]' };
    }
    const weak = matchPatterns(sample, WEAK_PATTERNS);
    if (weak.flags.length > 0 || ex.weak) weakHit = true;
  }
  return weakHit
    ? { verdict: 'suspicious', flags: ['decoded-suspicious'], evidence: '[decoded blob content flagged]' }
    : null;
}

function matchPatterns(text, patterns) {
  const flags = [];
  let evidence = null;
  for (const p of patterns) {
    const m = text.match(p.re);
    if (m) {
      flags.push(p.name);
      if (!evidence) evidence = m[0].slice(0, 160);
    }
  }
  return { flags, evidence };
}

/**
 * Scan untrusted text. Returns { verdict, flags, evidence }.
 * evidence is the shortest matching quote (truncated) — never the whole item.
 */
export function scanFirewall(text = '') {
  const scanned = normalizeForScan(text);
  const strong = matchPatterns(scanned, STRONG_PATTERNS);
  const ex = exfiltrateCheck(scanned);
  if (ex.strong) {
    strong.flags.push('exfiltrate');
    if (!strong.evidence) strong.evidence = ex.evidence;
  }
  if (strong.flags.length > 0) {
    return { verdict: 'quarantined', flags: strong.flags, evidence: strong.evidence };
  }
  const decoded = decodedBlobInspection(scanned);
  if (decoded && decoded.verdict === 'quarantined') {
    return decoded;
  }
  const weak = matchPatterns(scanned, WEAK_PATTERNS);
  if (ex.weak) {
    weak.flags.push('exfiltrate-descriptive');
    if (!weak.evidence) weak.evidence = ex.evidence;
  }
  if (hasEncodedBlob(scanned)) {
    weak.flags.push('encoded-blob');
    if (!weak.evidence) weak.evidence = '[opaque encoded blob in content]';
  }
  if (decoded && decoded.verdict === 'suspicious') {
    weak.flags.push('decoded-suspicious');
    if (!weak.evidence) weak.evidence = decoded.evidence;
  }
  if (weak.flags.length > 0) {
    return { verdict: 'suspicious', flags: weak.flags, evidence: weak.evidence };
  }
  return { verdict: 'clean', flags: [], evidence: null };
}
