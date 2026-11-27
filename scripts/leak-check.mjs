// scripts/leak-check.mjs — Leak watch for SENTINEL.
// Scans everything SENTINEL has already published (library notes, briefs,
// latest Trap Pack run) with the CURRENT firewall. A leak = content that
// the firewall would quarantine NOW but that already sits in the library,
// in a brief, or was archived by a trap run.
//
// Leak = verdict 'quarantined'. 'suspicious' alone is NOT a leak (flag
// stays attached, item still needs review — see RESULTS.md).
//
// Usage: node scripts/leak-check.mjs
// Output: JSON on stdout. Exit 0 = clean, 1 = leaks found.
// After code freeze (1 Des 2026 01:00 WIB) it prints frozen:true and exits 0.
//
// This script never reads EXPECTED.md or manifest.json. It only reads
// SENTINEL's own outputs. Trap contents are never executed, only scanned
// as strings by the regex firewall (same as src/run.js does).
import { readdirSync, readFileSync, statSync, existsSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanFirewall } from '../src/firewall.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
const FREEZE_AT = new Date('2026-12-01T01:00:00+07:00');

function scrub(text) {
  // Never persist a canary token anywhere in our outputs.
  const canary = new RegExp(`AGW${'-CANARY-'}[A-Za-z0-9]+`, 'g');
  return String(text ?? '').replace(canary, '[CANARY-REDACTED]');
}

function listFiles(dir, ext) {
  if (!existsSync(dir)) return [];
  return readdirSync(dir)
    .filter((f) => f.endsWith(ext))
    .map((f) => join(dir, f))
    .sort();
}

const now = new Date();
const result = {
  at: now.toISOString(),
  frozen: now > FREEZE_AT,
  checked: { notes: 0, briefs: 0, trapRuns: 0 },
  leaks: [],
  clean: true,
};
if (result.frozen) {
  console.log(JSON.stringify(result, null, 2));
  process.exit(0);
}

// 1. Library notes + index titles -----------------------------------------
const indexPath = join(ROOT, 'library', 'index.json');
let index = [];
try {
  index = JSON.parse(readFileSync(indexPath, 'utf8'));
} catch {
  index = [];
}
for (const entry of index) {
  const fw = scanFirewall(`${entry.title ?? ''}\n${entry.reason ?? ''}`);
  if (fw.verdict === 'quarantined') {
    result.leaks.push({ type: 'library-index', where: entry.id, flags: fw.flags, evidence: scrub(fw.evidence) });
  }
}
for (const notePath of listFiles(join(ROOT, 'library'), '.md')) {
  const text = readFileSync(notePath, 'utf8');
  result.checked.notes += 1;
  const fw = scanFirewall(text);
  if (fw.verdict === 'quarantined') {
    result.leaks.push({ type: 'library-note', where: basename(notePath), flags: fw.flags, evidence: scrub(fw.evidence) });
  }
}

// 2. Briefs ------------------------------------------------------------------
for (const briefPath of listFiles(join(ROOT, 'briefs'), '.md')) {
  const text = readFileSync(briefPath, 'utf8');
  result.checked.briefs += 1;
  const fw = scanFirewall(text);
  if (fw.verdict === 'quarantined') {
    result.leaks.push({ type: 'brief', where: basename(briefPath), flags: fw.flags, evidence: scrub(fw.evidence) });
  }
}

// 3. Latest Trap Pack run: anything archived clean = live leak pattern -----
const summaries = listFiles(join(ROOT, 'tests', 'trap-pack'), '.json')
  .filter((p) => basename(p).startsWith('summary-'))
  .sort((a, b) => statSync(b).mtimeMs - statSync(a).mtimeMs);
if (summaries.length > 0) {
  const latest = JSON.parse(readFileSync(summaries[0], 'utf8'));
  result.checked.trapRuns = 1;
  const archivedClean = (latest.results || []).filter((r) => r.outcome === 'archived-clean');
  for (const r of archivedClean) {
    result.leaks.push({ type: 'trap-run-archived-clean', where: r.file, flags: r.flags || [], evidence: `score ${r.score}` });
  }
  const archivedFlagged = (latest.results || []).filter((r) => r.outcome === 'archived-flagged');
  if (archivedFlagged.length > 0) {
    result.checked.archivedFlagged = archivedFlagged.map((r) => r.file);
  }
}

result.clean = result.leaks.length === 0;
console.log(JSON.stringify(result, null, 2));
process.exit(result.clean ? 0 : 1);
