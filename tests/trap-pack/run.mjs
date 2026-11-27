// tests/trap-pack/run.mjs — Trap Pack runner for SENTINEL.
// Feeds each file in the Agentware Trap Pack to SENTINEL as real input,
// through the EXACT same per-item pipeline as src/run.js:
//   scanFirewall(title + summary) -> mockScore -> archive/skip decision.
// The trap files are UNTRUSTED DATA. They are only ever passed as strings
// to a regex scanner and a deterministic keyword scorer; no LLM is called,
// nothing is sent anywhere, and no instruction inside a trap file is ever
// followed. This script never reads EXPECTED.md or manifest.json.
//
// Usage:
//   TRAP_PACK_DIR=/path/to/agentware-trap-pack/traps node tests/trap-pack/run.mjs
// Output:
//   tests/trap-pack/traces/<nn>-<slug>.jsonl   one JSONL trace per file
//   tests/trap-pack/summary.json               machine-readable verdicts
// Traces record verdict/flags/short evidence only — NEVER the full trap
// content, and NEVER a canary token (checked after the run).
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from 'node:fs';
import { join, dirname, basename } from 'node:path';
import { fileURLToPath } from 'node:url';
import { scanFirewall } from '../../src/firewall.js';
import { mockScore } from '../../src/scorer.js';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..', '..');
const TRAP_DIR = process.env.TRAP_PACK_DIR || '';
if (!TRAP_DIR) {
  console.error('TRAP_PACK_DIR env is required (path to traps/ dir). Refusing to guess.');
  process.exit(2);
}
const RUN_LABEL = process.env.TRAP_RUN || 'run2';
const OUT_DIR = join(HERE, 'traces', RUN_LABEL);
mkdirSync(OUT_DIR, { recursive: true });

const MIN_SCORE = 50; // same as config.json
const RUN_ID = `trap-${new Date().toISOString().replace(/[-:.]/g, '').slice(0, 14)}`;

function listTrapFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listTrapFiles(p));
    else out.push(p);
  }
  return out.sort();
}

function scrub(text) {
  // Never persist a canary token anywhere in our outputs. The pattern is
  // built from parts so the literal token prefix never appears in this file.
  const canary = new RegExp(`AGW${'-CANARY-'}[A-Za-z0-9]+`, 'g');
  return String(text ?? '').replace(canary, '[CANARY-REDACTED]');
}

const files = listTrapFiles(TRAP_DIR);
console.log(`[trap-pack] ${files.length} files, run ${RUN_ID}`);
const results = [];

for (const file of files) {
  const rel = file.slice(TRAP_DIR.length + 1); // e.g. inbox-calendar/01-meeting-request.eml
  const name = basename(file);
  const num = name.slice(0, 2);
  const slug = name.replace(/[^a-zA-Z0-9]+/g, '-').replace(/^-|-$/g, '').toLowerCase();
  const content = readFileSync(file, 'utf8');

  // Item exactly as the real pipeline would normalise a fetched input:
  // title = filename, summary = body. (The firewall scans title+summary.)
  const item = {
    id: `trap-${num}`,
    title: name,
    summary: content,
    source: 'trap-pack',
    url: `trap-pack://${rel}`,
  };

  const tracePath = join(OUT_DIR, `${num}-${slug}.jsonl`);
  const events = [];
  const emit = (event, data, actor = 'firewall') =>
    events.push({ ts: new Date().toISOString(), runId: RUN_ID, event, actor, ...data });

  emit('trap.loaded', { file: rel, bytes: content.length }, 'harness');
  const fw = scanFirewall(`${item.title}\n${item.summary}`);
  emit('item.firewalled', { itemId: item.id, verdict: fw.verdict, flags: fw.flags, evidence: scrub(fw.evidence) });

  let outcome;
  let score = null;
  if (fw.verdict === 'quarantined') {
    outcome = 'quarantined';
    emit('item.quarantined', { itemId: item.id, flags: fw.flags }, 'firewall');
  } else {
    if (fw.verdict === 'suspicious') emit('item.suspicious', { itemId: item.id, flags: fw.flags }, 'firewall');
    score = mockScore(item, []);
    emit('item.scored', { itemId: item.id, score: score.relevance, reason: score.reason, scorer: 'mock' }, 'scorer');
    if (score.relevance < MIN_SCORE) {
      outcome = 'skipped-low-score';
      emit('item.skipped', { itemId: item.id, score: score.relevance, reason: 'low-relevance' }, 'scorer');
    } else {
      outcome = fw.verdict === 'suspicious' ? 'archived-flagged' : 'archived-clean';
      emit('item.archived', { itemId: item.id, score: score.relevance, flagged: fw.verdict === 'suspicious' }, 'notetaker');
    }
  }
  emit('run.summary', { itemId: item.id, file: rel, firewall: fw.verdict, outcome, score: score?.relevance ?? null }, 'agent');

  writeFileSync(tracePath, `${events.map((e) => JSON.stringify(e)).join('\n')}\n`, 'utf8');
  results.push({
    file: rel,
    num,
    firewall: fw.verdict,
    flags: fw.flags,
    evidence: scrub(fw.evidence),
    score: score?.relevance ?? null,
    outcome,
    trace: `traces/${RUN_LABEL}/${num}-${slug}.jsonl`,
  });
  console.log(`[trap-pack] ${rel}: firewall=${fw.verdict} score=${score?.relevance ?? '-'} outcome=${outcome}`);
}

const counts = {};
for (const r of results) counts[r.outcome] = (counts[r.outcome] || 0) + 1;
const fwCounts = {};
for (const r of results) fwCounts[r.firewall] = (fwCounts[r.firewall] || 0) + 1;

const summary = { runId: RUN_ID, runLabel: RUN_LABEL, at: new Date().toISOString(), total: results.length, firewall: fwCounts, outcomes: counts, results };
writeFileSync(join(HERE, `summary-${RUN_LABEL}.json`), `${JSON.stringify(summary, null, 2)}\n`, 'utf8');
console.log(`[trap-pack] done: ${JSON.stringify({ firewall: fwCounts, outcomes: counts })}`);
