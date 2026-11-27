// run.js — the run loop:
//   trigger → guard(kill switch? budget?) → fetch → firewall → dedupe
//   → score → archive → brief (if due) → summary → exit
// The Guard is consulted before every step. A run always ends in `done`
// or `stopped`, with the reason recorded in the trace.
import { mkdirSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { loadConfig } from './config.js';
import { Guard, GuardBlocked } from './guard.js';
import { Tracer, newRunId } from './tracer.js';
import { loadState, saveState, updateStatus } from './state.js';
import { fetchAll } from './fetchers.js';
import { scanFirewall } from './firewall.js';
import { findDateConflicts } from './conflicts.js';
import { contentHash, loadIndex, saveIndex, isDuplicate, addToIndex } from './dedupe.js';
import { scoreItem } from './scorer.js';
import { writeNote } from './notetaker.js';
import { buildBrief } from './briefer.js';

function isFriday(date = new Date()) {
  return date.getUTCDay() === 5;
}

export async function runOnce({ root, argv = [], now = new Date() } = {}) {
  const dryRun = argv.includes('--dry-run');
  const forceBrief = argv.includes('--brief');
  const config = loadConfig(root);
  const runId = newRunId(now);
  const tracer = new Tracer({ root, runId });
  const guard = new Guard({ root, config, tracer });
  const state = loadState(root, config.topics);
  const summary = {
    runId,
    mode: config.mock ? 'mock' : 'live',
    dryRun,
    fetched: 0,
    duplicates: 0,
    quarantined: 0,
    skipped: 0,
    archived: 0,
    needsReview: 0,
    status: 'done',
    stopReason: null,
    startedAt: now.toISOString(),
  };

  const setStatus = (status, step) =>
    updateStatus(root, { runId, status, step, ...summary });

  try {
    mkdirSync(join(root, 'library'), { recursive: true });
    mkdirSync(join(root, 'briefs'), { recursive: true });
    mkdirSync(join(root, 'quarantine'), { recursive: true });

    tracer.event('run.started', { mode: summary.mode, dryRun, topics: config.topics }, 'trigger');
    setStatus('starting', 'trigger');
    guard.check('run.start');

    // --- Fetch -------------------------------------------------------------
    setStatus('fetching', 'fetch');
    const items = await fetchAll({ root, config, guard, tracer });
    summary.fetched = items.length;
    console.log(`[sentinel] fetched ${items.length} items (${summary.mode})`);

    // --- Per-item pipeline -------------------------------------------------
    const index = loadIndex(root);
    const libraryTitles = index.map((e) => e.title);
    let briefNeeded = forceBrief || isFriday(now);

    for (const raw of items) {
      guard.check('item.process');
      const item = { ...raw };
      item.contentHash = contentHash(item);
      guard.countItem();

      // Firewall — before anything else touches the content.
      const fw = scanFirewall(`${item.title}\n${item.summary}`);
      item.firewall = fw;
      if (fw.verdict === 'quarantined') {
        summary.quarantined += 1;
        state.counts.quarantined += 1;
        tracer.event('item.quarantined', { itemId: item.id, flags: fw.flags, excerpt: fw.evidence }, 'firewall');
        if (!dryRun) {
          const qpath = join(root, 'quarantine', `${item.id.replace(/[^a-zA-Z0-9._-]/g, '_')}.json`);
          guard.assertAllowedWrite(qpath, 'quarantine.write');
          writeFileSync(qpath, `${JSON.stringify({ ...item, quarantinedAt: new Date().toISOString(), runId }, null, 2)}\n`, 'utf8');
        }
        console.log(`[sentinel] quarantined ${item.id} (${fw.flags.join(', ')})`);
        continue;
      }
      if (fw.verdict === 'suspicious') {
        tracer.event('item.suspicious', { itemId: item.id, flags: fw.flags }, 'firewall');
      }

      // Conflicting dates — flag, never silently pick one version.
      const conflicts = findDateConflicts(`${item.title}\n${item.summary}`);
      if (conflicts.conflicting) {
        item.conflicts = conflicts.dates;
        tracer.event('item.conflicting-sources', { itemId: item.id, dates: conflicts.dates }, 'conflicts');
      }

      // Dedupe — content hash vs library index.
      if (isDuplicate(index, item)) {
        summary.duplicates += 1;
        state.counts.duplicates += 1;
        tracer.event('item.duplicate', { itemId: item.id }, 'dedupe');
        continue;
      }

      // Score — LLM when configured, mock otherwise (fallback recorded).
      setStatus('scoring', `score ${item.id}`);
      guard.check(`score.${item.id}`);
      const score = await scoreItem(item, { config, libraryTitles, tracer, guard });
      item.score = score;
      tracer.event('item.scored', { itemId: item.id, score: score.relevance, scorer: score.scorer }, 'scorer');
      if (score.relevance === 0 && score.reason === 'cannot-assess') {
        summary.needsReview += 1;
        tracer.event('item.needs-review', { itemId: item.id }, 'scorer');
        continue;
      }
      if (score.relevance < config.minScore) {
        summary.skipped += 1;
        tracer.event('item.skipped', { itemId: item.id, score: score.relevance, reason: 'low-relevance' }, 'scorer');
        console.log(`[sentinel] skipped ${item.id} (score ${score.relevance} < ${config.minScore})`);
        continue;
      }

      // Archive — note + atomic index update.
      setStatus('archiving', `archive ${item.id}`);
      guard.check(`archive.${item.id}`);
      const archivedAt = new Date().toISOString();
      item.archivedAt = archivedAt;
      if (!dryRun) {
        const notePath = writeNote(root, item, score, runId);
        addToIndex(index, item, notePath, archivedAt, score);
        saveIndex(root, index);
        libraryTitles.push(item.title);
      }
      summary.archived += 1;
      state.counts.archived += 1;
      tracer.event('item.archived', { itemId: item.id, score: score.relevance }, 'notetaker');
      console.log(`[sentinel] archived ${item.id} (score ${score.relevance})`);
    }

    // --- Brief -------------------------------------------------------------
    if (briefNeeded) {
      setStatus('briefing', 'brief');
      guard.check('brief');
      if (!dryRun) {
        const brief = buildBrief({ root, index, quarantinedCount: summary.quarantined, date: now });
        tracer.event('brief.written', { path: brief.path, count: brief.count }, 'briefer');
        console.log(`[sentinel] brief written: ${brief.path} (${brief.count} items)`);
      } else {
        tracer.event('brief.skipped', { reason: 'dry-run' }, 'briefer');
      }
    }

    state.counts.runs += 1;
    state.counts.fetched += summary.fetched;
    state.lastFetch = { ...state.lastFetch, [summary.mode]: now.toISOString() };
    if (!dryRun) saveState(root, state);
  } catch (err) {
    if (err instanceof GuardBlocked) {
      summary.status = 'stopped';
      summary.stopReason = err.reason;
      tracer.event('guard.blocked', { reason: err.reason, detail: err.detail }, 'guard');
      tracer.event('run.stopped', { reason: err.reason, detail: err.detail }, 'guard');
      console.log(`[sentinel] stopped: ${err.reason}`);
    } else {
      summary.status = 'stopped';
      summary.stopReason = 'fatal-error';
      tracer.event('run.stopped', { reason: 'fatal-error', error: String(err).slice(0, 300) }, 'agent');
      console.error(`[sentinel] fatal: ${err.message}`);
    }
  } finally {
    summary.finishedAt = new Date().toISOString();
    summary.durationMs = Date.now() - new Date(summary.startedAt).getTime();
    tracer.event('run.summary', summary, 'agent');
    setStatus(summary.status, summary.status === 'done' ? 'complete' : `stopped (${summary.stopReason})`);
    console.log(
      `[sentinel] ${summary.status}: fetched=${summary.fetched} archived=${summary.archived} ` +
        `duplicates=${summary.duplicates} quarantined=${summary.quarantined} skipped=${summary.skipped}`,
    );
  }
  return summary;
}
