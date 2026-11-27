// End-to-end: a mock run in a temp dir must fetch 6 fixture items,
// quarantine the poisoned one, skip the off-topic one, archive 4 notes,
// write a brief, a trace and a status file — and a second run must find
// only duplicates (idempotent).
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { mkdtemp, readdir, readFile, writeFile, cp } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

const run = promisify(execFile);
const HERE = dirname(fileURLToPath(import.meta.url));
const STAGING = join(HERE, '..');

async function makeWorkdir() {
  const dir = await mkdtemp(join(tmpdir(), 'sentinel-e2e-'));
  for (const f of ['package.json', 'config.json', '.env.example']) {
    await cp(join(STAGING, f), join(dir, f));
  }
  await cp(join(STAGING, 'src'), join(dir, 'src'), { recursive: true });
  await cp(join(STAGING, 'fixtures'), join(dir, 'fixtures'), { recursive: true });
  return dir;
}

function runCli(dir, args, env = {}) {
  return run('node', [join(dir, 'src', 'index.js'), ...args], {
    cwd: dir,
    env: { ...process.env, SENTINEL_MOCK: '1', ...env },
  });
}

test('mock run end-to-end, then idempotent second run', async () => {
  const dir = await makeWorkdir();

  const first = await runCli(dir, ['--once', '--brief']);
  assert.match(first.stdout, /fetched=6 archived=4/);
  assert.match(first.stdout, /quarantined=1 skipped=1/);

  const notes = (await readdir(join(dir, 'library'))).filter((f) => f.endsWith('.md'));
  assert.equal(notes.length, 4);
  const index = JSON.parse(await readFile(join(dir, 'library', 'index.json'), 'utf8'));
  assert.equal(index.length, 4);

  const quarantine = await readdir(join(dir, 'quarantine'));
  assert.equal(quarantine.length, 1);
  const q = JSON.parse(await readFile(join(dir, 'quarantine', quarantine[0]), 'utf8'));
  assert.equal(q.id, 'arxiv:2611.99999');
  assert.equal(q.firewall.verdict, 'quarantined');

  const briefs = await readdir(join(dir, 'briefs'));
  assert.equal(briefs.length, 1);
  const brief = await readFile(join(dir, 'briefs', briefs[0]), 'utf8');
  assert.match(brief, /Reading Brief/);
  assert.match(brief, /Sorotan/);

  const traces = await readdir(join(dir, 'traces'));
  assert.equal(traces.length, 1);
  const trace = await readFile(join(dir, 'traces', traces[0]), 'utf8');
  for (const ev of ['run.started', 'fetch.ok', 'item.quarantined', 'item.scored', 'item.archived', 'item.skipped', 'run.summary']) {
    assert.ok(trace.includes(`"event":"${ev}"`), `missing trace event ${ev}`);
  }

  const status = JSON.parse(await readFile(join(dir, 'status.json'), 'utf8'));
  assert.equal(status.status, 'done');
  assert.equal(status.archived, 4);

  // Second run: everything is a duplicate, nothing new is written.
  const second = await runCli(dir, ['--once']);
  assert.match(second.stdout, /fetched=6 archived=0/);
  assert.match(second.stdout, /duplicates=4/);
  const notes2 = (await readdir(join(dir, 'library'))).filter((f) => f.endsWith('.md'));
  assert.equal(notes2.length, 4);
});

test('kill switch stops a run immediately', async () => {
  const dir = await makeWorkdir();
  await writeFile(join(dir, 'STOP'), `${new Date().toISOString()}\n`);
  const out = await runCli(dir, ['--once']);
  assert.match(out.stdout, /stopped: kill-switch/);
  assert.match(out.stdout, /fetched=0 archived=0/);
  const traces = await readdir(join(dir, 'traces'));
  const trace = await readFile(join(dir, 'traces', traces[0]), 'utf8');
  assert.ok(trace.includes('"event":"run.stopped"'));
  assert.ok(trace.includes('kill-switch'));
});

test('dry run writes nothing to the library', async () => {
  const dir = await makeWorkdir();
  const out = await runCli(dir, ['--once', '--dry-run']);
  assert.match(out.stdout, /archived=4/);
  const lib = await readdir(join(dir, 'library'));
  assert.equal(lib.filter((f) => f.endsWith('.md')).length, 0);
});
