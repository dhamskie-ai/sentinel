// guard.test.js — unit tests for the safety-critical Guard.
// Covers the 2026-11-28 fixes: assertAllowedWrite now resolves the path
// before checking (a `library/../../etc/passwd` traversal must fail), and
// assertAllowedUrl now enforces the http/https scheme.
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Guard, GuardBlocked } from '../src/guard.js';

const BASE_CONFIG = {
  stopEnv: false,
  budgets: { maxItemsPerRun: 2, maxLlmCallsPerRun: 1, maxRunMinutes: 10 },
  allowedDomains: ['export.arxiv.org', 'arxiv.org', 'services.nvd.nist.gov', 'api.github.com'],
};

function makeGuard(overrides = {}) {
  return new Guard({
    root: overrides.root || '/tmp/sentinel-guard-test',
    config: { ...BASE_CONFIG, ...(overrides.config || {}) },
    tracer: null,
  });
}

test('kill switch: off by default, on via env, on via STOP file', async () => {
  const dir = await mkdtemp(join(tmpdir(), 'sentinel-guard-'));
  const off = new Guard({ root: dir, config: BASE_CONFIG, tracer: null });
  assert.equal(off.killSwitchEngaged(), false);

  const viaEnv = makeGuard({ root: dir, config: { stopEnv: true } });
  assert.equal(viaEnv.killSwitchEngaged(), true);
  assert.throws(() => viaEnv.checkKillSwitch('test'), (e) => e instanceof GuardBlocked && e.reason === 'kill-switch');

  await writeFile(join(dir, 'STOP'), '2026-11-28T00:00:00.000Z\n');
  const viaFile = new Guard({ root: dir, config: BASE_CONFIG, tracer: null });
  assert.equal(viaFile.killSwitchEngaged(), true);
});

test('budgets: item, LLM-call and time limits all throw GuardBlocked', () => {
  const g = makeGuard();
  g.countItem();
  g.checkBudgets('step'); // 1 < 2: fine
  g.countItem();
  assert.throws(() => g.checkBudgets('step'), (e) => e instanceof GuardBlocked && e.reason === 'budget-exhausted' && e.detail.budget === 'maxItemsPerRun');

  const g2 = makeGuard();
  g2.countLlmCall();
  assert.throws(() => g2.checkBudgets('step'), (e) => e instanceof GuardBlocked && e.detail.budget === 'maxLlmCallsPerRun');

  const g3 = makeGuard({ config: { budgets: { ...BASE_CONFIG.budgets, maxRunMinutes: 0 } } });
  assert.throws(() => g3.checkBudgets('step'), (e) => e instanceof GuardBlocked && e.detail.budget === 'maxRunMinutes');
});

test('URL allowlist: allowed hosts and subdomains pass, others fail', () => {
  const g = makeGuard();
  assert.equal(g.assertAllowedUrl('https://export.arxiv.org/api/query', 'fetch'), true);
  assert.equal(g.assertAllowedUrl('http://arxiv.org/abs/2611.00001', 'fetch'), true);
  assert.equal(g.assertAllowedUrl('https://api.github.com/repos/x/y', 'fetch'), true);
  assert.equal(g.assertAllowedUrl('https://sub.api.github.com/x', 'fetch'), true);

  for (const bad of [
    'https://evil.com/x',
    'https://arxiv.org.evil.com/x',
    'https://notarxiv.org/x',
    'not a url',
    'ftp://arxiv.org/x',
    'file:///etc/passwd',
  ]) {
    assert.throws(() => g.assertAllowedUrl(bad, 'fetch'), (e) => e instanceof GuardBlocked && e.reason === 'disallowed-url', bad);
  }
});

test('write allowlist: workspace paths pass, traversal and outside paths fail', () => {
  const root = '/tmp/sentinel-guard-test';
  const g = makeGuard({ root });
  assert.equal(g.assertAllowedWrite(join(root, 'library', '2026-11-28-note.md'), 'w'), true);
  assert.equal(g.assertAllowedWrite(join(root, 'quarantine', 'x.json'), 'w'), true);
  assert.equal(g.assertAllowedWrite(join(root, 'state.json'), 'w'), true);
  assert.equal(g.assertAllowedWrite(join(root, 'status.json'), 'w'), true);
  assert.equal(g.assertAllowedWrite(join(root, 'briefs', '2026-W48.md'), 'w'), true);

  for (const bad of [
    join(root, 'library', '..', '..', 'etc', 'passwd'),
    join(root, '..', 'outside.md'),
    '/etc/passwd',
    join(root, 'src', 'index.js'),
    join(root, 'config.json'),
    root,
  ]) {
    assert.throws(() => g.assertAllowedWrite(bad, 'w'), (e) => e instanceof GuardBlocked && e.reason === 'disallowed-write', bad);
  }
});
