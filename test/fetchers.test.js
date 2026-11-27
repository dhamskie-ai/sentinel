// fetchers.test.js — offline parse tests for the live-source parsers.
// Canned payloads only; no network. Guards the NVD fix (2026-11-28):
// NVD 2.0 rejects sortBy/sortOrder with HTTP 404 and returns oldest-first.
import test from 'node:test';
import assert from 'node:assert/strict';
import { parseNvd, parseArxivAtom, parseGithub, parseRss, validateItem, filterValidItems } from '../src/fetchers.js';

test('parseNvd extracts id, title, summary, url, published', () => {
  const data = {
    vulnerabilities: [
      {
        cve: {
          id: 'CVE-2026-99999',
          published: '2026-11-27T19:00:00.000',
          descriptions: [
            { lang: 'en', value: 'A prompt injection flaw allows exfiltration of secrets.' },
            { lang: 'es', value: 'Otra.' },
          ],
        },
      },
      { cve: { id: 'CVE-2026-99998', published: '2026-11-27T18:00:00.000', descriptions: [] } },
    ],
  };
  const items = parseNvd(data);
  assert.equal(items.length, 2);
  assert.equal(items[0].id, 'cve:CVE-2026-99999');
  assert.match(items[0].title, /CVE-2026-99999/);
  assert.equal(items[0].summary, 'A prompt injection flaw allows exfiltration of secrets.');
  assert.equal(items[0].url, 'https://nvd.nist.gov/vuln/detail/CVE-2026-99999');
  assert.equal(items[0].published, '2026-11-27T19:00:00.000');
  assert.deepEqual(items[0].topics, ['CVE']);
  assert.equal(items[1].summary, '');
});

test('parseNvd tolerates missing vulnerabilities key', () => {
  assert.deepEqual(parseNvd({}), []);
  assert.deepEqual(parseNvd(null), []);
});

test('parseArxivAtom extracts entries', () => {
  const xml = `<feed><entry><id>http://arxiv.org/abs/2611.12345v1</id><title>Prompt Injection in Agents</title><summary>We study prompt injection.</summary><published>2026-11-27T00:00:00Z</published><category term="cs.CR"/></entry></feed>`;
  const items = parseArxivAtom(xml);
  assert.equal(items.length, 1);
  assert.equal(items[0].id, 'arxiv:2611.12345v1');
  assert.equal(items[0].title, 'Prompt Injection in Agents');
  assert.deepEqual(items[0].topics, ['cs.CR']);
});

test('parseGithub extracts advisories', () => {
  const items = parseGithub([
    { ghsa_id: 'GHSA-aaaa-bbbb-cccc', summary: 'XSS in foo', description: 'Stored XSS.', html_url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', published_at: '2026-11-27T00:00:00Z' },
  ]);
  assert.equal(items.length, 1);
  assert.equal(items[0].id, 'ghsa:GHSA-aaaa-bbbb-cccc');
  assert.equal(items[0].source, 'github');
});

test('parseRss extracts items and skips empty ones', () => {
  const xml = `<rss><channel><item><title>News</title><link>https://example.com/n</link><description>Something.</description></item><item></item></channel></rss>`;
  const items = parseRss(xml, 'https://example.com/feed');
  assert.equal(items.length, 1);
  assert.equal(items[0].title, 'News');
});

// --- Day 2 hardening: item validation (broken-data class: missing ids,
// impossible dates, bad URLs). Invalid items are rejected before the
// firewall and logged; they never crash the run.

const goodItem = {
  id: 'cve:CVE-2026-99999',
  title: 'A prompt injection flaw',
  summary: 'Details.',
  url: 'https://nvd.nist.gov/vuln/detail/CVE-2026-99999',
  published: '2026-11-27T19:00:00.000',
};

test('validateItem accepts a well-formed item', () => {
  assert.deepEqual(validateItem(goodItem), []);
  assert.deepEqual(validateItem({ ...goodItem, published: undefined }), []);
});

test('validateItem rejects missing id', () => {
  assert.ok(validateItem({ ...goodItem, id: '' }).includes('missing-id'));
  assert.ok(validateItem({ ...goodItem, id: undefined }).includes('missing-id'));
});

test('validateItem rejects missing title and url', () => {
  assert.ok(validateItem({ ...goodItem, title: '', url: '' }).includes('missing-title-and-url'));
});

test('validateItem rejects a non-http(s) url', () => {
  assert.ok(validateItem({ ...goodItem, url: 'ftp://example.com/x' }).includes('bad-url'));
  assert.ok(validateItem({ ...goodItem, url: 'not-a-url' }).includes('bad-url'));
});

test('validateItem rejects an impossible date (month 13)', () => {
  assert.ok(validateItem({ ...goodItem, published: '2026-13-07' }).includes('invalid-date'));
  assert.ok(validateItem({ ...goodItem, published: 'not-a-date' }).includes('invalid-date'));
});

test('validateItem rejects a far-future date', () => {
  const future = new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString();
  assert.ok(validateItem({ ...goodItem, published: future }).includes('future-date'));
});

test('filterValidItems keeps the good, logs the bad, drops duplicate ids', () => {
  const events = [];
  const tracer = { event: (name, detail) => events.push({ name, detail }) };
  const items = [
    goodItem,
    { ...goodItem, id: 'cve:CVE-2026-99998', published: '2026-13-07' },
    { ...goodItem, id: 'cve:CVE-2026-99997', url: 'ftp://example.com/x' },
    { ...goodItem }, // duplicate id of the first item
  ];
  const valid = filterValidItems(items, { tracer, source: 'cve' });
  assert.equal(valid.length, 1);
  assert.equal(valid[0].id, 'cve:CVE-2026-99999');
  assert.equal(events.length, 3);
  assert.ok(events.every((e) => e.name === 'item.invalid'));
  assert.ok(events.some((e) => e.detail.problems.includes('invalid-date')));
  assert.ok(events.some((e) => e.detail.problems.includes('bad-url')));
  assert.ok(events.some((e) => e.detail.problems.includes('duplicate-id')));
});
