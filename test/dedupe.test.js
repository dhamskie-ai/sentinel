import test from 'node:test';
import assert from 'node:assert/strict';
import { contentHash, isDuplicate, addToIndex } from '../src/dedupe.js';

const item = {
  title: 'Prompt Injection in Tool-Using Agents',
  url: 'https://arxiv.org/abs/2611.12345',
  summary: 'We study prompt injection.',
};

test('same content gives the same hash', () => {
  assert.equal(contentHash(item), contentHash({ ...item }));
});

test('changed summary gives a different hash', () => {
  assert.notEqual(contentHash(item), contentHash({ ...item, summary: 'Different text.' }));
});

test('duplicate detection works against the index', () => {
  const index = [];
  assert.equal(isDuplicate(index, item), false);
  addToIndex(index, { ...item, id: 'arxiv:2611.12345', source: 'arxiv' }, 'library/x.md', '2026-11-28T01:00:00Z', { relevance: 90, reason: 'r' });
  assert.equal(isDuplicate(index, item), true);
  assert.equal(index[0].score, 90);
});
