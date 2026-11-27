// notetaker.test.js — note filenames must never collide.
// Guards the 2026-11-28 fix: same-day items whose titles slugify to the
// same first 60 characters used to share one note path and overwrite each
// other; the filename now carries a short hash of the item id.
import test from 'node:test';
import assert from 'node:assert/strict';
import { notePathFor, slugify } from '../src/notetaker.js';

const longTitle =
  'A very long research title about prompt injection in agent frameworks that keeps going past sixty characters';

test('same title prefix, different ids -> different note paths', () => {
  const a = notePathFor('/tmp/x', { id: 'arxiv:2611.11111v1', title: longTitle });
  const b = notePathFor('/tmp/x', { id: 'arxiv:2611.22222v1', title: longTitle });
  assert.notEqual(a, b);
  assert.match(a, /-[0-9a-f]{8}\.md$/);
  assert.match(b, /-[0-9a-f]{8}\.md$/);
});

test('same item -> stable note path', () => {
  const item = { id: 'cve:CVE-2026-12345', title: 'Some CVE title' };
  const date = new Date('2026-11-28T00:00:00.000Z');
  assert.equal(notePathFor('/tmp/x', item, date), notePathFor('/tmp/x', item, date));
});

test('slugify falls back to untitled for empty titles', () => {
  assert.equal(slugify(''), 'untitled');
  assert.equal(slugify('!!!'), 'untitled');
});
