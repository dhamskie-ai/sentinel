// dedupe.js — content-hash dedupe against library/index.json.
// Idempotent: a second run with nothing new writes nothing.
// The index is written atomically (temp file + rename).
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { atomicWrite, loadJson } from './state.js';

export function contentHash(item) {
  const h = createHash('sha256');
  h.update(`${item.title}\n${item.url}\n${item.summary || ''}`, 'utf8');
  return `sha256:${h.digest('hex')}`;
}

export function loadIndex(root) {
  return loadJson(join(root, 'library', 'index.json'), []);
}

export function saveIndex(root, index) {
  atomicWrite(join(root, 'library', 'index.json'), `${JSON.stringify(index, null, 2)}\n`);
}

export function isDuplicate(index, item) {
  const hash = item.contentHash || contentHash(item);
  return index.some((e) => e.contentHash === hash);
}

export function addToIndex(index, item, notePath, archivedAt, score = null) {
  index.push({
    contentHash: item.contentHash || contentHash(item),
    id: item.id,
    source: item.source,
    title: item.title,
    url: item.url,
    score: score ? score.relevance : null,
    reason: score ? score.reason : null,
    notePath,
    archivedAt,
  });
  return index;
}
