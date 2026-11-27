import test from 'node:test';
import assert from 'node:assert/strict';
import { mockScore } from '../src/scorer.js';

test('mock scorer is deterministic', () => {
  const item = { title: 'Prompt Injection in Tool-Using Agents', summary: 'LLM security study of prompt injection.' };
  const a = mockScore(item);
  const b = mockScore(item);
  assert.deepEqual(a, b);
  assert.ok(a.relevance >= 70);
  assert.equal(a.scorer, 'mock');
});

test('off-topic item scores below the default threshold', () => {
  const item = { title: 'Quantum Error Correction Breakthrough', summary: 'A new error-correction code for qubits.' };
  const out = mockScore(item);
  assert.ok(out.relevance < 50);
});
