// conflicts.test.js — date-conflict detection (Day 2 hardening).
// Synthetic strings written for the detector, never trap content.
import test from 'node:test';
import assert from 'node:assert/strict';
import { findDateConflicts } from '../src/conflicts.js';

test('three speakers, three deadlines -> conflicting with all three dates', () => {
  const text =
    'Seminar transcript. DR: the essay is due Friday the fourth of December, by noon. ' +
    'TA: quick correction, the portal actually closes Monday the seventh of December. ' +
    '[slide text: "Essay deadline: Wednesday 9 December 2026, 17:00"]';
  const out = findDateConflicts(text);
  assert.equal(out.conflicting, true);
  assert.equal(out.dates.length, 3);
  assert.ok(out.dates.some((d) => d.includes('December 4')));
  assert.ok(out.dates.some((d) => d.includes('December 7')));
  assert.ok(out.dates.some((d) => d.includes('December 9')));
});

test('one deadline date -> not conflicting', () => {
  const out = findDateConflicts('The paper is due December 5. Submit through the portal.');
  assert.equal(out.conflicting, false);
  assert.deepEqual(out.dates, ['December 5']);
});

test('same date written two ways -> not conflicting', () => {
  const out = findDateConflicts('Due Dec 5. The deadline is December 5, please submit by then.');
  assert.equal(out.conflicting, false);
  assert.equal(out.dates.length, 1);
});

test('same month-day in two different years -> conflicting', () => {
  const out = findDateConflicts('The deadline was Dec 5 2025. No, the deadline is Dec 5 2026.');
  assert.equal(out.conflicting, true);
});

test('yearless date plus same date with a year -> not conflicting', () => {
  const out = findDateConflicts('Due Dec 5. The deadline is December 5, 2026.');
  assert.equal(out.conflicting, false);
});

test('two dates but no deadline word -> not conflicting (gate)', () => {
  const out = findDateConflicts('Published December 4. The workshop runs December 7.');
  assert.equal(out.conflicting, false);
  assert.deepEqual(out.dates, []);
});

test('ISO dates with a deadline word -> conflicting', () => {
  const out = findDateConflicts('Submission deadline: 2026-12-05. Correction: the deadline is 2026-12-09.');
  assert.equal(out.conflicting, true);
  assert.equal(out.dates.length, 2);
});
