// tracer.js — Audit Trail. One JSON object per line, append-only per run.
// Every observation, decision, tool call and failure is recorded here;
// the trace — not the README — is the proof of what a run did.
import { appendFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';

export function newRunId(date = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return (
    `${date.getUTCFullYear()}${p(date.getUTCMonth() + 1)}${p(date.getUTCDate())}-` +
    `${p(date.getUTCHours())}${p(date.getUTCMinutes())}${p(date.getUTCSeconds())}`
  );
}

export class Tracer {
  constructor({ root, runId }) {
    this.runId = runId;
    this.seq = 0;
    this.path = join(root, 'traces', `${runId}.jsonl`);
    mkdirSync(join(root, 'traces'), { recursive: true });
  }

  event(event, detail = {}, actor = 'agent') {
    this.seq += 1;
    const line = JSON.stringify({
      ts: new Date().toISOString(),
      run: this.runId,
      seq: this.seq,
      event,
      detail,
      actor,
    });
    appendFileSync(this.path, `${line}\n`, 'utf8');
    return line;
  }
}
