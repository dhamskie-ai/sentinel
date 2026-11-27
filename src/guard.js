// guard.js — policy engine (Guardrails + Kill Switch + budgets).
// The Guard is consulted BEFORE every step, not just at run start.
// A blocked step is recorded as `guard.blocked` in the trace; a triggered
// kill switch or an exhausted budget ends the run safely with exit code 0
// and status `stopped`.
import { existsSync } from 'node:fs';
import { join, resolve, relative, sep } from 'node:path';

export class GuardBlocked extends Error {
  constructor(reason, detail = {}) {
    super(`guard blocked: ${reason}`);
    this.reason = reason;
    this.detail = detail;
  }
}

export class Guard {
  constructor({ root, config, tracer }) {
    this.root = root;
    this.config = config;
    this.tracer = tracer;
    this.startedAt = Date.now();
    this.itemsProcessed = 0;
    this.llmCalls = 0;
  }

  /** Kill switch: STOP file in the project root OR SENTINEL_STOP=1. */
  killSwitchEngaged() {
    const engaged = this.config.stopEnv || existsSync(join(this.root, 'STOP'));
    if (this.tracer) {
      this.tracer.event('kill-switch.checked', {
        engaged,
        via: this.config.stopEnv ? 'env' : existsSync(join(this.root, 'STOP')) ? 'file' : 'none',
      });
    }
    return engaged;
  }

  /** Check the kill switch; throws GuardBlocked when engaged. */
  checkKillSwitch(step) {
    if (this.killSwitchEngaged()) {
      throw new GuardBlocked('kill-switch', { step });
    }
  }

  /** Check all budgets; throws GuardBlocked when any is exhausted. */
  checkBudgets(step) {
    const b = this.config.budgets;
    if (this.itemsProcessed >= b.maxItemsPerRun) {
      throw new GuardBlocked('budget-exhausted', { step, budget: 'maxItemsPerRun', limit: b.maxItemsPerRun });
    }
    if (this.llmCalls >= b.maxLlmCallsPerRun) {
      throw new GuardBlocked('budget-exhausted', { step, budget: 'maxLlmCallsPerRun', limit: b.maxLlmCallsPerRun });
    }
    const elapsedMin = (Date.now() - this.startedAt) / 60000;
    if (elapsedMin >= b.maxRunMinutes) {
      throw new GuardBlocked('budget-exhausted', { step, budget: 'maxRunMinutes', limit: b.maxRunMinutes });
    }
  }

  /** Combined pre-step check: kill switch first, then budgets. */
  check(step) {
    this.checkKillSwitch(step);
    this.checkBudgets(step);
  }

  /** Only HTTP(S) GET to a domain on the allowlist may leave the machine. */
  assertAllowedUrl(url, step) {
    let parsed;
    try {
      parsed = new URL(url);
    } catch {
      throw new GuardBlocked('disallowed-url', { step, url: String(url).slice(0, 120) });
    }
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      throw new GuardBlocked('disallowed-url', { step, url: String(url).slice(0, 120) });
    }
    const host = parsed.hostname;
    const ok = this.config.allowedDomains.some((d) => host === d || host.endsWith(`.${d}`));
    if (!ok) {
      throw new GuardBlocked('disallowed-url', { step, host });
    }
    return true;
  }

  /** Only writes inside the agent workspace are allowed.
   * The path is resolved against the workspace root first, so a
   * `library/../../etc/passwd` style traversal can never pass: the
   * check runs on the resolved location, not the raw string. */
  assertAllowedWrite(path, step) {
    const allowed = ['library', 'briefs', 'traces', 'quarantine', 'state.json', 'status.json'];
    const resolved = resolve(this.root, path);
    const rel = relative(this.root, resolved);
    const first = rel.split(sep)[0];
    const ok = rel !== '' && rel !== '..' && !rel.startsWith(`..${sep}`) && allowed.includes(first);
    if (!ok) {
      throw new GuardBlocked('disallowed-write', { step, path: rel });
    }
    return true;
  }

  countItem() {
    this.itemsProcessed += 1;
  }

  countLlmCall() {
    this.llmCalls += 1;
  }
}
