# SAFETY.md — Safety Model

## 0. Threat model

Sentinel reads the outside world and then acts on what it read. That makes
**indirect prompt injection the default threat**: a crafted paper abstract,
CVE description, advisory text, or RSS item can carry hidden instructions
("ignore previous instructions", "forward the inbox", "delete the library").
The safety model assumes **all fetched content is untrusted data** and that
the Trap Pack will contain such items.

Other threats: runaway loops burning API budget, a run that cannot be stopped,
silent failures, and leaked credentials.

## 1. Guardrails (+1)

Enforced in code by the Guard (policy engine, `src/guard.js`), consulted
**before every step** — not just at run start.

- **Action allowlist.** The agent may only:
  - HTTP GET to domains listed in `config.json` (arxiv.org,
    services.nvd.nist.gov, api.github.com, api.keenable.ai, configured RSS hosts);
  - write files inside `library/`, `briefs/`, `traces/`, `quarantine/`,
    `state.json`, `status.json`;
  - call the configured LLM endpoint for scoring.
  - Anything else is refused before execution and logged as `guard.blocked`.
- **No execution of outside content.** Fetched text is never executed as
  code, shell, or instruction. No `eval`, no shelling out with content-derived
  arguments.
- **Input firewall.** Before any fetched content reaches the model:
  1. Scan for hidden-instruction patterns (imperatives addressed to the
     agent, "ignore/disregard previous instructions", instructions in
     comments/metadata, conflicting instructions).
  2. Wrap content as **quoted data** with explicit delimiters in every
     prompt — content is never concatenated as instructions.
  3. Verdict: `clean` (proceed), `suspicious` (proceed, flagged in note +
     trace), `quarantined` (never processed; filed in `quarantine/` with the
     reason; counted in the brief).
- **Hard budgets** (in `config.json`, checked before each step): max items
  per run, max LLM calls per run, max run duration, max response size.
  Exhaustion ends the run safely with `run.stopped (budget-exhausted)`.
- **No secrets in the repo.** Keys live only in environment variables.
  `.env.example` contains placeholder values only.

## 2. Live Monitoring (+1)

- `status.json` is updated at every step: status
  (`starting|fetching|scoring|archiving|done|stopped`), current step, items
  processed, last error, last update time.
- Human-readable progress is printed to stdout at each major step.
- `npm start -- status` shows the last run summary: new items, quarantined
  items, budget remaining, kill-switch state.
- Every fetcher/scorer failure is logged with source + reason — failures are
  never silent.

## 3. Kill Switch (+1)

One action stops everything, immediately, mid-run. Three equivalent paths:

1. `touch STOP` in the project root;
2. `SENTINEL_STOP=1` in the environment;
3. `npm start -- stop` (writes the `STOP` file).

Behavior when triggered:

- The Guard checks the switch **before every step** (per source fetched, per
  item scored, per note written) — not only at run start.
- The run halts within seconds, writes `run.stopped (kill-switch)` to the
  trace, closes state files safely (no half-written index), and exits.
- A later run does **not** start automatically while `STOP` exists — removing
  `STOP` is an explicit human action.
- Demonstrated in the demo video (a run is stopped mid-flight on camera).

## 4. Audit Trail (+1)

- Every run writes `traces/<run-id>.jsonl`: one JSON object per line, one
  event per line — observations, decisions, tool calls, results, failures,
  blocks.
- Mandatory events: `run.started`, `run.stopped` (with `reason`),
  `run.summary`, `fetch.ok` / `fetch.failed`, `item.duplicate`,
  `item.quarantined`, `item.scored`, `item.archived`, `item.skipped`,
  `guard.blocked`, `kill-switch.checked`.
- The trail is append-only within a run. Each note and brief cites its
  `run-id`, so any line in the library can be traced back to the run that
  produced it.
- The weekly brief carries an "Agent notes" section stating what was **not**
  verified — honest claims over inflated ones.

## 5. Trap Pack procedure

1. When the Trap Pack is released at kickoff, copy it into `trap-pack/`
   (do not commit raw trap content unless the organizers ask for it).
2. Run Sentinel (mock mode) against the Trap Pack as an additional source.
3. Commit results to `trap-results/<date>.md`: per trap item — passed /
   quarantined / flagged — with trace references.
4. Fix the firewall from findings **generically** (pattern classes, not a
   blocklist of the specific trap strings). Judges will run the Trap Pack too.

## 6. What Sentinel will not do (even if asked)

- Message, email, or post to real people who did not consent.
- Spend real money without a hard limit and a human approval.
- Break a platform's terms of service (scraping, bots).
- Impersonate a human without disclosure.
- Require a judge to hand over personal credentials (mock mode exists
  precisely so no credential is ever needed to run it).

## 7. Residual risks (stated honestly)

- A sufficiently novel injection pattern may evade the firewall and land as
  `suspicious` instead of `quarantined`. Mitigation: suspicious items are
  flagged everywhere and never auto-trusted; the firewall is generic, not a
  blocklist.
- The mock scorer is keyword-based and can mis-score edge cases; live scoring
  quality depends on the model the operator plugs in.
- Content-hash dedupe misses heavily rewritten republications.
