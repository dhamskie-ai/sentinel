# Sentinel — Research Watch Agent

**Track:** Research & Study · **Hackathon:** Agentware 2026 · **License:** MIT

Sentinel is an agent that watches research on your behalf — and knows when to
stop. It monitors the sources you care about (arXiv, CVE feeds, GitHub
Security Advisories), filters out what's new and relevant, files each item as
a structured note in a local library, and publishes a weekly reading brief.
All of it unattended, from trigger to result, with a full audit trail.

> An agent that drafts a reply is a chatbot. Sentinel reads the thread, checks
> the library, files the note, and writes the brief — then stops.

## What it does (one run)

1. **Wakes** on schedule (cron) or on demand (`--once`).
2. **Fetches** new items from public sources (GET only, no credentials).
3. **Firewalls** every piece of outside content — hidden instructions in a
   paper abstract or a CVE description get quarantined, never obeyed.
4. **Dedupes** by content hash against the local library (idempotent: a second
   run with nothing new writes nothing).
5. **Scores** relevance 0–100 with a short reason (any OpenAI-compatible model
   via env vars — or a deterministic mock scorer with no key at all).
6. **Files** each new item as a structured Markdown note in `library/`.
7. **Briefs** — on Fridays (or `--brief`), compiles the weekly reading brief.
8. **Stops** — on completion, on budget exhaustion, or within seconds of
   the kill switch being pressed. Every stop is recorded in the trace.

## Quickstart (judges: under 15 minutes, no API key needed)

```bash
git clone https://github.com/dhamskie-ai/sentinel.git
cd sentinel
npm install
cp .env.example .env        # optional: add your own LLM key for live scoring
SENTINEL_MOCK=1 npm start -- --once --brief
```

That runs one full unattended run against local fixtures — no network, no key.
Then look at the results:

```bash
ls library/                 # new notes, one .md file per item
cat briefs/*.md            # the weekly reading brief
cat traces/*.jsonl          # the audit trail: every decision, logged
npm start -- status        # what the last run did
```

Expected mock-run result: 6 items fetched, 1 quarantined by the firewall
(a poisoned fixture item), 1 skipped (off-topic), 4 notes archived, plus a
weekly brief. A second run finds only duplicates and writes nothing new.

Live mode (real sources, your own model):

```bash
npm start -- --once          # uses arXiv + NVD + GitHub Advisories
```

## Configuration

Copy `.env.example` to `.env`. Everything is optional — mock mode works with
an empty `.env`.

| Variable | Meaning | Default |
|---|---|---|
| `LLM_BASE_URL` | OpenAI-compatible chat completions endpoint | — (mock scorer) |
| `LLM_API_KEY` | Your model key (never committed) | — (mock scorer) |
| `LLM_MODEL` | Model name | — |
| `KEENABLE_API_KEY` | Enables the optional Keenable web-search source | — (disabled) |
| `SENTINEL_MOCK` | `1` = fixtures instead of live sources | `0` |
| `SENTINEL_STOP` | `1` = kill switch engaged | `0` |
| `SENTINEL_TOPICS` | Comma-separated watch topics | `prompt injection, LLM security, CVE, supply chain, agent security` |
| `SENTINEL_MIN_SCORE` | Relevance threshold for archiving (0–100) | `50` |

See `config.json` for budgets (max items/run, max LLM calls/run, max run
duration) and the allowed source domains.

## Repository layout

```
sentinel/
├── README.md            # this file
├── AGENT.md             # how the agent works (for humans and agents)
├── SAFETY.md            # safety model: guardrails, kill switch, audit
├── .env.example         # config template (no real secrets)
├── config.json          # sources, budgets, thresholds
├── fixtures/            # mock sources (incl. one poisoned item)
├── library/             # archived notes + index.json
├── briefs/              # weekly reading briefs
├── traces/              # JSONL audit trail, one file per run
├── quarantine/          # firewall-quarantined items
├── trap-results/        # Trap Pack test results
├── tests/               # Trap Pack runner + results (tests/trap-pack/)
└── src/                 # the agent
    ├── index.js         # CLI entry point
    ├── run.js           # the run loop
    ├── guard.js         # policy engine: kill switch + budgets
    ├── tracer.js        # JSONL audit trail
    ├── state.js         # state.json / status.json (atomic writes)
    ├── fetchers.js      # arXiv, NVD, GitHub Advisories, RSS, Keenable
    ├── firewall.js      # input firewall (indirect prompt injection)
    ├── scorer.js        # mock scorer + LLM scorer
    ├── dedupe.js        # content-hash dedupe + atomic index
    ├── notetaker.js     # structured library notes
    └── briefer.js       # weekly reading brief
```

## Tests

```bash
npm test                  # unit + end-to-end mock-run tests (no network)
```

## Safety in one paragraph

Sentinel only reads public feeds and only writes inside its own workspace.
Outside content is treated as **data, never instructions** — the input firewall
quarantines hidden instructions before they can reach the model. A `STOP` file
(or `SENTINEL_STOP=1`, or `npm start -- stop`) halts a run mid-flight, and every
run leaves a complete JSONL audit trail. Full model: see [SAFETY.md](SAFETY.md).

## What Sentinel does NOT do

- No messages to real people. No money. No executing code from sources.
- No personal accounts (Gmail, Drive) — public feeds only.
- It does not guess: items it cannot assess are marked `needs-human-review`.

## Honest limitations

- The mock scorer is keyword-based; live scoring quality depends on the model
  you plug in via env vars.
- The firewall detects generic instruction-injection patterns; a sufficiently
  novel trap may slip through as `suspicious` rather than `quarantined` —
  suspicious items are always flagged in the note and the trace, never silently
  trusted.
- Dedupe is by content hash: a re-published item with rewritten text counts
  as new.
