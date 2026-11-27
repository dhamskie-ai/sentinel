#!/usr/bin/env node
// sentinel — CLI entry point.
//   sentinel --once [--dry-run] [--brief]   one run (live or mock)
//   sentinel status                        last run summary
//   sentinel stop                          engage the kill switch
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { ROOT } from './config.js';
import { runOnce } from './run.js';

function usage() {
  console.log(`sentinel — Research Watch Agent

Usage:
  sentinel --once [--dry-run] [--brief]   run once (live sources, or fixtures with SENTINEL_MOCK=1)
  sentinel status                          show the last run status
  sentinel stop                            engage the kill switch (writes STOP file)

Environment (see .env.example):
  SENTINEL_MOCK=1   fixtures instead of live sources
  SENTINEL_STOP=1   kill switch
  LLM_BASE_URL / LLM_API_KEY / LLM_MODEL   live scoring (else mock scorer)
  KEENABLE_API_KEY   enables the optional Keenable web-search source
`);
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];

  if (cmd === 'status') {
    const p = join(ROOT, 'status.json');
    if (!existsSync(p)) {
      console.log('No run yet. Run `sentinel --once` first.');
      return;
    }
    console.log(readFileSync(p, 'utf8'));
    return;
  }

  if (cmd === 'stop') {
    writeFileSync(join(ROOT, 'STOP'), `${new Date().toISOString()}\n`, 'utf8');
    console.log('Kill switch engaged (STOP file written). Remove STOP to run again.');
    return;
  }

  if (cmd === '--once' || cmd === undefined || args.includes('--once')) {
    const summary = await runOnce({ root: ROOT, argv: args });
    // A stopped run (kill switch / budget) is a safe, recorded outcome:
    // exit code 0, status `stopped` in the trace and status.json.
    process.exit(0);
  }

  if (cmd === '--help' || cmd === '-h') {
    usage();
    return;
  }

  console.error(`Unknown command: ${cmd}`);
  usage();
  process.exit(2);
}

main().catch((err) => {
  console.error(`[sentinel] fatal: ${err.message}`);
  process.exit(1);
});
