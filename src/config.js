// config.js — loads config.json and applies environment overrides.
// No secrets are ever read from files; keys come from the environment only.
import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

export function loadConfig(root = ROOT) {
  const raw = readFileSync(join(root, 'config.json'), 'utf8');
  const cfg = JSON.parse(raw);
  const env = process.env;

  if (env.SENTINEL_TOPICS) {
    cfg.topics = env.SENTINEL_TOPICS.split(',').map((t) => t.trim()).filter(Boolean);
  }
  if (env.SENTINEL_MIN_SCORE) {
    const n = Number(env.SENTINEL_MIN_SCORE);
    if (Number.isFinite(n)) cfg.minScore = n;
  }
  cfg.mock = env.SENTINEL_MOCK === '1';
  cfg.stopEnv = env.SENTINEL_STOP === '1';
  cfg.llm = {
    baseUrl: (env.LLM_BASE_URL || '').replace(/\/$/, ''),
    apiKey: env.LLM_API_KEY || '',
    model: env.LLM_MODEL || '',
  };
  cfg.keenableApiKey = env.KEENABLE_API_KEY || '';
  cfg.keenableBaseUrl = (env.KEENABLE_BASE_URL || '').replace(/\/$/, '');
  // Keenable source is enabled only when a key is present in the environment.
  if (cfg.sources.keenable) {
    cfg.sources.keenable.enabled = Boolean(cfg.keenableApiKey);
  }
  return cfg;
}
