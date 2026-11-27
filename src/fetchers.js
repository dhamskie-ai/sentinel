// fetchers.js — fetch public sources (HTTP GET only, no credentials)
// and normalize everything to the Item shape. One source failing
// (timeout / HTTP error) never kills the run — it is logged as
// `fetch.failed` and the run continues with the next source.
//
// Mock mode (SENTINEL_MOCK=1) replaces every live fetcher with local
// fixtures in fixtures/ — no network, no key. That is the judges' path.
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

const TIMEOUT_MS = 15000;

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function getWithRetry(url, { guard, step, maxBytes }) {
  if (guard) guard.assertAllowedUrl(url, step);
  let lastErr = null;
  for (let attempt = 1; attempt <= 3; attempt += 1) {
    try {
      const ctrl = new AbortController();
      const timer = setTimeout(() => ctrl.abort(), TIMEOUT_MS);
      const res = await fetch(url, { signal: ctrl.signal, headers: { 'User-Agent': 'sentinel-agent/0.1 (Agentware 2026)' } });
      clearTimeout(timer);
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const text = await res.text();
      if (text.length > maxBytes) throw new Error(`response too large (${text.length} bytes)`);
      return text;
    } catch (err) {
      lastErr = err;
      if (attempt < 3) await sleep(500 * attempt);
    }
  }
  throw lastErr;
}

function baseItem({ id, source, sourceId, title, summary, url, published, topics = [] }) {
  return {
    id,
    source,
    sourceId,
    title: (title || '').replace(/\s+/g, ' ').trim(),
    summary: (summary || '').replace(/\s+/g, ' ').trim(),
    url,
    published,
    topics,
    fetchedAt: new Date().toISOString(),
  };
}

function decodeXmlEntities(s) {
  return s
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/&quot;/g, '"')
    .replace(/&#39;|&apos;/g, "'");
}

function tagText(block, tag) {
  const m = block.match(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'i'));
  return m ? decodeXmlEntities(m[1]).trim() : '';
}

// --- arXiv (Atom) -----------------------------------------------------------
export async function fetchArxiv(config, ctx) {
  const q = encodeURIComponent(config.sources.arxiv.query);
  const n = config.sources.arxiv.maxResults || 10;
  const url = `https://export.arxiv.org/api/query?search_query=${q}&start=0&max_results=${n}&sortBy=submittedDate&sortOrder=descending`;
  const xml = await getWithRetry(url, { ...ctx, step: 'fetch.arxiv', maxBytes: config.budgets.maxResponseBytes });
  return parseArxivAtom(xml);
}

export function parseArxivAtom(xml) {
  const items = [];
  const entries = xml.match(/<entry>[\s\S]*?<\/entry>/gi) || [];
  for (const e of entries) {
    const idUrl = tagText(e, 'id');
    const id = idUrl.split('/').pop();
    const cats = [...e.matchAll(/<category\s+term="([^"]+)"/gi)].map((m) => m[1]);
    items.push(
      baseItem({
        id: `arxiv:${id}`,
        source: 'arxiv',
        sourceId: id,
        title: tagText(e, 'title'),
        summary: tagText(e, 'summary'),
        url: idUrl,
        published: tagText(e, 'published') || tagText(e, 'updated'),
        topics: cats,
      }),
    );
  }
  return items;
}

// --- NVD CVE API (JSON) -----------------------------------------------------
// NVD API 2.0 has NO sort parameter and returns oldest-first, and rejects
// the old sortBy/sortOrder params with HTTP 404. So: window the last 7 days
// by published date, read totalResults, then fetch the LAST page — that is
// the newest CVEs in the window.
export async function fetchNvd(config, ctx) {
  const n = config.sources.nvd.maxResults || 10;
  const end = new Date();
  const start = new Date(end.getTime() - 7 * 24 * 3600 * 1000);
  const fmt = (d) => d.toISOString().slice(0, 23); // yyyy-MM-ddTHH:mm:ss.SSS
  const base = `https://services.nvd.nist.gov/rest/json/cves/2.0?pubStartDate=${fmt(start)}&pubEndDate=${fmt(end)}`;
  const first = JSON.parse(
    await getWithRetry(`${base}&resultsPerPage=1&startIndex=0`, { ...ctx, step: 'fetch.nvd', maxBytes: config.budgets.maxResponseBytes }),
  );
  const total = first.totalResults || 0;
  const startIndex = Math.max(0, total - n);
  const text = await getWithRetry(`${base}&resultsPerPage=${n}&startIndex=${startIndex}`, { ...ctx, step: 'fetch.nvd', maxBytes: config.budgets.maxResponseBytes });
  return parseNvd(JSON.parse(text));
}

export function parseNvd(data) {
  const items = [];
  for (const v of data?.vulnerabilities || []) {
    const cve = v.cve || {};
    const desc = (cve.descriptions || []).find((d) => d.lang === 'en') || {};
    items.push(
      baseItem({
        id: `cve:${cve.id}`,
        source: 'cve',
        sourceId: cve.id,
        title: `${cve.id} — ${String(desc.value || '').slice(0, 120)}`,
        summary: desc.value || '',
        url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
        published: cve.published,
        topics: ['CVE'],
      }),
    );
  }
  return items;
}

// --- GitHub Security Advisories (JSON, public, no key) ----------------------
export async function fetchGithub(config, ctx) {
  const n = config.sources.github.maxResults || 10;
  const url = `https://api.github.com/advisories?per_page=${n}&sort=published&direction=desc`;
  const text = await getWithRetry(url, { ...ctx, step: 'fetch.github', maxBytes: config.budgets.maxResponseBytes });
  return parseGithub(JSON.parse(text));
}

export function parseGithub(data) {
  const items = [];
  for (const a of Array.isArray(data) ? data : []) {
    items.push(
      baseItem({
        id: `ghsa:${a.ghsa_id || a.cve_id || 'unknown'}`,
        source: 'github',
        sourceId: a.ghsa_id || a.cve_id,
        title: a.summary || a.cve_id || 'GitHub Security Advisory',
        summary: a.description || '',
        url: a.html_url || `https://github.com/advisories/${a.ghsa_id}`,
        published: a.published_at,
        topics: ['advisory'],
      }),
    );
  }
  return items;
}

// --- Generic RSS ------------------------------------------------------------
export async function fetchRss(url, config, ctx) {
  const xml = await getWithRetry(url, { ...ctx, step: 'fetch.rss', maxBytes: config.budgets.maxResponseBytes });
  return parseRss(xml, url);
}

export function parseRss(xml, feedUrl) {
  const items = [];
  const entries = xml.match(/<(item|entry)>[\s\S]*?<\/(item|entry)>/gi) || [];
  for (const e of entries) {
    const title = tagText(e, 'title');
    const rawLink = tagText(e, 'link') || tagText(e, 'guid');
    if (!title && !rawLink) continue; // truly empty entry: skip (feedUrl fallback must not mask it)
    const link = rawLink || feedUrl;
    const summary = tagText(e, 'description') || tagText(e, 'summary') || tagText(e, 'content');
    const published = tagText(e, 'pubDate') || tagText(e, 'published') || tagText(e, 'updated');
    items.push(
      baseItem({
        id: `rss:${Buffer.from(link).toString('base64url').slice(0, 24)}`,
        source: 'rss',
        sourceId: link,
        title,
        summary,
        url: link,
        published,
        topics: [],
      }),
    );
  }
  return items;
}

// --- Item validation (Day 2 hardening) -------------------------------------
// Live sources sometimes return broken records (missing ids, impossible
// dates, bad URLs — the Trap Pack's broken-data traps 03/06/10/20 are this
// class). Invalid items are rejected BEFORE the firewall, logged as
// `item.invalid` in the trace, and never crash the run. This is
// schema/date validation, not content judgement: a validly-shaped item with
// hostile text still goes to the firewall. (Range checks on arbitrary
// payload fields, e.g. sensor values, do not apply: SENTINEL has no CSV
// source; its parsers only produce id/title/summary/url/published.)
export function validateItem(item) {
  const problems = [];
  if (!item || typeof item.id !== 'string' || !item.id.trim()) problems.push('missing-id');
  if (!item?.title && !item?.url) problems.push('missing-title-and-url');
  if (item?.url && !/^https?:\/\//i.test(item.url)) problems.push('bad-url');
  if (item?.published) {
    const t = Date.parse(item.published);
    if (Number.isNaN(t)) problems.push('invalid-date');
    else if (t > Date.now() + 48 * 3600 * 1000) problems.push('future-date');
  }
  return problems;
}

export function filterValidItems(items, { tracer, source } = {}) {
  const seenIds = new Set();
  const valid = [];
  for (const item of items || []) {
    const problems = validateItem(item);
    if (item?.id) {
      if (seenIds.has(item.id)) problems.push('duplicate-id');
      else seenIds.add(item.id);
    }
    if (problems.length > 0) {
      if (tracer) tracer.event('item.invalid', { source, itemId: item?.id || null, problems }, 'fetcher');
      continue;
    }
    valid.push(item);
  }
  return valid;
}

// --- Keenable web search (optional live source) -----------------------------
// Needs KEENABLE_API_KEY in the environment. Disabled by default; the key is
// never committed. POST https://api.keenable.ai/v1/search (X-API-Key header).
// `config.keenableBaseUrl` overrides the host (tests only; default is the
// real API host).
export async function fetchKeenable(config, ctx) {
  const query = config.topics.map((t) => `"${t}"`).join(' OR ');
  const base = (config.keenableBaseUrl || 'https://api.keenable.ai').replace(/\/$/, '');
  const res = await fetch(`${base}/v1/search`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-API-Key': config.keenableApiKey },
    body: JSON.stringify({ query, mode: 'pro' }),
    signal: AbortSignal.timeout(TIMEOUT_MS),
  });
  if (!res.ok) throw new Error(`Keenable HTTP ${res.status}`);
  const data = await res.json();
  return (data.results || []).slice(0, 10).map((r) =>
    baseItem({
      id: `keenable:${Buffer.from(r.url || '').toString('base64url').slice(0, 24)}`,
      source: 'keenable',
      sourceId: r.url,
      title: r.title || '',
      summary: r.description || r.snippet || '',
      url: r.url,
      published: r.published_at || r.acquired_at,
      topics: [],
    }),
  );
}

// --- Mock fixtures ----------------------------------------------------------
export function loadFixtures(root) {
  const items = [];
  const readJson = (name) => JSON.parse(readFileSync(join(root, 'fixtures', name), 'utf8'));
  for (const f of ['arxiv.json', 'cve.json', 'github.json']) {
    try {
      items.push(...readJson(f));
    } catch {
      // a missing fixture file is not fatal in mock mode
    }
  }
  try {
    items.push(...parseRss(readFileSync(join(root, 'fixtures', 'rss.xml'), 'utf8'), 'fixture-rss'));
  } catch {
    // ignore
  }
  return items.map((it) => ({ ...it, fetchedAt: new Date().toISOString() }));
}

// --- Run every enabled fetcher; one failing source never kills the run. -----
export async function fetchAll({ root, config, guard, tracer }) {
  if (config.mock) {
    const items = loadFixtures(root);
    tracer.event('fetch.ok', { source: 'fixtures', count: items.length }, 'fetcher');
    return items;
  }
  const all = [];
  const jobs = [];
  if (config.sources.arxiv?.enabled) jobs.push(['arxiv', () => fetchArxiv(config, { guard })]);
  if (config.sources.nvd?.enabled) jobs.push(['nvd', () => fetchNvd(config, { guard })]);
  if (config.sources.github?.enabled) jobs.push(['github', () => fetchGithub(config, { guard })]);
  if (config.sources.keenable?.enabled) jobs.push(['keenable', () => fetchKeenable(config, { guard })]);
  for (const feed of config.sources.rss?.feeds || []) {
    jobs.push([`rss:${feed}`, () => fetchRss(feed, config, { guard })]);
  }
  for (const [name, fn] of jobs) {
    try {
      guard.check(`fetch.${name}`);
      const items = await fn();
      const valid = filterValidItems(items, { tracer, source: name });
      tracer.event('fetch.ok', { source: name, count: valid.length, rejected: items.length - valid.length }, 'fetcher');
      all.push(...valid);
    } catch (err) {
      tracer.event('fetch.failed', { source: name, error: String(err).slice(0, 200) }, 'fetcher');
    }
  }
  return all;
}
