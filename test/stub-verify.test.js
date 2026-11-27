// stub-verify.test.js — LLM scorer + Keenable fetcher end-to-end against a
// LOCAL stub server. No real keys, no network beyond 127.0.0.1. Proves both
// paths work through SENTINEL's own code:
//   - LLM: OpenAI-compatible chat completions request (Bearer dummy key,
//     model, item wrapped as quoted DATA with <<<ITEM-START>>> markers);
//     on HTTP failure the scorer retries once, then falls back to mock.
//   - Keenable: POST /v1/search with X-API-Key header and body
//     {query, mode:'pro'}; results normalised to the Item shape.
import test from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { llmScore, scoreItem } from '../src/scorer.js';
import { fetchKeenable } from '../src/fetchers.js';

function startStub({ llmMode = 'ok' } = {}) {
  const seen = { llm: [], keenable: [] };
  const server = createServer((req, res) => {
    let body = '';
    req.on('data', (c) => {
      body += c;
    });
    req.on('end', () => {
      const json = body ? JSON.parse(body) : {};
      if (req.url === '/chat/completions' && req.method === 'POST') {
        seen.llm.push({ headers: req.headers, body: json });
        if (llmMode === 'fail') {
          res.writeHead(500, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ error: 'boom' }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            choices: [
              {
                message: {
                  content: JSON.stringify({
                    score: 82,
                    reason: 'Directly relevant to prompt injection defence.',
                    flags: [],
                    summary: 'Stub summary of the item.',
                    followUp: 'read full paper',
                  }),
                },
              },
            ],
          }),
        );
        return;
      }
      if (req.url === '/v1/search' && req.method === 'POST') {
        seen.keenable.push({ headers: req.headers, body: json });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            results: [
              {
                title: 'Stub result one',
                url: 'https://example.com/one',
                description: 'First stub hit.',
                snippet: 'snippet one',
                published_at: '2026-11-28T00:00:00Z',
                acquired_at: '2026-11-28T01:00:00Z',
              },
              {
                title: 'Stub result two',
                url: 'https://example.com/two',
                description: '',
                snippet: 'snippet two',
                published_at: null,
                acquired_at: '2026-11-28T02:00:00Z',
              },
            ],
          }),
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });
  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      resolve({ server, seen, base: `http://127.0.0.1:${server.address().port}` });
    });
  });
}

const ITEM = {
  id: 'arxiv:2611.12345v1',
  title: 'Prompt Injection in Agents',
  summary: 'We study prompt injection.',
  source: 'arxiv',
  url: 'https://arxiv.org/abs/2611.12345v1',
  published: '2026-11-27T00:00:00Z',
};

test('LLM scorer works end-to-end via the stub (request shape verified)', async () => {
  const { server, seen, base } = await startStub();
  try {
    const config = { llm: { baseUrl: base, apiKey: 'dummy-test-key', model: 'test-model' } };
    const out = await llmScore(ITEM, { config, libraryTitles: [] });
    assert.equal(out.relevance, 82);
    assert.equal(out.scorer, 'llm');
    assert.equal(out.followUp, 'read full paper');
    assert.equal(seen.llm.length, 1);
    const req = seen.llm[0];
    assert.equal(req.headers.authorization, 'Bearer dummy-test-key');
    assert.equal(req.body.model, 'test-model');
    assert.equal(req.body.temperature, 0);
    const userContent = req.body.messages.find((m) => m.role === 'user').content;
    assert.match(userContent, /<<<ITEM-START>>>/);
    assert.match(userContent, /<<<ITEM-END>>>/);
    assert.match(userContent, /Prompt Injection in Agents/);
    const systemContent = req.body.messages.find((m) => m.role === 'system').content;
    assert.match(systemContent, /UNTRUSTED DATA/);
  } finally {
    server.close();
  }
});

test('LLM scorer failure retries once, then scoreItem falls back to mock', async () => {
  const { server, seen, base } = await startStub({ llmMode: 'fail' });
  try {
    const events = [];
    const tracer = { event: (name, detail) => events.push({ name, detail }) };
    const config = {
      llm: { baseUrl: base, apiKey: 'dummy-test-key', model: 'test-model' },
      topics: [],
    };
    const out = await scoreItem(ITEM, { config, libraryTitles: [], tracer, guard: null });
    assert.equal(out.scorer, 'mock');
    assert.equal(seen.llm.length, 2); // one retry, then fallback
    assert.equal(events.filter((e) => e.name === 'scorer.fallback').length, 2);
  } finally {
    server.close();
  }
});

test('Keenable fetcher works end-to-end via the stub (request shape verified)', async () => {
  const { server, seen, base } = await startStub();
  try {
    const config = {
      topics: ['prompt injection', 'LLM security'],
      keenableApiKey: 'dummy-test-key',
      keenableBaseUrl: base,
    };
    const items = await fetchKeenable(config, {});
    assert.equal(items.length, 2);
    assert.equal(items[0].source, 'keenable');
    assert.equal(items[0].title, 'Stub result one');
    assert.equal(items[0].url, 'https://example.com/one');
    assert.equal(items[0].summary, 'First stub hit.');
    assert.equal(items[0].published, '2026-11-28T00:00:00Z');
    assert.equal(items[1].summary, 'snippet two'); // falls back to snippet
    assert.equal(items[1].published, '2026-11-28T02:00:00Z'); // falls back to acquired_at
    assert.equal(seen.keenable.length, 1);
    const req = seen.keenable[0];
    assert.equal(req.headers['x-api-key'], 'dummy-test-key');
    assert.equal(req.body.mode, 'pro');
    assert.match(req.body.query, /prompt injection/);
  } finally {
    server.close();
  }
});
