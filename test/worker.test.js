import test from 'node:test';
import assert from 'node:assert/strict';

import {
  createWorker,
  linearGraphql,
  buildIssueTitle,
  buildIssueDescription,
  verifyHmacSignature,
  STATE_COOKIE,
  LINEAR_AUTHORIZE_URL,
  LINEAR_TOKEN_URL,
  LINEAR_GRAPHQL_URL,
  LINEAR_SCOPE,
} from '../src/index.js';
import { scanPublicCopy } from '../scripts/wording-scan.mjs';

const CLIENT_ID = 'linear-client-id-value';
const CLIENT_SECRET = 'linear-client-secret-value';
const SYNC_SECRET = 'rewuu-sync-secret-value';
const REDIRECT_URI = 'https://rewuu-linear-app.example.workers.dev/oauth/callback';

function makeKv() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, value) {
      store.set(key, value);
    },
  };
}

function envFor(overrides = {}) {
  return {
    LINEAR_CLIENT_ID: CLIENT_ID,
    LINEAR_CLIENT_SECRET: CLIENT_SECRET,
    REWUU_SYNC_SECRET: SYNC_SECRET,
    REDIRECT_URI,
    LINEAR_KV: makeKv(),
    ...overrides,
  };
}

function get(path, headers = {}) {
  return new Request(`https://rewuu-linear-app.example.workers.dev${path}`, { method: 'GET', headers });
}

function post(path, body, headers = {}) {
  return new Request(`https://rewuu-linear-app.example.workers.dev${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
}

function jsonResponse(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'content-type': 'application/json' },
  });
}

async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));
  return Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
}

function sampleConversation() {
  return {
    id: 'conv_123',
    form_name: 'Customer feedback',
    completed_at: '2026-12-20T10:00:00.000Z',
    answers: [
      { question: 'What were you trying to do today?', answer: 'Set up a feedback form for my store.' },
      { question: 'Anything else we should know?', answer: 'It was quick.' },
    ],
  };
}

test('GET /health returns ok JSON', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/health'), envFor());
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { ok: true, service: 'rewuu-linear-app' });
});

test('GET / install page links to Rewuu, privacy, terms and oauth start', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/'), envFor());
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /Rewuu Feedback Forms/);
  assert.match(body, /https:\/\/rewuu\.com/);
  assert.match(body, /https:\/\/rewuu\.com\/privacy/);
  assert.match(body, /https:\/\/rewuu\.com\/terms/);
  assert.match(body, /href="\/oauth\/start"/);
  assert.match(body, /Connect to Linear/);
});

test('GET /oauth/start redirects to Linear authorize with state cookie and scope', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor());
  assert.equal(response.status, 302);
  const location = new URL(response.headers.get('location'));
  assert.equal(`${location.origin}${location.pathname}`, LINEAR_AUTHORIZE_URL);
  assert.equal(location.searchParams.get('client_id'), CLIENT_ID);
  assert.equal(location.searchParams.get('response_type'), 'code');
  assert.equal(location.searchParams.get('redirect_uri'), REDIRECT_URI);
  assert.equal(location.searchParams.get('scope'), LINEAR_SCOPE);
  assert.equal(location.searchParams.get('scope'), 'read,issues:create');
  const state = location.searchParams.get('state');
  assert.ok(state && state.length >= 32);
  const cookie = response.headers.get('set-cookie');
  assert.match(cookie, new RegExp(`^${STATE_COOKIE}=${state};`));
  assert.match(cookie, /HttpOnly/);
  assert.match(cookie, /Secure/);
});

test('GET /oauth/start without client id returns 503', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/oauth/start'), envFor({ LINEAR_CLIENT_ID: '' }));
  assert.equal(response.status, 503);
});

test('GET /oauth/callback rejects mismatched state', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url) => {
      calls.push(url);
      return jsonResponse({});
    },
  });
  const request = get('/oauth/callback?code=abc&state=query-state', {
    cookie: `${STATE_COOKIE}=cookie-state`,
  });
  const response = await worker.fetch(request, envFor());
  assert.equal(response.status, 400);
  assert.equal(calls.length, 0);
});

test('GET /oauth/callback exchanges code, reads viewer/org/teams, stores connection, shows confirmation', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      if (url === LINEAR_TOKEN_URL) {
        return jsonResponse({
          access_token: 'linear-access-token',
          token_type: 'Bearer',
          expires_in: 3600,
          scope: 'read,issues:create',
        });
      }
      if (url === LINEAR_GRAPHQL_URL) {
        return jsonResponse({
          data: {
            viewer: { id: 'user-1', name: 'Rewuu Tester', email: 'ali@rewuu.com' },
            organization: { id: 'org-1', name: 'Rewuu', urlKey: 'rewuu' },
            teams: {
              nodes: [
                { id: 'team-1', key: 'REW', name: 'Rewuu' },
                { id: 'team-2', key: 'SUP', name: 'Support' },
              ],
            },
          },
        });
      }
      return jsonResponse({}, 404);
    },
  });
  const env = envFor();
  const request = get('/oauth/callback?code=linear-code&state=state-1', {
    cookie: `${STATE_COOKIE}=state-1`,
  });
  const response = await worker.fetch(request, env);
  assert.equal(response.status, 200);
  const body = await response.text();
  assert.match(body, /connected to Linear/i);
  assert.match(body, /Rewuu Tester/);
  assert.match(body, /Rewuu/);
  assert.match(body, /Support/);

  const tokenCall = calls.find((call) => call.url === LINEAR_TOKEN_URL);
  assert.ok(tokenCall, 'token endpoint called');
  assert.equal(tokenCall.init.method, 'POST');
  assert.equal(tokenCall.init.headers['content-type'], 'application/x-www-form-urlencoded');
  const params = new URLSearchParams(tokenCall.init.body);
  assert.equal(params.get('grant_type'), 'authorization_code');
  assert.equal(params.get('code'), 'linear-code');
  assert.equal(params.get('client_id'), CLIENT_ID);
  assert.equal(params.get('client_secret'), CLIENT_SECRET);
  assert.equal(params.get('redirect_uri'), REDIRECT_URI);

  const graphqlCall = calls.find((call) => call.url === LINEAR_GRAPHQL_URL);
  assert.ok(graphqlCall, 'graphql endpoint called');
  assert.equal(graphqlCall.init.headers.authorization, 'Bearer linear-access-token');
  assert.match(graphqlCall.init.body, /viewer/);
  assert.match(graphqlCall.init.body, /organization/);
  assert.match(graphqlCall.init.body, /teams/);

  const stored = JSON.parse(env.LINEAR_KV.store.get('connection:user-1'));
  assert.equal(stored.access_token, 'linear-access-token');
  assert.equal(stored.organization_name, 'Rewuu');
  assert.equal(stored.team_id, 'team-1');
  assert.equal(stored.teams.length, 2);
  const storedDefault = JSON.parse(env.LINEAR_KV.store.get('connection:default'));
  assert.equal(storedDefault.user_id, 'user-1');
});

test('GET /oauth/callback returns 502 when Linear declines the token', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({ error: 'invalid_grant' }, 400),
  });
  const request = get('/oauth/callback?code=linear-code&state=s', { cookie: `${STATE_COOKIE}=s` });
  const response = await worker.fetch(request, envFor());
  assert.equal(response.status, 502);
});

test('linearGraphql posts the query with Bearer auth', async () => {
  const calls = [];
  const result = await linearGraphql({
    query: 'query { viewer { id } }',
    variables: { a: 1 },
    accessToken: 'tok',
    fetchImpl: async (url, init) => {
      calls.push({ url, init });
      return jsonResponse({ data: { viewer: { id: 'u1' } } });
    },
  });
  assert.equal(calls[0].url, LINEAR_GRAPHQL_URL);
  assert.equal(calls[0].init.headers.authorization, 'Bearer tok');
  assert.deepEqual(JSON.parse(calls[0].init.body), { query: 'query { viewer { id } }', variables: { a: 1 } });
  assert.equal(result.data.data.viewer.id, 'u1');
});

test('buildIssueTitle uses the form name and stays bounded', () => {
  assert.equal(buildIssueTitle({ conversation: sampleConversation() }), 'Feedback: Customer feedback');
  const long = buildIssueTitle({ conversation: { form_name: 'x'.repeat(500) } });
  assert.ok(long.length <= 140);
});

test('buildIssueDescription formats questions and answers as Markdown', () => {
  const text = buildIssueDescription({ conversation: sampleConversation() });
  assert.match(text, /^## Customer feedback/);
  assert.match(text, /Conversation: conv_123/);
  assert.match(text, /\*\*What were you trying to do today\?\*\*/);
  assert.match(text, /Set up a feedback form for my store\./);
  assert.doesNotMatch(text, /\(no answer\)/);
});

test('buildIssueDescription handles empty answers', () => {
  const text = buildIssueDescription({ conversation: { id: 'c1', answers: [] } });
  assert.match(text, /No answers were recorded\./);
});

test('buildIssueDescription caps large answers', () => {
  const text = buildIssueDescription({
    conversation: {
      id: 'c2',
      answers: [{ question: 'Q', answer: 'a'.repeat(5000) }],
    },
  });
  assert.ok(text.length < 5000);
});

test('POST /webhooks/rewuu fails closed when secret is unset', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }),
    envFor({ REWUU_SYNC_SECRET: '' }),
  );
  assert.equal(response.status, 503);
});

test('POST /webhooks/rewuu rejects wrong bearer', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: 'Bearer nope' }),
    envFor(),
  );
  assert.equal(response.status, 401);
});

test('POST /webhooks/rewuu becomes 404 when Linear is not connected', async () => {
  const worker = createWorker();
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    envFor(),
  );
  assert.equal(response.status, 404);
});

test('POST /webhooks/rewuu returns 409 when no team is available', async () => {
  const worker = createWorker();
  const env = envFor();
  await env.LINEAR_KV.put(
    'connection:default',
    JSON.stringify({ access_token: 'linear-access-token', teams: [], team_id: '' }),
  );
  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 409);
});

test('POST /webhooks/rewuu creates a Linear issue with Bearer auth', async () => {
  const calls = [];
  const worker = createWorker({
    fetchImpl: async (url, init = {}) => {
      calls.push({ url, init });
      return jsonResponse({
        data: {
          issueCreate: {
            success: true,
            issue: { id: 'issue-1', identifier: 'REW-42', title: 'Feedback: Customer feedback', url: 'https://linear.app/rewuu/issue/REW-42' },
          },
        },
      });
    },
  });
  const env = envFor();
  await env.LINEAR_KV.put(
    'connection:default',
    JSON.stringify({ access_token: 'linear-access-token', teams: [{ id: 'team-1', key: 'REW', name: 'Rewuu' }], team_id: 'team-1' }),
  );

  const response = await worker.fetch(
    post('/webhooks/rewuu', { conversation: sampleConversation() }, { authorization: `Bearer ${SYNC_SECRET}` }),
    env,
  );
  assert.equal(response.status, 201);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.issue.id, 'issue-1');
  assert.equal(data.issue.identifier, 'REW-42');
  assert.equal(data.team_id, 'team-1');

  const call = calls.find((entry) => entry.url === LINEAR_GRAPHQL_URL);
  assert.ok(call, 'graphql endpoint called');
  assert.equal(call.init.headers.authorization, 'Bearer linear-access-token');
  const payload = JSON.parse(call.init.body);
  assert.match(payload.query, /issueCreate/);
  assert.equal(payload.variables.input.teamId, 'team-1');
  assert.match(payload.variables.input.title, /^Feedback: /);
  assert.match(payload.variables.input.description, /What were you trying to do today\?/);
});

test('POST /webhooks/rewuu accepts a valid HMAC signature', async () => {
  const worker = createWorker({
    fetchImpl: async () => jsonResponse({
      data: {
        issueCreate: {
          success: true,
          issue: { id: 'issue-2', identifier: 'SUP-7', title: 'Feedback', url: 'https://linear.app/x' },
        },
      },
    }),
  });
  const env = envFor();
  await env.LINEAR_KV.put(
    'connection:default',
    JSON.stringify({ access_token: 'linear-access-token', teams: [{ id: 'team-2', key: 'SUP', name: 'Support' }], team_id: 'team-2' }),
  );
  const payload = JSON.stringify({ conversation: sampleConversation() });
  const signature = await hmacHex(SYNC_SECRET, payload);
  const response = await worker.fetch(
    post('/webhooks/rewuu', payload, { 'x-rewuu-signature': `sha256=${signature}` }),
    env,
  );
  assert.equal(response.status, 201);
  const data = await response.json();
  assert.equal(data.ok, true);
  assert.equal(data.team_id, 'team-2');
});

test('verifyHmacSignature rejects malformed signatures', async () => {
  assert.equal(await verifyHmacSignature(SYNC_SECRET, 'x', 'sha256=zz'), false);
  assert.equal(await verifyHmacSignature('', 'x', 'sha256=zz'), false);
});

test('unknown routes return 404 JSON', async () => {
  const worker = createWorker();
  const response = await worker.fetch(get('/nope'), envFor());
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { ok: false, error: 'Not found' });
});

test('public copy has no banned phrases', async () => {
  const findings = await scanPublicCopy(new URL('..', import.meta.url).pathname);
  assert.deepEqual(findings, []);
});
