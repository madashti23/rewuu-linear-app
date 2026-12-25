/**
 * Rewuu Feedback Forms — Linear integration (Cloudflare Worker, zero dependencies).
 *
 * Public OAuth 2.0 integration for Linear:
 *   GET  /health            Health check.
 *   GET  /                  Install page (dedicated install/landing page for Linear).
 *   GET  /oauth/start       Sets a CSRF state cookie and redirects to Linear's authorize URL.
 *   GET  /oauth/callback    Verifies state, exchanges the code for an access token, reads the
 *                           viewer, organization and teams, stores the connection and shows a
 *                           confirmation page.
 *   POST /webhooks/rewuu    Authenticated (Bearer or HMAC-SHA256) sync endpoint that turns a
 *                           completed Rewuu feedback conversation into a Linear issue.
 *
 * Secrets (set with `wrangler secret put`, never committed):
 *   LINEAR_CLIENT_ID, LINEAR_CLIENT_SECRET, REWUU_SYNC_SECRET
 */

export const SERVICE_NAME = 'rewuu-linear-app';
export const APP_NAME = 'Rewuu Feedback Forms';
export const CATEGORY = 'AI customer feedback software';

export const REWUU_SITE_URL = 'https://rewuu.com';
export const REWUU_PRIVACY_URL = 'https://rewuu.com/privacy';
export const REWUU_TERMS_URL = 'https://rewuu.com/terms';
export const GITHUB_REPO_URL = 'https://github.com/madashti23/rewuu-linear-app';

export const LINEAR_AUTHORIZE_URL = 'https://linear.app/oauth/authorize';
export const LINEAR_TOKEN_URL = 'https://api.linear.app/oauth/token';
export const LINEAR_GRAPHQL_URL = 'https://api.linear.app/graphql';
export const LINEAR_SCOPE = 'read,issues:create';

export const STATE_COOKIE = 'rewuu_linear_state';
export const STATE_TTL_SECONDS = 600;

const MAX_ANSWERS = 500;
const MAX_FIELD_LENGTH = 4000;
const MAX_DESCRIPTION_LENGTH = 20000;
const MAX_TITLE_LENGTH = 140;

const PAGE_CSP =
  "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

// Fallback connection store used only when no KV binding is configured.
const memoryStore = new Map();

function getStore(env) {
  if (env.LINEAR_KV && typeof env.LINEAR_KV.get === 'function') return env.LINEAR_KV;
  return {
    async get(key) {
      return memoryStore.has(key) ? memoryStore.get(key) : null;
    },
    async put(key, value) {
      memoryStore.set(key, value);
    },
  };
}

function json(data, { status = 200 } = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    },
  });
}

function html(markup, status = 200, extraHeaders = {}) {
  return new Response(markup, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': PAGE_CSP,
      ...extraHeaders,
    },
  });
}

function redirect(location, extraHeaders = {}) {
  return new Response(null, {
    status: 302,
    headers: { location, 'cache-control': 'no-store', ...extraHeaders },
  });
}

function escapeHtml(value) {
  return String(value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function randomHex(bytes = 24) {
  const buf = new Uint8Array(bytes);
  crypto.getRandomValues(buf);
  return Array.from(buf, (b) => b.toString(16).padStart(2, '0')).join('');
}

function safeEqual(a, b) {
  const x = String(a ?? '');
  const y = String(b ?? '');
  if (x.length !== y.length) return false;
  let diff = 0;
  for (let i = 0; i < x.length; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

function textEncoder() {
  return new TextEncoder();
}

/** Verify an HMAC-SHA256 hex signature (optionally prefixed with "sha256="). */
export async function verifyHmacSignature(secret, bodyText, signatureHeader) {
  if (!secret || !signatureHeader) return false;
  const provided = String(signatureHeader).trim().replace(/^sha256=/i, '').toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(provided)) return false;
  const key = await crypto.subtle.importKey(
    'raw',
    textEncoder().encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, textEncoder().encode(bodyText)));
  const expected = Array.from(mac, (b) => b.toString(16).padStart(2, '0')).join('');
  return safeEqual(provided, expected);
}

function parseCookies(request) {
  const out = {};
  const header = request.headers.get('cookie') || '';
  for (const part of header.split(';')) {
    const index = part.indexOf('=');
    if (index === -1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (name) out[name] = decodeURIComponent(value);
  }
  return out;
}

function stateCookie(value) {
  return `${STATE_COOKIE}=${encodeURIComponent(value)}; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=${STATE_TTL_SECONDS}`;
}

function clearStateCookie() {
  return `${STATE_COOKIE}=; HttpOnly; Secure; SameSite=Lax; Path=/oauth; Max-Age=0`;
}

function redirectUriFor(request, env) {
  return env.REDIRECT_URI || `${new URL(request.url).origin}/oauth/callback`;
}

const PAGE_STYLE = `
  :root { color-scheme: light; }
  * { box-sizing: border-box; }
  body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
         background: #f6f7fb; color: #16181d; line-height: 1.55; }
  main { max-width: 700px; margin: 0 auto; padding: 48px 20px 64px; }
  .card { background: #fff; border: 1px solid #e4e6eb; border-radius: 18px; padding: 32px; box-shadow: 0 12px 32px rgba(20, 24, 40, 0.06); }
  h1 { margin: 0 0 12px; font-size: 28px; line-height: 1.2; letter-spacing: -0.02em; }
  h2 { margin: 22px 0 8px; font-size: 17px; }
  p { margin: 0 0 14px; color: #3a3f4b; }
  ol, ul { margin: 0 0 18px; padding-left: 20px; color: #3a3f4b; }
  li { margin-bottom: 6px; }
  .btn { display: inline-block; margin: 10px 8px 6px 0; padding: 12px 20px; border-radius: 12px; border: 1px solid #d0d5dd;
         background: #fff; color: #16181d; font-weight: 600; font-size: 15px; cursor: pointer; text-decoration: none; }
  .btn.primary { background: #16181d; border-color: #16181d; color: #fff; }
  .muted { color: #6b7280; font-size: 14px; }
  .brand { display: inline-flex; align-items: center; gap: 10px; margin-bottom: 18px; font-weight: 700; font-size: 15px; color: #16181d; }
  .brand-badge { display: inline-flex; align-items: center; justify-content: center; width: 32px; height: 32px; border-radius: 9px; background: #16181d; color: #fff; font-weight: 800; font-size: 16px; }
  a { color: #3730a3; }
  footer { margin-top: 24px; color: #6b7280; font-size: 14px; }
`;

function footer() {
  return `<footer>Rewuu Feedback Forms — ${CATEGORY} · <a href="${REWUU_SITE_URL}">rewuu.com</a> · <a href="${REWUU_PRIVACY_URL}">Privacy</a> · <a href="${REWUU_TERMS_URL}">Terms</a></footer>`;
}

function landingPage() {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Rewuu Feedback Forms for Linear</title>
<meta name="description" content="AI customer feedback software for Linear.">
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms for Linear</h1>
    <p>AI customer feedback software for Linear. Connect your Linear workspace with OAuth 2.0 to turn completed customer feedback conversations into Linear issues. Each issue keeps the questions and the customer's answers in their own words.</p>
    <h2>How to install</h2>
    <ol>
      <li>Click <strong>Connect to Linear</strong> and approve the OAuth 2.0 connection for your workspace.</li>
      <li>Choose the Linear team that should receive feedback issues.</li>
      <li>When a Rewuu feedback conversation is completed, Rewuu creates a Linear issue with the full conversation in the description.</li>
    </ol>
    <a class="btn primary" href="/oauth/start">Connect to Linear</a>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
    <p class="muted" style="margin-top:16px">You can disconnect Rewuu Feedback Forms from your Linear workspace settings at any time.</p>
  </div>
  ${footer()}
</main>
</body>
</html>`);
}

function messagePage({ title, heading, message, status = 200 }) {
  return html(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)} — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>${escapeHtml(heading)}</h1>
    <p>${escapeHtml(message)}</p>
    <a class="btn" href="${REWUU_SITE_URL}">rewuu.com</a>
  </div>
  ${footer()}
</main>
</body>
</html>`, status);
}

function connectedPage({ userName, userEmail, organizationName, teams, teamId }) {
  const who = userName ? `<strong>${escapeHtml(userName)}</strong>` : 'your Linear workspace';
  const org = organizationName ? ` in <strong>${escapeHtml(organizationName)}</strong>` : '';
  const teamRows = teams.length
    ? `<ul>${teams.map((team) => `<li>${escapeHtml(team.name)} (${escapeHtml(team.key)})</li>`).join('')}</ul>`
    : '<p class="muted">No teams are visible for this workspace yet. Create a team in Linear, then reconnect.</p>';
  const chosen = teams.find((team) => team.id === teamId);
  const defaultTeam = chosen
    ? `<p class="muted">Default team for new issues: <strong>${escapeHtml(chosen.name)}</strong> (${escapeHtml(chosen.key)}).</p>`
    : '<p class="muted">No default team is set yet. Pass a team ID with each feedback conversation, or create a team in Linear and reconnect.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Connected — Rewuu Feedback Forms</title>
<style>${PAGE_STYLE}</style>
</head>
<body>
<main>
  <div class="card">
    <div class="brand"><span class="brand-badge">R</span> Rewuu Feedback Forms</div>
    <h1>Rewuu Feedback Forms is connected to Linear</h1>
    <p>Connected to ${who}${userEmail ? ` (${escapeHtml(userEmail)})` : ''}${org}. Completed feedback conversations from Rewuu become Linear issues with the questions and the customer's answers in their own words.</p>
    <h2>Teams visible to this connection</h2>
    ${teamRows}
    ${defaultTeam}
    <h2>How your feedback is saved</h2>
    <ol>
      <li>When a Rewuu feedback conversation is completed, the questions and the customer's answers are formatted as a single Markdown description.</li>
      <li>Rewuu creates a Linear issue in the chosen team titled after the form.</li>
      <li>The issue keeps the full conversation text so your team can triage, assign and follow up in Linear.</li>
    </ol>
    <p class="muted">You can disconnect Rewuu Feedback Forms from your Linear workspace settings at any time.</p>
  </div>
  ${footer()}
</main>
</body>
</html>`;
}

function handleHealth() {
  return json({ ok: true, service: SERVICE_NAME });
}

function handleOauthStart(request, env) {
  const clientId = env.LINEAR_CLIENT_ID;
  if (!clientId) {
    return messagePage({
      title: 'Not configured',
      heading: 'Linear connection is not configured yet',
      message: 'The LINEAR_CLIENT_ID setting is missing. Please try again later.',
      status: 503,
    });
  }
  const state = randomHex(24);
  const redirectUri = redirectUriFor(request, env);
  const authorize = new URL(LINEAR_AUTHORIZE_URL);
  authorize.searchParams.set('response_type', 'code');
  authorize.searchParams.set('client_id', clientId);
  authorize.searchParams.set('redirect_uri', redirectUri);
  authorize.searchParams.set('scope', LINEAR_SCOPE);
  authorize.searchParams.set('state', state);
  return redirect(authorize.toString(), { 'set-cookie': stateCookie(state) });
}

/** Run a GraphQL request against the Linear API. */
export async function linearGraphql({ query, variables, accessToken, fetchImpl = fetch }) {
  const response = await fetchImpl(LINEAR_GRAPHQL_URL, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${accessToken}`,
      'content-type': 'application/json',
      accept: 'application/json',
    },
    body: JSON.stringify({ query, variables: variables || {} }),
  });
  let data = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  return { response, data };
}

const VIEWER_QUERY = `query ViewerInfo {
  viewer { id name email }
  organization { id name urlKey }
  teams(first: 25) { nodes { id key name } }
}`;

async function handleOauthCallback(request, env, url, fetchImpl) {
  const cookieState = parseCookies(request)[STATE_COOKIE] || '';
  const queryState = url.searchParams.get('state') || '';
  const error = url.searchParams.get('error');

  if (error) {
    return messagePage({
      title: 'Not connected',
      heading: 'Linear authorization was not completed',
      message: `Linear returned: ${error}. You can close this page and start again from the Rewuu Feedback Forms page.`,
      status: 400,
    });
  }
  if (!cookieState || !queryState || !safeEqual(cookieState, queryState)) {
    return messagePage({
      title: 'Invalid state',
      heading: 'This connection link is no longer valid',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  const code = url.searchParams.get('code') || '';
  if (!code) {
    return messagePage({
      title: 'Missing code',
      heading: 'Linear did not return an authorization code',
      message: 'Start the connection again from the Rewuu Feedback Forms page.',
      status: 400,
    });
  }
  if (!env.LINEAR_CLIENT_ID || !env.LINEAR_CLIENT_SECRET) {
    return messagePage({
      title: 'Not configured',
      heading: 'Linear connection is not configured yet',
      message: 'The Linear client credentials are missing. Please try again later.',
      status: 503,
    });
  }

  const redirectUri = redirectUriFor(request, env);
  const form = new URLSearchParams({
    grant_type: 'authorization_code',
    code,
    client_id: env.LINEAR_CLIENT_ID,
    client_secret: env.LINEAR_CLIENT_SECRET,
    redirect_uri: redirectUri,
  });

  let tokenResponse;
  let tokenData;
  try {
    tokenResponse = await fetchImpl(LINEAR_TOKEN_URL, {
      method: 'POST',
      headers: {
        'content-type': 'application/x-www-form-urlencoded',
        accept: 'application/json',
      },
      body: form.toString(),
    });
    tokenData = await tokenResponse.json();
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'Linear did not respond',
      message: 'The connection could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  if (!tokenResponse.ok || !tokenData?.access_token) {
    return messagePage({
      title: 'Connection failed',
      heading: 'Linear declined the connection',
      message: 'The authorization could not be completed. Please try again in a moment.',
      status: 502,
    });
  }

  const accessToken = String(tokenData.access_token);

  let userId = 'default';
  let userName = '';
  let userEmail = '';
  let organizationId = '';
  let organizationName = '';
  let organizationUrlKey = '';
  let teams = [];
  try {
    const { response, data } = await linearGraphql({
      query: VIEWER_QUERY,
      accessToken,
      fetchImpl,
    });
    const payload = data?.data;
    if (response.ok && payload && !data?.errors) {
      userId = String(payload?.viewer?.id ?? 'default');
      userName = String(payload?.viewer?.name ?? '');
      userEmail = String(payload?.viewer?.email ?? '');
      organizationId = String(payload?.organization?.id ?? '');
      organizationName = String(payload?.organization?.name ?? '');
      organizationUrlKey = String(payload?.organization?.urlKey ?? '');
      teams = Array.isArray(payload?.teams?.nodes)
        ? payload.teams.nodes.map((team) => ({
          id: String(team?.id ?? ''),
          key: String(team?.key ?? ''),
          name: String(team?.name ?? ''),
        })).filter((team) => team.id)
        : [];
    }
  } catch {
    // The connection can still be stored without the display fields.
  }

  const teamId = teams.length ? teams[0].id : '';
  const record = {
    user_id: userId,
    user_name: userName,
    user_email: userEmail,
    organization_id: organizationId,
    organization_name: organizationName,
    organization_url_key: organizationUrlKey,
    teams,
    team_id: teamId,
    access_token: accessToken,
    refresh_token: tokenData.refresh_token ? String(tokenData.refresh_token) : '',
    token_type: tokenData.token_type || 'bearer',
    expires_in: Number(tokenData.expires_in) || 3600,
    scope: tokenData.scope || LINEAR_SCOPE,
    connected_at: new Date().toISOString(),
  };
  try {
    const store = getStore(env);
    await store.put(`connection:${userId}`, JSON.stringify(record));
    await store.put('connection:default', JSON.stringify(record));
  } catch {
    return messagePage({
      title: 'Connection failed',
      heading: 'The connection could not be saved',
      message: 'Please try again in a moment.',
      status: 500,
    });
  }

  const response = html(
    connectedPage({ userName, userEmail, organizationName, teams, teamId }),
    200,
  );
  response.headers.set('set-cookie', clearStateCookie());
  return response;
}

/** Build the Linear issue title for a completed conversation. */
export function buildIssueTitle({ conversation, fallbackId = '' }) {
  const formName = String(conversation?.form_name || '').trim() || 'Customer feedback';
  const raw = `Feedback: ${formName}`;
  if (raw.length <= MAX_TITLE_LENGTH) return raw;
  return `${raw.slice(0, MAX_TITLE_LENGTH - 1).trimEnd()}…`;
}

/** Build the Markdown description for a completed conversation. */
export function buildIssueDescription({ conversation, fallbackId = '' }) {
  const formName = String(conversation?.form_name || '').trim() || 'Customer feedback';
  const conversationId = String(conversation?.id || fallbackId || '').trim();
  const completedAt = String(conversation?.completed_at || conversation?.completedAt || '').trim();
  const completedIso = completedAt && !Number.isNaN(Date.parse(completedAt))
    ? new Date(completedAt).toISOString()
    : new Date().toISOString();
  const answers = Array.isArray(conversation?.answers) ? conversation.answers.slice(0, MAX_ANSWERS) : [];

  const lines = [
    '## Customer feedback',
    '',
    `- Form: ${formName}`,
    `- Conversation: ${conversationId || 'unknown'}`,
    `- Completed: ${completedIso}`,
    '',
    '### Questions and answers',
    '',
  ];

  if (answers.length === 0) {
    lines.push('No answers were recorded.', '');
  } else {
    answers.forEach((entry, index) => {
      const question = String(entry?.question ?? '').trim() || `Question ${index + 1}`;
      const answer = String(entry?.answer ?? '').trim() || '(no answer)';
      lines.push(`**${question}**`, '', answer.slice(0, MAX_FIELD_LENGTH), '');
    });
  }

  lines.push('---', '', 'Added by Rewuu Feedback Forms. https://rewuu.com', '');
  const text = lines.join('\n');
  return text.length > MAX_DESCRIPTION_LENGTH ? text.slice(0, MAX_DESCRIPTION_LENGTH) : text;
}

/** Auth check for the Rewuu sync webhook. Fail-closed when REWUU_SYNC_SECRET is unset. */
export async function authenticateWebhook(request, env, bodyText) {
  const secret = env.REWUU_SYNC_SECRET;
  if (!secret) return { ok: false, status: 503, error: 'Webhook is not configured' };

  const bearer = (request.headers.get('authorization') || '').match(/^Bearer\s+(.+)$/i);
  if (bearer && safeEqual(bearer[1].trim(), secret)) return { ok: true };

  const signature = request.headers.get('x-rewuu-signature');
  if (signature && (await verifyHmacSignature(secret, bodyText, signature))) return { ok: true };

  return { ok: false, status: 401, error: 'Unauthorized' };
}

const ISSUE_CREATE_MUTATION = `mutation IssueCreate($input: IssueCreateInput!) {
  issueCreate(input: $input) {
    success
    issue { id identifier title url }
  }
}`;

async function handleWebhook(request, env, fetchImpl) {
  let bodyText;
  try {
    bodyText = await request.text();
  } catch {
    return json({ ok: false, error: 'Unreadable request body' }, { status: 400 });
  }

  const auth = await authenticateWebhook(request, env, bodyText);
  if (!auth.ok) return json({ ok: false, error: auth.error }, { status: auth.status });

  let body;
  try {
    body = JSON.parse(bodyText);
  } catch {
    return json({ ok: false, error: 'Invalid JSON body' }, { status: 400 });
  }

  const conversation = body?.conversation;
  if (!conversation || typeof conversation !== 'object') {
    return json({ ok: false, error: 'conversation is required' }, { status: 400 });
  }
  if (!Array.isArray(conversation.answers)) {
    return json({ ok: false, error: 'conversation.answers must be an array' }, { status: 400 });
  }

  const connectionId = String(body?.connection_id || 'default').trim() || 'default';
  let record = null;
  try {
    const raw = await getStore(env).get(`connection:${connectionId}`);
    record = raw ? JSON.parse(raw) : null;
  } catch {
    record = null;
  }
  if (!record?.access_token) {
    return json(
      { ok: false, error: 'Linear is not connected. Connect Rewuu Feedback Forms to Linear first.' },
      { status: 404 },
    );
  }

  const teamId = String(body?.team_id || record.team_id || '').trim();
  if (!teamId) {
    return json(
      { ok: false, error: 'Choose a Linear team that should receive feedback issues.' },
      { status: 409 },
    );
  }

  const fallbackId = `conv_${Date.now()}`;
  const title = buildIssueTitle({ conversation, fallbackId });
  const description = buildIssueDescription({ conversation, fallbackId });

  let result;
  try {
    result = await linearGraphql({
      query: ISSUE_CREATE_MUTATION,
      variables: { input: { teamId, title, description } },
      accessToken: record.access_token,
      fetchImpl,
    });
  } catch {
    return json({ ok: false, error: 'Linear did not respond' }, { status: 502 });
  }

  if (!result.response.ok || result.data?.errors || !result.data?.data?.issueCreate?.success) {
    return json(
      {
        ok: false,
        error: 'Linear rejected the issue',
        linear_status: result.response.status,
      },
      { status: 502 },
    );
  }

  const issue = result.data.data.issueCreate.issue || {};
  return json(
    {
      ok: true,
      issue: {
        id: issue.id || null,
        identifier: issue.identifier || null,
        title: issue.title || title,
        url: issue.url || null,
      },
      team_id: teamId,
    },
    { status: 201 },
  );
}

export function createWorker({ fetchImpl = fetch } = {}) {
  return {
    async fetch(request, env = {}) {
      const url = new URL(request.url);
      const path = url.pathname.replace(/\/+$/, '') || '/';
      const method = request.method.toUpperCase();

      if (method === 'GET' && path === '/health') return handleHealth();
      if (method === 'GET' && path === '/') return landingPage();
      if (method === 'GET' && path === '/oauth/start') return handleOauthStart(request, env, url);
      if (method === 'GET' && path === '/oauth/callback') {
        return handleOauthCallback(request, env, url, fetchImpl);
      }
      if (method === 'POST' && path === '/webhooks/rewuu') return handleWebhook(request, env, fetchImpl);

      return json({ ok: false, error: 'Not found' }, { status: 404 });
    },
  };
}

export default createWorker();
