import test from 'node:test';
import assert from 'node:assert/strict';
import {
  PANE_REQUEST_ID,
  applyRecentEvents,
  buildAbovePromptModel,
  createGateState,
  normalizeEvent,
  parseModeCommandArgs,
  pollOnce,
  register,
  resolveTokenPath,
} from '../hooks/register.js';

function makeMockHarness({ env = {}, files = {}, fetchImpl } = {}) {
  const handlers = [];
  const registeredCommands = [];
  const openedPanes = [];
  let invalidatedCount = 0;
  let timerCb = null;

  const on = (eventName, filterOrFn, maybeFn) => {
    if (typeof filterOrFn === 'function') {
      handlers.push({ eventName, filter: null, fn: filterOrFn });
    } else {
      handlers.push({ eventName, filter: filterOrFn, fn: maybeFn });
    }
  };

  const Box = (props, ...children) => ({ type: 'Box', props, children });
  const Text = (props, text) => ({ type: 'Text', props, text });

  const $ = {
    env: {
      get: (k) => (Object.prototype.hasOwnProperty.call(env, k) ? env[k] : undefined),
    },
    fs: {
      read: async (p) => {
        if (!Object.prototype.hasOwnProperty.call(files, p)) {
          throw new Error(`ENOENT: ${p}`);
        }
        return files[p];
      },
    },
    http: {
      fetch: fetchImpl || (async () => ({ ok: false, status: 503 })),
    },
    clock: {
      every: (_ms, cb) => {
        timerCb = cb;
        return () => {
          timerCb = null;
        };
      },
    },
    command: {
      register: async (cmd) => {
        registeredCommands.push(cmd);
      },
    },
    ui: {
      resolve: () => ({ Box, Text }),
      open: async (opts) => {
        openedPanes.push(opts);
      },
      invalidate: () => {
        invalidatedCount += 1;
      },
    },
  };

  const findHandler = (eventName, filterMatch) =>
    handlers.find(
      (h) =>
        h.eventName === eventName &&
        (!filterMatch ||
          (h.filter &&
            Object.entries(filterMatch).every(([k, v]) => h.filter[k] === v))),
    );

  return {
    on,
    $,
    registeredCommands,
    openedPanes,
    getInvalidatedCount: () => invalidatedCount,
    triggerTimer: () => (timerCb ? timerCb() : undefined),
    findHandler,
  };
}

test('resolveTokenPath matches win_sec.rs precedence and normalizeEvent strips raw text', async () => {
  const h1 = makeMockHarness({
    env: { SYKI_GATE_TOKEN_PATH: '/custom/tok', LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local' },
  });
  assert.equal(await resolveTokenPath(h1.$, {}), '/custom/tok');

  const h2 = makeMockHarness({
    env: { LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local\\' },
  });
  assert.equal(await resolveTokenPath(h2.$, {}), 'C:\\Users\\u\\AppData\\Local\\syki-gate\\session.token');

  const h3 = makeMockHarness({ env: { TMPDIR: '/var/tmp/' } });
  assert.equal(await resolveTokenPath(h3.$, {}), '/var/tmp/syki-gate/session.token');

  const ev = normalizeEvent({
    ts: 1796570000,
    tool: '/v1/messages',
    hit_count: 2,
    categories: ['ORG', 'PER'],
    route_model: 'syki-lite',
    local_only_locked: true,
    raw_text: 'SECRET_MUST_NOT_SURVIVE',
  });
  assert.equal('raw_text' in ev, false);
  assert.equal(ev.local_only_locked, true);

  const st = createGateState();
  applyRecentEvents(st, Array.from({ length: 25 }, (_, i) => ({ ts: i, tool: 't', hit_count: 1, categories: ['ORG'] })));
  assert.equal(st.history.length, 20);
});

test('session.start, command.run, AbovePrompt, Pane, 401 retry, and other requestId passthrough', async () => {
  let tokenReads = 0;
  const tokPath = 'C:\\Users\\u\\AppData\\Local\\syki-gate\\session.token';
  const files = { [tokPath]: 'stale-token' };
  let authed = false;

  const h = makeMockHarness({
    env: { LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local', ANTHROPIC_BASE_URL: 'http://127.0.0.1:8787' },
    files,
    fetchImpl: async (url, init) => {
      if (url.endsWith('/health')) {
        return { ok: true, status: 200, json: async () => ({ status: 'ok', layer2_ready: true }) };
      }
      if (url.endsWith('/v1/events/recent')) {
        const auth = init?.headers?.Authorization;
        if (auth === 'Bearer stale-token') {
          tokenReads += 1;
          files[tokPath] = 'fresh-token';
          return { ok: false, status: 401 };
        }
        if (auth === 'Bearer fresh-token') {
          authed = true;
          return {
            ok: true,
            status: 200,
            json: async () => ({
              events: [
                {
                  ts: 1796570001,
                  tool: '/v1/messages',
                  hit_count: 3,
                  categories: ['ORG', 'ORG', 'PER'],
                  route_model: 'claude-haiku-4-5-20251001',
                  local_only_locked: true,
                },
              ],
            }),
          };
        }
      }
      return { ok: false, status: 500 };
    },
  });

  const modHandle = register(h.on);

  // 1. session.start registers command, polls /health + /v1/events/recent with 401 token refresh
  const startHandler = h.findHandler('session.start');
  let nextCalled = false;
  await startHandler.fn(h.$, { sessionId: 's1' }, () => {
    nextCalled = true;
    return 'next-ok';
  });
  assert.equal(nextCalled, true);
  assert.equal(tokenReads, 1);
  assert.equal(authed, true);
  assert.equal(h.registeredCommands[0].name, 'syki-gate');
  assert.equal(modHandle.state.connected, true);
  assert.equal(modHandle.state.localOnlyLocked, true);

  // 2. AbovePrompt renders colored pills + Route + Local-Only
  const aboveHandler = h.findHandler('ui.render', { component: 'AbovePrompt' });
  const tree = aboveHandler.fn(h.$, { component: 'AbovePrompt' }, () => 'fallback');
  assert.equal(tree.type, 'Box');
  const texts = tree.children.map((c) => c.text);
  assert.ok(texts.includes('syki::gate ON'));
  assert.ok(texts.includes('[ORG×2]'));
  assert.ok(texts.includes('[PER]'));
  assert.ok(texts.includes('Route:claude-haiku-4-5-20251001'));
  assert.ok(texts.includes('Local-Only'));

  // 3. command.run opens syki-gate-history pane
  const cmdHandler = h.findHandler('command.run', { command: 'syki-gate' });
  await cmdHandler.fn(h.$);
  assert.equal(h.openedPanes.length, 1);
  assert.equal(h.openedPanes[0].requestId, PANE_REQUEST_ID);

  // 4. Pane handler renders syki-gate-history and passes through other requestIds to next(e)
  const paneHandler = h.findHandler('ui.render', { component: 'Pane' });
  let otherPassed = false;
  const otherRes = paneHandler.fn(h.$, { component: 'Pane', requestId: 'other-mod-pane' }, (ev) => {
    otherPassed = true;
    return ev.requestId;
  });
  assert.equal(otherPassed, true);
  assert.equal(otherRes, 'other-mod-pane');

  const ownPane = paneHandler.fn(h.$, { component: 'Pane', requestId: PANE_REQUEST_ID }, () => null);
  assert.equal(ownPane.type, 'Box');
  assert.ok(ownPane.children.some((c) => c.text.includes('ORG,ORG,PER')));

  modHandle.stop();
});

test('fail-safe fallback when serve is down or ui.resolve throws', async () => {
  const h = makeMockHarness({
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
  });
  const modHandle = register(h.on);
  await pollOnce(h.$, modHandle.state, 'http://127.0.0.1:8787', '/missing');
  const off = buildAbovePromptModel(modHandle.state);
  assert.equal(off.tone, 'muted');
  assert.ok(off.badge.includes('OFF'));

  // Throwing ui.resolve falls back to next(e) without throwing
  h.$.ui.resolve = () => {
    throw new Error('UI broken');
  };
  const aboveHandler = h.findHandler('ui.render', { component: 'AbovePrompt' });
  const fb = aboveHandler.fn(h.$, { component: 'AbovePrompt' }, () => 'safe-fallback');
  assert.equal(fb, 'safe-fallback');

  modHandle.stop();
});

test('/syki-gate mode command switches mode via POST /v1/mode and updates AbovePrompt', async () => {
  assert.equal(parseModeCommandArgs({ args: 'mode off' }), 'bypass_pii');
  assert.equal(parseModeCommandArgs({ args: 'on' }), 'default');
  assert.equal(parseModeCommandArgs({ argv: ['strict'] }), 'strict');
  assert.equal(parseModeCommandArgs({}), null);

  const tokPath = 'C:\\Users\\u\\AppData\\Local\\syki-gate\\session.token';
  const posted = [];
  let serverMode = 'standard';

  const h = makeMockHarness({
    env: { LOCALAPPDATA: 'C:\\Users\\u\\AppData\\Local', ANTHROPIC_BASE_URL: 'http://127.0.0.1:8787' },
    files: { [tokPath]: 'tok-123' },
    fetchImpl: async (url, init) => {
      if (url.endsWith('/health')) {
        return { ok: true, status: 200, json: async () => ({ status: 'ok', layer2_ready: false, preset: 'standard' }) };
      }
      if (url.endsWith('/v1/mode')) {
        const body = JSON.parse(init.body);
        posted.push({ auth: init.headers.Authorization, session: init.headers['X-Syki-Session'], body });
        serverMode = body.mode === 'default' ? 'standard' : body.mode;
        return { ok: true, status: 200, json: async () => ({ status: 'ok', mode: serverMode }) };
      }
      if (url.endsWith('/v1/events/recent')) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            events: [{ ts: 1796570002, tool: 'set_mode', hit_count: 0, categories: [], mode: serverMode }],
          }),
        };
      }
      return { ok: false, status: 404 };
    },
  });

  const modHandle = register(h.on);
  const startHandler = h.findHandler('session.start');
  await startHandler.fn(h.$, { sessionId: 's-cmd' }, () => {});

  const cmdHandler = h.findHandler('command.run', { command: 'syki-gate' });
  await cmdHandler.fn(h.$, { args: 'mode off', sessionId: 's-cmd' });

  assert.equal(posted.length, 1);
  assert.equal(posted[0].body.mode, 'bypass_pii');
  assert.equal(posted[0].session, 's-cmd');
  assert.equal(modHandle.state.mode, 'bypass_pii');

  const aboveHandler = h.findHandler('ui.render', { component: 'AbovePrompt' });
  const tree = aboveHandler.fn(h.$, { component: 'AbovePrompt' }, () => null);
  const texts = tree.children.map((c) => c.text);
  assert.ok(texts.includes('syki::gate PII-OFF (L0 ON)'));

  // Verify U4: without ANTHROPIC_BASE_URL and without recent last_proxy_at -> 経路外
  modHandle.state.anthropicBaseUrl = null;
  modHandle.state.lastProxyAt = null;
  const outTree = aboveHandler.fn(h.$, { component: 'AbovePrompt' }, () => null);
  assert.ok(outTree.children.some((c) => c.text.includes('経路外')));

  modHandle.stop();
});
