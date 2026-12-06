import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import mod from '../hooks/register.js';

const {
  parseSseEventLine,
  createGateState,
  pushEvent,
  formatCategoryPills,
  renderBandModel,
  renderHistoryPaneModel,
  readSessionToken,
  register,
} = mod;

test('parseSseEventLine strips raw plaintext and extracts metadata only', () => {
  const line =
    'data: {"ts":1796570000,"tool":"/v1/messages","hit_count":3,"categories":["ORG","PER"],"route_model":"syki-lite","local_only_locked":true,"raw_text":"SECRET_SHOULD_NOT_KEEP"}';
  const ev = parseSseEventLine(line);
  assert.equal(ev.ts, 1796570000);
  assert.equal(ev.tool, '/v1/messages');
  assert.equal(ev.hit_count, 3);
  assert.deepEqual(ev.categories, ['ORG', 'PER']);
  assert.equal(ev.route_model, 'syki-lite');
  assert.equal(ev.local_only_locked, true);
  assert.equal('raw_text' in ev, false);

  // Invalid / [DONE] / non-data lines return null safely
  assert.equal(parseSseEventLine('data: [DONE]'), null);
  assert.equal(parseSseEventLine('data: {broken-json'), null);
  assert.equal(parseSseEventLine(': keepalive'), null);
});

test('event aggregation caps at 20 and formats category pills & band states', () => {
  const state = createGateState();

  // Disconnected state
  const offBand = renderBandModel(state);
  assert.equal(offBand.tone, 'muted');
  assert.ok(offBand.text.includes('OFF'));

  // Connected normal + pills + route + localOnlyLocked
  state.connected = true;
  for (let i = 0; i < 25; i++) {
    pushEvent(state, {
      ts: 1000 + i,
      tool: '/v1/messages',
      hit_count: 3,
      categories: ['ORG', 'ORG', 'PER'],
      route_model: 'claude-haiku-4-5-20251001',
      blocked_reason: null,
      local_only_locked: i === 24,
    });
  }
  assert.equal(state.history.length, 20);
  assert.equal(state.localOnlyLocked, true);

  const pills = formatCategoryPills(['ORG', 'ORG', 'PER']);
  assert.equal(pills[0].label, 'ORG×2');
  assert.equal(pills[1].label, 'PER');

  const band = renderBandModel(state);
  assert.equal(band.badge, 'syki::gate ON');
  assert.ok(band.text.includes('ORG×2'));
  assert.ok(band.text.includes('Route:claude-haiku-4-5-20251001'));
  assert.ok(band.text.includes('Local-Only'));

  // Layer 0 blocked -> red danger warning
  pushEvent(state, {
    ts: 2000,
    tool: '/v1/messages',
    hit_count: 1,
    categories: ['KEY'],
    route_model: null,
    blocked_reason: 'layer0_secret_detected',
    local_only_locked: false,
  });
  const dangerBand = renderBandModel(state);
  assert.equal(dangerBand.tone, 'danger');
  assert.equal(dangerBand.color, '#ef4444');
  assert.ok(dangerBand.text.includes('BLOCKED'));
});

test('register handles /syki-gate command, missing token, and throwing UI callbacks without throwing', () => {
  const missing = readSessionToken(path.join(os.tmpdir(), 'nonexistent-syki-token-12345'));
  assert.equal(missing, null);

  const tmpTok = path.join(os.tmpdir(), `syki-mod-test-${Date.now()}.token`);
  fs.writeFileSync(tmpTok, '  dummy-token-value  ', 'utf8');
  assert.equal(readSessionToken(tmpTok), 'dummy-token-value');
  fs.unlinkSync(tmpTok);

  const handlers = {};
  const throwingApi = {
    on(name, fn) {
      handlers[name] = fn;
    },
    requestRender() {
      throw new Error('UI render failure');
    },
    registerCommand(name, fn) {
      handlers[`cmd:${name}`] = fn;
    },
  };

  const handle = register(throwingApi, { autoStart: false, tokenPath: tmpTok });
  // Must not throw even when ctx.renderBandAbovePrompt throws
  const res = handlers['ui.render']({
    renderBandAbovePrompt() {
      throw new Error('boom');
    },
  });
  assert.equal(res, null);

  // /syki-gate toggles paneOpen safely
  const pane1 = handlers['cmd:syki-gate']();
  assert.equal(pane1.open, true);
  assert.deepEqual(renderHistoryPaneModel(handle.state).rows, []);
  const pane2 = handlers['cmd:syki-gate']();
  assert.equal(pane2.open, false);

  handle.stop();
});
