'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');

const DEFAULT_BASE_URL = 'http://127.0.0.1:8787';
const MAX_HISTORY = 20;

const CATEGORY_COLORS = {
  ORG: '#3b82f6',
  PER: '#10b981',
  ADDR: '#f59e0b',
  MAIL: '#06b6d4',
  TEL: '#14b8a6',
  ID: '#8b5cf6',
  FIN: '#eab308',
  KEY: '#ef4444',
  PRJ: '#6366f1',
  CUSTOM: '#64748b',
  PII: '#ec4899',
};

function getDefaultTokenPath() {
  try {
    const localAppData = process.env.LOCALAPPDATA;
    if (localAppData && localAppData.trim()) {
      return path.join(localAppData, 'syki-gate', 'session.token');
    }
    return path.join(os.homedir(), '.local', 'share', 'syki-gate', 'session.token');
  } catch (_) {
    return null;
  }
}

function readSessionToken(tokenPath) {
  try {
    const p = tokenPath || getDefaultTokenPath();
    if (!p || !fs.existsSync(p)) return null;
    const raw = fs.readFileSync(p, 'utf8').trim();
    return raw.length > 0 ? raw : null;
  } catch (_) {
    return null;
  }
}

/**
 * Parse a single SSE `data: ...` line using a strict metadata whitelist.
 * Never retains or exposes raw text / original PII.
 */
function parseSseEventLine(line) {
  try {
    if (typeof line !== 'string') return null;
    const trimmed = line.trim();
    if (!trimmed.startsWith('data:')) return null;
    const jsonPart = trimmed.slice(5).trim();
    if (!jsonPart || jsonPart === '[DONE]') return null;
    const raw = JSON.parse(jsonPart);
    if (!raw || typeof raw !== 'object') return null;

    const categories = Array.isArray(raw.categories)
      ? raw.categories.filter((c) => typeof c === 'string').slice(0, 32)
      : [];

    return {
      ts: typeof raw.ts === 'number' ? raw.ts : Math.floor(Date.now() / 1000),
      tool: typeof raw.tool === 'string' ? raw.tool : 'unknown',
      hit_count: typeof raw.hit_count === 'number' ? raw.hit_count : 0,
      categories,
      route_model: typeof raw.route_model === 'string' ? raw.route_model : null,
      blocked_reason: typeof raw.blocked_reason === 'string' ? raw.blocked_reason : null,
      local_only_locked: Boolean(raw.local_only_locked),
    };
  } catch (_) {
    return null;
  }
}

function createGateState() {
  return {
    connected: false,
    layer2Ready: false,
    localOnlyLocked: false,
    paneOpen: false,
    lastEvent: null,
    history: [],
  };
}

function pushEvent(state, ev) {
  if (!state || !ev) return state;
  state.lastEvent = ev;
  if (ev.local_only_locked) {
    state.localOnlyLocked = true;
  }
  state.history.unshift(ev);
  if (state.history.length > MAX_HISTORY) {
    state.history.length = MAX_HISTORY;
  }
  return state;
}

function formatCategoryPills(categories) {
  if (!Array.isArray(categories) || categories.length === 0) return [];
  const counts = Object.create(null);
  const order = [];
  for (const cat of categories) {
    if (typeof cat !== 'string' || !cat) continue;
    const upper = cat.toUpperCase();
    if (!counts[upper]) {
      counts[upper] = 0;
      order.push(upper);
    }
    counts[upper] += 1;
  }
  return order.map((cat) => ({
    category: cat,
    count: counts[cat],
    label: counts[cat] > 1 ? `${cat}×${counts[cat]}` : cat,
    color: CATEGORY_COLORS[cat] || '#64748b',
  }));
}

function renderBandModel(state) {
  if (!state || !state.connected) {
    return {
      tone: 'muted',
      color: '#6b7280',
      badge: 'syki::gate OFF (待機/切断)',
      pills: [],
      routeModel: null,
      localOnlyLocked: Boolean(state && state.localOnlyLocked),
      blockedReason: null,
      text: 'syki::gate OFF (待機/切断)',
    };
  }

  const last = state.lastEvent;
  if (last && last.blocked_reason) {
    const text = `syki::gate BLOCKED · ${last.blocked_reason}`;
    return {
      tone: 'danger',
      color: '#ef4444',
      badge: 'syki::gate BLOCKED',
      pills: formatCategoryPills(last.categories),
      routeModel: last.route_model || null,
      localOnlyLocked: state.localOnlyLocked,
      blockedReason: last.blocked_reason,
      text,
    };
  }

  const pills = last ? formatCategoryPills(last.categories) : [];
  const parts = ['syki::gate ON'];
  if (pills.length > 0) {
    parts.push(pills.map((p) => p.label).join(' '));
  }
  if (last && last.hit_count > 0) {
    parts.push(`hits:${last.hit_count}`);
  }
  if (last && last.route_model) {
    parts.push(`Route:${last.route_model}`);
  }
  if (state.localOnlyLocked) {
    parts.push('Local-Only');
  }

  return {
    tone: state.localOnlyLocked ? 'warning' : 'active',
    color: state.localOnlyLocked ? '#f59e0b' : '#10b981',
    badge: 'syki::gate ON',
    pills,
    routeModel: last ? last.route_model : null,
    localOnlyLocked: state.localOnlyLocked,
    blockedReason: null,
    text: parts.join(' · '),
  };
}

function renderHistoryPaneModel(state) {
  const rows = (state && Array.isArray(state.history) ? state.history : []).map((ev) => ({
    ts: ev.ts,
    tool: ev.tool,
    hit_count: ev.hit_count,
    categories: ev.categories,
    route_model: ev.route_model,
    blocked_reason: ev.blocked_reason,
    local_only_locked: ev.local_only_locked,
  }));
  return {
    open: Boolean(state && state.paneOpen),
    title: 'syki::gate — Recent Events (Max 20, No Plaintext)',
    rows,
  };
}

/**
 * Claude Code / Desktop Mod entrypoint.
 * Strictly read-only: renders status band above prompt and handles `/syki-gate` command.
 * Never mutates prompts or outbound payloads, and never throws uncaught exceptions.
 */
function register(api, options) {
  const state = createGateState();
  let stopped = false;

  try {
    const baseUrl = (options && options.baseUrl) || DEFAULT_BASE_URL;
    const tokenPath = (options && options.tokenPath) || getDefaultTokenPath();
    const fetchImpl = (options && options.fetch) || globalThis.fetch;

    const triggerRender = () => {
      try {
        if (api && typeof api.requestRender === 'function') {
          api.requestRender();
        }
      } catch (_) {}
    };

    const pollHealth = async () => {
      try {
        if (typeof fetchImpl !== 'function') return;
        const resp = await fetchImpl(`${baseUrl}/health`);
        if (resp && resp.ok) {
          const data = await resp.json().catch(() => null);
          state.connected = true;
          state.layer2Ready = Boolean(data && data.layer2_ready);
        } else {
          state.connected = false;
        }
      } catch (_) {
        state.connected = false;
      }
      triggerRender();
    };

    const connectSse = async () => {
      let retryMs = 1500;
      while (!stopped) {
        try {
          if (typeof fetchImpl !== 'function') break;
          await pollHealth();
          const token = readSessionToken(tokenPath);
          if (!token) {
            state.connected = false;
            triggerRender();
            await new Promise((r) => setTimeout(r, retryMs));
            continue;
          }

          const resp = await fetchImpl(`${baseUrl}/v1/events`, {
            headers: { Authorization: `Bearer ${token}` },
          });

          if (!resp || resp.status === 401) {
            // Re-read token on next iteration
            state.connected = false;
            triggerRender();
            await new Promise((r) => setTimeout(r, 500));
            continue;
          }
          if (!resp.ok || !resp.body || typeof resp.body.getReader !== 'function') {
            state.connected = false;
            triggerRender();
            await new Promise((r) => setTimeout(r, retryMs));
            continue;
          }

          state.connected = true;
          retryMs = 1500;
          triggerRender();

          const reader = resp.body.getReader();
          const decoder = new TextDecoder();
          let buf = '';
          while (!stopped) {
            const { value, done } = await reader.read();
            if (done) break;
            buf += decoder.decode(value, { stream: true });
            let nl;
            while ((nl = buf.indexOf('\n')) !== -1) {
              const line = buf.slice(0, nl);
              buf = buf.slice(nl + 1);
              const ev = parseSseEventLine(line);
              if (ev) {
                pushEvent(state, ev);
                triggerRender();
              }
            }
          }
        } catch (_) {
          state.connected = false;
          triggerRender();
        }
        if (!stopped) {
          await new Promise((r) => setTimeout(r, retryMs));
          retryMs = Math.min(retryMs * 2, 10000);
        }
      }
    };

    if (api && typeof api.on === 'function') {
      api.on('ui.render', (ctx) => {
        try {
          const band = renderBandModel(state);
          const pane = state.paneOpen ? renderHistoryPaneModel(state) : null;
          if (ctx && typeof ctx.renderBandAbovePrompt === 'function') {
            ctx.renderBandAbovePrompt(band);
          }
          if (pane && ctx && typeof ctx.renderPanel === 'function') {
            ctx.renderPanel(pane);
          }
          return { band, pane };
        } catch (_) {
          return null;
        }
      });

      api.on('command:/syki-gate', () => {
        try {
          state.paneOpen = !state.paneOpen;
          triggerRender();
          return renderHistoryPaneModel(state);
        } catch (_) {
          return null;
        }
      });
    }

    if (api && typeof api.registerCommand === 'function') {
      try {
        api.registerCommand('syki-gate', () => {
          try {
            state.paneOpen = !state.paneOpen;
            triggerRender();
            return renderHistoryPaneModel(state);
          } catch (_) {
            return null;
          }
        });
      } catch (_) {}
    }

    if (api && typeof api.onUnmount === 'function') {
      try {
        api.onUnmount(() => {
          stopped = true;
        });
      } catch (_) {}
    }

    if (!options || options.autoStart !== false) {
      Promise.resolve()
        .then(() => connectSse())
        .catch(() => {});
    }
  } catch (_) {
    // Never propagate errors out of register()
  }

  return {
    state,
    stop: () => {
      stopped = true;
    },
  };
}

register.default = register;

module.exports = {
  DEFAULT_BASE_URL,
  MAX_HISTORY,
  CATEGORY_COLORS,
  getDefaultTokenPath,
  readSessionToken,
  parseSseEventLine,
  createGateState,
  pushEvent,
  formatCategoryPills,
  renderBandModel,
  renderHistoryPaneModel,
  register,
};
