export const DEFAULT_BASE_URL = 'http://127.0.0.1:8787';
export const MAX_HISTORY = 20;
export const PANE_REQUEST_ID = 'syki-gate-history';
export const POLL_INTERVAL_MS = 2000;

export const CATEGORY_COLORS = {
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

function safeEnvGet($, key) {
  try {
    if ($ && $.env && typeof $.env.get === 'function') {
      const val = $.env.get(key);
      return typeof val === 'string' && val.trim() ? val.trim() : null;
    }
  } catch (_) {}
  return null;
}

/**
 * Resolve session token path aligned with `win_sec.rs`:
 * 1. `options.tokenPath`
 * 2. `SYKI_GATE_TOKEN_PATH`
 * 3. `<LOCALAPPDATA>\syki-gate\session.token`
 * 4. `<TMPDIR|TEMP|/tmp>/syki-gate/session.token`
 */
export function resolveTokenPath($, options) {
  if (options && typeof options.tokenPath === 'string' && options.tokenPath.trim()) {
    return options.tokenPath.trim();
  }
  const override = safeEnvGet($, 'SYKI_GATE_TOKEN_PATH');
  if (override) return override;

  const localAppData = safeEnvGet($, 'LOCALAPPDATA');
  if (localAppData) {
    const trimmed = localAppData.replace(/[\\/]+$/, '');
    return `${trimmed}\\syki-gate\\session.token`;
  }

  const tmp = safeEnvGet($, 'TMPDIR') || safeEnvGet($, 'TEMP') || '/tmp';
  const trimmedTmp = tmp.replace(/[\\/]+$/, '');
  return `${trimmedTmp}/syki-gate/session.token`;
}

export async function readSessionToken($, tokenPath) {
  try {
    if (!$ || !$.fs || typeof $.fs.read !== 'function' || !tokenPath) {
      return null;
    }
    const raw = await $.fs.read(tokenPath);
    if (typeof raw !== 'string') return null;
    const trimmed = raw.trim();
    return trimmed.length > 0 ? trimmed : null;
  } catch (_) {
    return null;
  }
}

/**
 * Normalize a GateEvent object using a strict metadata whitelist.
 * Never retains raw text or original PII.
 */
export function normalizeEvent(raw) {
  try {
    if (!raw || typeof raw !== 'object') return null;
    const categories = Array.isArray(raw.categories)
      ? raw.categories.filter((c) => typeof c === 'string').slice(0, 32)
      : [];
    return {
      ts: typeof raw.ts === 'number' ? raw.ts : 0,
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

export function createGateState() {
  return {
    connected: false,
    layer2Ready: false,
    localOnlyLocked: false,
    paneOpen: false,
    lastEvent: null,
    history: [],
    cachedToken: null,
  };
}

export function applyRecentEvents(state, rawEvents) {
  if (!state || !Array.isArray(rawEvents)) return state;
  const normalized = [];
  for (const item of rawEvents) {
    const ev = normalizeEvent(item);
    if (ev) {
      normalized.push(ev);
      if (ev.local_only_locked) {
        state.localOnlyLocked = true;
      }
    }
    if (normalized.length >= MAX_HISTORY) break;
  }
  state.history = normalized;
  state.lastEvent = normalized.length > 0 ? normalized[0] : null;
  return state;
}

export function formatCategoryPills(categories) {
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

export function buildAbovePromptModel(state) {
  if (!state || !state.connected) {
    return {
      tone: 'muted',
      color: '#6b7280',
      badge: 'syki::gate OFF (待機/切断)',
      pills: [],
      routeModel: null,
      localOnlyLocked: Boolean(state && state.localOnlyLocked),
      blockedReason: null,
    };
  }

  const last = state.lastEvent;
  if (last && last.blocked_reason) {
    return {
      tone: 'danger',
      color: '#ef4444',
      badge: `syki::gate BLOCKED · ${last.blocked_reason}`,
      pills: formatCategoryPills(last.categories),
      routeModel: last.route_model || null,
      localOnlyLocked: state.localOnlyLocked,
      blockedReason: last.blocked_reason,
    };
  }

  const pills = last ? formatCategoryPills(last.categories) : [];
  return {
    tone: state.localOnlyLocked ? 'warning' : 'active',
    color: state.localOnlyLocked ? '#f59e0b' : '#10b981',
    badge: 'syki::gate ON',
    pills,
    routeModel: last ? last.route_model : null,
    localOnlyLocked: state.localOnlyLocked,
    blockedReason: null,
    hitCount: last ? last.hit_count : 0,
  };
}

export async function pollOnce($, state, baseUrl, tokenPath) {
  try {
    if (!$ || !$.http || typeof $.http.fetch !== 'function') return;

    const healthResp = await $.http.fetch(`${baseUrl}/health`);
    if (!healthResp || !healthResp.ok) {
      state.connected = false;
      return;
    }
    const healthJson = await healthResp.json().catch(() => null);
    state.connected = true;
    state.layer2Ready = Boolean(healthJson && healthJson.layer2_ready);

    if (!state.cachedToken) {
      state.cachedToken = await readSessionToken($, tokenPath);
    }
    if (!state.cachedToken) {
      state.connected = false;
      return;
    }

    let evResp = await $.http.fetch(`${baseUrl}/v1/events/recent`, {
      headers: { Authorization: `Bearer ${state.cachedToken}` },
    });

    if (evResp && evResp.status === 401) {
      state.cachedToken = await readSessionToken($, tokenPath);
      if (!state.cachedToken) {
        state.connected = false;
        return;
      }
      evResp = await $.http.fetch(`${baseUrl}/v1/events/recent`, {
        headers: { Authorization: `Bearer ${state.cachedToken}` },
      });
    }

    if (!evResp || !evResp.ok) {
      if (evResp && evResp.status === 401) {
        state.connected = false;
      }
      return;
    }

    const data = await evResp.json().catch(() => null);
    if (data && Array.isArray(data.events)) {
      applyRecentEvents(state, data.events);
    }
  } catch (_) {
    state.connected = false;
  }
}

/**
 * Official Claude Code Mods entrypoint.
 * Uses `on(...)` and `$` APIs exclusively; never throws uncaught exceptions.
 */
export function register(on, options) {
  const state = createGateState();
  const baseUrl = (options && options.baseUrl) || DEFAULT_BASE_URL;
  const pollMs = (options && options.pollIntervalMs) || POLL_INTERVAL_MS;
  let stopTimer = null;

  const invalidateUi = ($) => {
    try {
      if ($ && $.ui && typeof $.ui.invalidate === 'function') {
        $.ui.invalidate('ui.render');
      }
    } catch (_) {}
  };

  try {
    if (typeof on !== 'function') return { state };

    on('session.start', async ($, e, next) => {
      try {
        if ($ && $.command && typeof $.command.register === 'function') {
          await $.command
            .register({
              name: 'syki-gate',
              description: 'Toggle syki::gate recent events pane',
            })
            .catch(() => {});
        }

        const tokenPath = resolveTokenPath($, options);
        await pollOnce($, state, baseUrl, tokenPath);
        invalidateUi($);

        if ($ && $.clock && typeof $.clock.every === 'function') {
          stopTimer = $.clock.every(pollMs, async () => {
            try {
              await pollOnce($, state, baseUrl, tokenPath);
              invalidateUi($);
            } catch (_) {}
          });
        }
      } catch (_) {}
      return typeof next === 'function' ? next(e) : undefined;
    });

    on('command.run', { command: 'syki-gate' }, async ($) => {
      try {
        state.paneOpen = !state.paneOpen;
        if (state.paneOpen && $ && $.ui && typeof $.ui.open === 'function') {
          await $.ui
            .open({ requestId: PANE_REQUEST_ID, title: 'syki::gate' })
            .catch(() => {});
        }
        invalidateUi($);
      } catch (_) {}
    });

    on('ui.render', { component: 'AbovePrompt' }, ($, e, next) => {
      try {
        const { Box, Text } = $.ui.resolve(e);
        const m = buildAbovePromptModel(state);
        const children = [Text({ color: m.color, bold: true }, m.badge)];
        for (const pill of m.pills) {
          children.push(Text({ color: pill.color }, `[${pill.label}]`));
        }
        if (m.hitCount > 0) {
          children.push(Text({ color: '#9ca3af' }, `hits:${m.hitCount}`));
        }
        if (m.routeModel) {
          children.push(Text({ color: '#60a5fa' }, `Route:${m.routeModel}`));
        }
        if (m.localOnlyLocked) {
          children.push(Text({ color: '#f59e0b', bold: true }, 'Local-Only'));
        }
        return Box({ flexDirection: 'row', gap: 1 }, ...children);
      } catch (_) {
        return typeof next === 'function' ? next(e) : undefined;
      }
    });

    on('ui.render', { component: 'Pane' }, ($, e, next) => {
      if (!e || e.requestId !== PANE_REQUEST_ID) {
        return typeof next === 'function' ? next(e) : undefined;
      }
      try {
        const { Box, Text } = $.ui.resolve(e);
        const rows = state.history.map((ev) => {
          const cats = ev.categories.length > 0 ? ev.categories.join(',') : '-';
          const route = ev.route_model ? ` -> ${ev.route_model}` : '';
          const block = ev.blocked_reason ? ` [BLOCKED: ${ev.blocked_reason}]` : '';
          const lock = ev.local_only_locked ? ' [Local-Only]' : '';
          return Text(
            { color: ev.blocked_reason ? '#ef4444' : '#e5e7eb' },
            `${ev.ts} | ${ev.tool} | hits:${ev.hit_count} | ${cats}${route}${block}${lock}`,
          );
        });
        if (rows.length === 0) {
          rows.push(Text({ color: '#9ca3af' }, 'No recent gate events.'));
        }
        return Box(
          { flexDirection: 'column', gap: 0 },
          Text({ bold: true, color: '#10b981' }, 'syki::gate — Recent Events (Max 20, No Plaintext)'),
          ...rows,
        );
      } catch (_) {
        return typeof next === 'function' ? next(e) : undefined;
      }
    });
  } catch (_) {}

  return {
    state,
    stop: () => {
      try {
        if (typeof stopTimer === 'function') stopTimer();
      } catch (_) {}
    },
  };
}

export default register;
