/*
 * HSC console client
 * ==================
 * The ONLY first-party script the page loads (socket.io client and Chart.js
 * are bundled locally under static/vendor - no CDN, works fully offline).
 *
 * Transport:
 *   - socket.io push when the realtime connection is up  -> LIVE
 *   - otherwise polling /api/alerts every POLL_INTERVAL_MS -> POLLING
 *   - if the server cannot be reached at all              -> OFFLINE (auto-retries)
 * Status and statistics (/api/status, /api/stats) are always refreshed on a
 * slower timer so the risk gauge can also fall as old alerts age out.
 *
 * Every dynamic string is escaped before it is placed in the DOM.
 */
'use strict';

const POLL_INTERVAL_MS = 3000;
const SIDE_REFRESH_MS = 5000;
const REQUEST_TIMEOUT_MS = 8000;
const MAX_FEED_ROWS = 100;
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

/* ------------------------------------------------------------------ *
 * small helpers
 * ------------------------------------------------------------------ */
const $ = id => document.getElementById(id);
const REDUCED_MOTION = !!(window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches);
const TOKEN = (() => { try { return new URLSearchParams(location.search).get('token') || ''; } catch (e) { return ''; } })();

function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, c => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
}
function sevOf(alert) {
    const s = typeof alert.severity === 'string' ? alert.severity.toUpperCase() : 'LOW';
    return SEVERITIES.includes(s) ? s : 'LOW';
}
function isSimulated(alert) {
    return !!(alert.simulated || alert.source === 'DEMO_INJECT' || String(alert.details || '').toLowerCase().includes('synthetic'));
}
function originOf(alert) {
    if (isSimulated(alert)) return 'SIMULATED';
    const src = String(alert.source || '').toUpperCase();
    if (src) return src;
    return ['RANSOMWARE', 'INFOSTEALER'].includes(String(alert.type || '').toUpperCase()) ? 'GUARDIAN' : 'SENSOR';
}
function isExternalIp(ip) {
    return !!ip && !['localhost', '127.0.0.1', '::1', 'demo-source', 'demo-target'].includes(ip);
}
function fmtNumber(n) { return Number(n || 0).toLocaleString(); }
function safeStore(action, key, value) {
    try { return action === 'get' ? window.localStorage.getItem(key) : window.localStorage.setItem(key, value); } catch (e) { return null; }
}

/* seconds on the server clock "now" (corrects for a skewed browser clock) */
let clockOffset = 0;
function serverNow() { return Date.now() / 1000 + clockOffset; }
function fmtAgo(seconds) {
    const s = Math.max(0, Math.round(seconds));
    if (s < 5) return 'just now';
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
}

/* ------------------------------------------------------------------ *
 * networking
 * ------------------------------------------------------------------ */
async function api(path, options = {}) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
    const headers = Object.assign({}, options.headers || {});
    if (TOKEN) headers['X-HSC-Token'] = TOKEN;
    try {
        const response = await fetch(path, Object.assign({}, options, {headers, signal: controller.signal}));
        if (options.blob && response.ok) return await response.blob();
        let data = null;
        try { data = await response.json(); } catch (e) { data = null; }
        if (!response.ok) {
            const err = new Error((data && data.error) || `Request failed (${response.status})`);
            err.status = response.status;
            throw err;
        }
        return data;
    } finally {
        clearTimeout(timer);
    }
}

/* ------------------------------------------------------------------ *
 * connection state
 * ------------------------------------------------------------------ */
const state = {
    alerts: [],            // newest first, as the server sends them
    seen: new Set(),       // alert ids already shown (so only new ones animate)
    firstLoad: true,
    paused: false,
    pendingNew: 0,
    filters: {sev: new Set(SEVERITIES), source: 'all', q: ''},
    status: null,
    socketUp: false,
    failures: 0,
    connection: 'CONNECTING',
    feedSignature: '',
    selectedId: null,
    lastFocus: null,
    packetSamples: [],
};
let pollTimer = null;

function setConnection(mode) {
    state.connection = mode;
    const pill = $('live-indicator');
    const label = pill.querySelector('span');
    pill.classList.remove('is-connected', 'is-polling', 'is-offline');
    if (mode === 'LIVE') pill.classList.add('is-connected');
    else if (mode === 'OFFLINE') pill.classList.add('is-offline');
    else pill.classList.add('is-polling');
    label.textContent = mode;
    refreshBanner();
}

function startPolling() {
    if (pollTimer !== null) return;           // one polling loop at a time
    pollTimer = setInterval(loadAlertFeed, POLL_INTERVAL_MS);
}
function stopPolling() {
    if (pollTimer !== null) { clearInterval(pollTimer); pollTimer = null; }
}

function noteSuccess() {
    state.failures = 0;
    if (state.connection === 'OFFLINE' || state.connection === 'CONNECTING') {
        setConnection(state.socketUp ? 'LIVE' : 'POLLING');
    }
    $('footer-status').textContent = state.socketUp ? 'Realtime event stream connected' : 'Event feed polling every 3 s';
}
function noteFailure() {
    state.failures += 1;
    if (state.failures >= 2 && state.connection !== 'OFFLINE') {
        setConnection('OFFLINE');
        $('footer-status').textContent = 'Cannot reach the HSC server - retrying…';
    }
}

async function loadAlertFeed() {
    try {
        const data = await api('/api/alerts');
        noteSuccess();
        applyAlerts(data.alerts || []);
        updateGauge(data.score);
        updateMitre(state.alerts);
    } catch (error) {
        noteFailure();
    }
}

function initEventStream() {
    if (typeof io !== 'function') {
        setConnection('POLLING');
        startPolling();
        loadAlertFeed();
        return;
    }
    let socket;
    try {
        socket = io({auth: {token: TOKEN}, reconnectionDelayMax: 5000});
    } catch (e) {
        setConnection('POLLING'); startPolling(); loadAlertFeed();
        return;
    }
    socket.on('connect', () => {
        state.socketUp = true; stopPolling(); noteSuccess(); setConnection('LIVE');
        loadAlertFeed();        // the socket only pushes deltas: fetch the full state once
    });
    const degrade = () => {
        state.socketUp = false;
        if (state.connection !== 'OFFLINE') setConnection('POLLING');
        $('footer-status').textContent = 'Realtime stream unavailable - polling instead';
        startPolling();
    };
    socket.on('disconnect', degrade);
    socket.on('connect_error', degrade);
    socket.on('new_alerts', data => { applyAlerts((data && data.alerts) || []); updateMitre(state.alerts); refreshSide(); });
    socket.on('risk_update', data => updateGauge(data && data.score));
    // Until the socket connects, behave as the polling client.
    setConnection('POLLING');
    startPolling();
    loadAlertFeed();
}

/* ------------------------------------------------------------------ *
 * banner (priority: offline > replay notice)
 * ------------------------------------------------------------------ */
let bannerDismissed = safeStore('get', 'hsc.replayBannerDismissed') === '1';
function refreshBanner() {
    const banner = $('banner'), text = $('banner-text'), close = $('banner-close');
    const st = state.status;
    let show = false, kind = 'info', message = '', dismissible = false;
    if (state.connection === 'OFFLINE') {
        show = true; kind = 'error'; message = 'Connection to the HSC server was lost. Showing the last known data - retrying automatically.';
    } else if (st && st.mode === 'replay' && !bannerDismissed) {
        show = true; kind = 'info'; dismissible = true;
        message = st.replay_finished
            ? `Demo mode: the replay of ${st.pcap || 'the sample capture'} has finished. These alerts came from synthetic recorded traffic, not from your network.`
            : `Demo mode: replaying ${st.pcap || 'a sample capture'}. These alerts come from synthetic recorded traffic, not from live detection - the burst of CRITICAL alerts at start-up is expected.`;
    } else if (st && st.mode === 'idle' && !bannerDismissed) {
        show = true; kind = 'error'; dismissible = true; message = 'The NIDS engine is not available (is scapy installed?). Only host and simulated alerts will appear.';
    }
    banner.hidden = !show;
    banner.dataset.kind = kind;
    text.textContent = message;
    close.hidden = !dismissible;
}
$('banner-close').addEventListener('click', () => {
    bannerDismissed = true; safeStore('set', 'hsc.replayBannerDismissed', '1'); refreshBanner();
});

/* ------------------------------------------------------------------ *
 * toasts
 * ------------------------------------------------------------------ */
function toast(message, kind = 'info', ms = 4200) {
    const host = $('toasts');
    const el = document.createElement('div');
    el.className = 'toast'; el.dataset.kind = kind; el.setAttribute('role', kind === 'error' ? 'alert' : 'status');
    const icon = kind === 'error' || kind === 'critical' ? 'i-warn' : kind === 'success' ? 'i-check' : 'i-info';
    el.innerHTML = `<svg class="ico" aria-hidden="true"><use href="#${icon}"/></svg><p>${escapeHtml(message)}</p>`;
    host.appendChild(el);
    while (host.children.length > 4) host.firstChild.remove();
    const remove = () => { el.classList.add('is-leaving'); setTimeout(() => el.remove(), 260); };
    setTimeout(remove, ms);
    el.addEventListener('click', remove);
}

/* ------------------------------------------------------------------ *
 * alert pipeline
 * ------------------------------------------------------------------ */
function applyAlerts(list) {
    if (!Array.isArray(list)) return;
    let incoming = list.filter(a => a && typeof a === 'object').slice(0, 1000);
    incoming.sort((a, b) => (b.id || 0) - (a.id || 0));
    const allHaveIds = incoming.length > 0 && incoming.every(a => a.id != null);
    const maxKnown = state.alerts.reduce((m, a) => Math.max(m, a.id || 0), 0);
    const maxIncoming = incoming.reduce((m, a) => Math.max(m, a.id || 0), 0);
    if (allHaveIds && maxIncoming < maxKnown) {
        // The server restarted (ids start again at 1): forget everything we knew.
        state.alerts = []; state.seen = new Set(); state.firstLoad = true; state.pendingNew = 0;
    }
    if (allHaveIds) {
        // The socket pushes only the latest 50, polling the latest 100: merge so rows do not vanish.
        const merged = new Map(state.alerts.filter(a => a.id != null).map(a => [a.id, a]));
        incoming.forEach(a => merged.set(a.id, a));
        incoming = Array.from(merged.values()).sort((a, b) => b.id - a.id).slice(0, 300);
    }
    const fresh = incoming.filter(a => a.id != null && !state.seen.has(a.id));
    fresh.forEach(a => state.seen.add(a.id));
    if (state.seen.size > 5000) state.seen = new Set(incoming.map(a => a.id).filter(id => id != null));
    state.alerts = incoming;

    if (state.firstLoad) {
        state.firstLoad = false;
        state.feedSignature = '';
        renderFeed(new Set());
        return;
    }
    if (fresh.length) {
        const criticals = fresh.filter(a => sevOf(a) === 'CRITICAL' && !isSimulated(a));
        if (criticals.length) toast(criticals.length === 1 ? `Critical alert: ${criticals[0].type}` : `${criticals.length} new critical alerts`, 'critical');
    }
    if (state.paused) {
        state.pendingNew += fresh.length;
        updateNewBadge();
        return;
    }
    renderFeed(new Set(fresh.map(a => a.id)));
}

function passesFilters(alert) {
    const f = state.filters;
    if (!f.sev.has(sevOf(alert))) return false;
    if (f.source !== 'all' && originOf(alert) !== f.source) return false;
    if (f.q) {
        const hay = [alert.type, alert.src_ip, alert.dst_ip, alert.details, alert.file, alert.proto, alert.mitre && alert.mitre.mitre_id, alert.mitre && alert.mitre.technique].join(' ').toLowerCase();
        if (!hay.includes(f.q)) return false;
    }
    return true;
}

function observedAt(alert) {
    return typeof alert._risk_observed_at === 'number' ? alert._risk_observed_at : null;
}
function whenLabel(alert) {
    const t = observedAt(alert);
    return t === null ? (alert.timestamp || '') : fmtAgo(serverNow() - t);
}

function rowHtml(alert, isNew) {
    const sev = sevOf(alert), origin = originOf(alert);
    const detail = alert.file || alert.details || (alert.mitre && alert.mitre.technique) || '';
    const t = observedAt(alert);
    return `<li><button type="button" class="alert-row s-${sev.toLowerCase()}${isNew ? ' is-new' : ''}${state.selectedId === alert.id ? ' is-selected' : ''}" data-id="${escapeHtml(alert.id)}" aria-label="${escapeHtml(sev)} ${escapeHtml(alert.type || 'alert')} - open details">
        <span class="sev-badge">${escapeHtml(sev)}</span>
        <span class="a-type"><strong>${escapeHtml(alert.type || 'UNKNOWN')}</strong><small>${origin !== 'NIDS' ? `<span class="origin" data-o="${escapeHtml(origin)}">${escapeHtml(origin)}</span>` : ''}<em>${escapeHtml(detail)}</em></small></span>
        <span class="a-route">${escapeHtml(alert.src_ip || 'localhost')}<i>→</i>${escapeHtml(alert.dst_ip || 'localhost')}</span>
        <time class="a-time" ${t !== null ? `data-ts="${t}"` : ''} title="${escapeHtml(alert.timestamp || '')}">${escapeHtml(whenLabel(alert))}</time>
    </button></li>`;
}

function renderFeed(newIds) {
    const container = $('alerts-container');
    const visible = state.alerts.filter(passesFilters);
    const shown = visible.slice(0, MAX_FEED_ROWS);
    const sig = shown.map(a => a.id).join(',') + '|' + state.selectedId + '|' + [...newIds].join(',');
    $('feed-count').textContent = state.alerts.length === visible.length
        ? `${fmtNumber(state.alerts.length)} event${state.alerts.length === 1 ? '' : 's'}`
        : `Showing ${fmtNumber(visible.length)} of ${fmtNumber(state.alerts.length)} events`;
    if (sig === state.feedSignature && newIds.size === 0) return;     // nothing changed: do not touch the DOM
    state.feedSignature = sig;

    if (!shown.length) {
        const filtered = state.alerts.length > 0;
        container.innerHTML = `<li class="empty-state"><svg class="ico" aria-hidden="true"><use href="#i-${filtered ? 'search' : 'shield'}"/></svg>
            <strong>${filtered ? 'No alerts match your filters' : 'All quiet'}</strong>
            <span>${filtered ? 'Clear the search or re-enable a severity.' : 'HSC is watching. Replay a sample or use the Simulate panel to see an alert.'}</span></li>`;
        return;
    }
    const keepScroll = container.scrollTop;
    container.innerHTML = shown.map(a => rowHtml(a, newIds.has(a.id))).join('');
    container.scrollTop = keepScroll;
}

function refreshRelativeTimes() {
    document.querySelectorAll('#alerts-container time[data-ts]').forEach(el => {
        el.textContent = fmtAgo(serverNow() - Number(el.dataset.ts));
    });
}

function updateNewBadge() {
    const badge = $('new-badge');
    badge.hidden = !(state.paused && state.pendingNew > 0);
    badge.textContent = `${state.pendingNew} new alert${state.pendingNew === 1 ? '' : 's'} · click to resume`;
}
function setPaused(paused) {
    state.paused = paused;
    const btn = $('pause-btn');
    btn.setAttribute('aria-pressed', String(paused));
    btn.querySelector('span').textContent = paused ? 'Resume' : 'Pause';
    btn.querySelector('use').setAttribute('href', paused ? '#i-play' : '#i-pause');
    if (!paused) { state.pendingNew = 0; state.feedSignature = ''; renderFeed(new Set()); }
    updateNewBadge();
}

/* ------------------------------------------------------------------ *
 * risk gauge and numbers
 * ------------------------------------------------------------------ */
const LEVELS = [[30, 'safe'], [60, 'caution'], [85, 'danger'], [Infinity, 'critical']];
function levelFor(score) { return LEVELS.find(([max]) => score <= max)[1]; }
const tweens = new WeakMap();
function tweenNumber(el, to, format = fmtNumber, ms = 800) {
    const target = Number(to) || 0;
    const from = Number(el.dataset.value || 0);
    el.dataset.value = String(target);
    if (REDUCED_MOTION || from === target) { el.textContent = format(target); return; }
    const token = {};
    tweens.set(el, token);
    const start = performance.now();
    const step = now => {
        if (tweens.get(el) !== token) return;           // superseded by a newer tween
        const p = Math.min(1, (now - start) / ms), eased = 1 - Math.pow(1 - p, 3);
        el.textContent = format(Math.round(from + (target - from) * eased));
        if (p < 1) requestAnimationFrame(step);
    };
    requestAnimationFrame(step);
}
function updateGauge(score) {
    const value = Math.max(0, Math.min(100, Math.round(Number(score) || 0)));
    const level = levelFor(value);
    tweenNumber($('risk-score'), value, String);
    $('gauge-arc').style.strokeDashoffset = String(100 - value);
    $('risk-card').dataset.level = level;
    $('risk-level').textContent = level.toUpperCase();
    $('risk-note').textContent = value === 0 ? 'No recent alerts in the 15-minute window.' : 'Weighted alerts from the last 15 minutes.';
}

/* ------------------------------------------------------------------ *
 * charts
 * ------------------------------------------------------------------ */
const charts = {timeline: null, types: null};
const TYPE_PALETTE = ['#4fd1c5', '#6cb2ff', '#ff9f43', '#b794f6', '#f6c945', '#ff6b6b', '#7ee787'];
function cssVar(name) { return getComputedStyle(document.documentElement).getPropertyValue(name).trim(); }

function chartTheme() {
    return {text: cssVar('--muted'), grid: cssVar('--line-soft'), surface: cssVar('--surface-2'), border: cssVar('--line')};
}
function ensureCharts() {
    if (typeof Chart === 'undefined') return false;
    if (charts.timeline) return true;
    Chart.defaults.font.family = getComputedStyle(document.body).fontFamily;
    Chart.defaults.font.size = 12;
    if (REDUCED_MOTION) Chart.defaults.animation = false;
    const th = chartTheme();
    charts.timeline = new Chart($('timeline-chart'), {
        type: 'bar',
        data: {labels: [], datasets: SEVERITIES.map(s => ({label: s[0] + s.slice(1).toLowerCase(), data: [], backgroundColor: cssVar('--' + s.toLowerCase()), borderRadius: 3, borderSkipped: false, maxBarThickness: 22}))},
        options: {
            responsive: true, maintainAspectRatio: false, animation: REDUCED_MOTION ? false : {duration: 600},
            interaction: {mode: 'index', intersect: false},
            scales: {
                x: {stacked: true, grid: {display: false}, ticks: {color: th.text, maxTicksLimit: 8, maxRotation: 0}, border: {color: th.border}},
                y: {stacked: true, beginAtZero: true, ticks: {color: th.text, precision: 0, maxTicksLimit: 5}, grid: {color: th.grid}, border: {display: false}},
            },
            plugins: {
                legend: {position: 'bottom', labels: {color: th.text, usePointStyle: true, pointStyle: 'rectRounded', boxWidth: 8, padding: 14}},
                tooltip: {backgroundColor: th.surface, titleColor: cssVar('--text'), bodyColor: th.text, borderColor: th.border, borderWidth: 1, padding: 10},
            },
        },
    });
    charts.types = new Chart($('type-chart'), {
        type: 'doughnut',
        data: {labels: [], datasets: [{data: [], backgroundColor: [], borderColor: cssVar('--surface'), borderWidth: 2, hoverOffset: 4}]},
        options: {responsive: true, maintainAspectRatio: false, cutout: '68%', animation: REDUCED_MOTION ? false : {duration: 600},
            plugins: {legend: {display: false}, tooltip: {backgroundColor: th.surface, titleColor: cssVar('--text'), bodyColor: th.text, borderColor: th.border, borderWidth: 1}}},
    });
    return true;
}
function restyleCharts() {
    if (!charts.timeline) return;
    const th = chartTheme();
    const t = charts.timeline;
    t.options.scales.x.ticks.color = th.text; t.options.scales.y.ticks.color = th.text;
    t.options.scales.y.grid.color = th.grid; t.options.scales.x.border.color = th.border;
    t.options.plugins.legend.labels.color = th.text;
    Object.assign(t.options.plugins.tooltip, {backgroundColor: th.surface, titleColor: cssVar('--text'), bodyColor: th.text, borderColor: th.border});
    t.data.datasets.forEach((d, i) => { d.backgroundColor = cssVar('--' + SEVERITIES[i].toLowerCase()); });
    t.update('none');
    const d = charts.types;
    d.data.datasets[0].borderColor = cssVar('--surface');
    Object.assign(d.options.plugins.tooltip, {backgroundColor: th.surface, titleColor: cssVar('--text'), bodyColor: th.text, borderColor: th.border});
    d.update('none');
}

function updateCharts(stats) {
    if (!ensureCharts()) {
        $('timeline-empty').textContent = 'Charts unavailable (local Chart.js failed to load).';
        $('type-empty').textContent = 'Charts unavailable.';
        return;
    }
    const tl = stats.timeline || {buckets: [], series: {}};
    const pad = n => String(n).padStart(2, '0');
    charts.timeline.data.labels = tl.buckets.map(ts => { const d = new Date(ts * 1000); return `${pad(d.getHours())}:${pad(d.getMinutes())}`; });
    SEVERITIES.forEach((s, i) => { charts.timeline.data.datasets[i].data = (tl.series && tl.series[s]) || []; });
    const timelineTotal = SEVERITIES.reduce((n, s) => n + (((tl.series || {})[s] || []).reduce((a, b) => a + b, 0)), 0);
    $('timeline-chart').parentElement.classList.toggle('has-data', timelineTotal > 0);
    charts.timeline.update();

    const types = stats.by_type || [];
    const top = types.slice(0, 6);
    const other = types.slice(6).reduce((n, t) => n + t.count, 0);
    if (other) top.push({type: 'OTHER', count: other});
    charts.types.data.labels = top.map(t => t.type);
    charts.types.data.datasets[0].data = top.map(t => t.count);
    charts.types.data.datasets[0].backgroundColor = top.map((_, i) => TYPE_PALETTE[i % TYPE_PALETTE.length]);
    $('type-chart').parentElement.classList.toggle('has-data', top.length > 0);
    charts.types.update();
    $('type-legend').innerHTML = top.map((t, i) => `<li><i style="background:${TYPE_PALETTE[i % TYPE_PALETTE.length]}"></i><span title="${escapeHtml(t.type)}">${escapeHtml(t.type)}</span><b>${fmtNumber(t.count)}</b></li>`).join('');
}

function updateSources(stats) {
    const list = $('sources-list');
    const rows = stats.top_sources || [];
    if (!rows.length) { list.innerHTML = '<li class="muted-empty">No external sources yet.</li>'; return; }
    const max = Math.max(...rows.map(r => r.count), 1);
    const prev = {};
    list.querySelectorAll('[data-ip]').forEach(el => { prev[el.dataset.ip] = true; });
    list.innerHTML = rows.map(r => {
        const sev = SEVERITIES.includes(r.severity) ? r.severity.toLowerCase() : 'low';
        return `<li data-ip="${escapeHtml(r.ip)}"><div class="bar-top"><span title="${escapeHtml(r.ip)}">${escapeHtml(r.ip)}</span><b>${fmtNumber(r.count)}</b></div><div class="bar-track"><div class="bar-fill s-${sev}" data-w="${Math.round(r.count / max * 100)}"></div></div></li>`;
    }).join('');
    // two-frame trick so the width transition plays from 0
    requestAnimationFrame(() => requestAnimationFrame(() => list.querySelectorAll('.bar-fill').forEach(el => { el.style.width = el.dataset.w + '%'; })));
}

function updateMitre(alerts) {
    const list = $('mitre-list');
    const counts = {};
    (alerts || []).forEach(a => {
        const m = a.mitre || {};
        const id = m.mitre_id || 'T0000';
        (counts[id] = counts[id] || {count: 0, technique: m.technique || 'Unmapped alert type'}).count++;
    });
    const ids = Object.keys(counts).sort((a, b) => counts[b].count - counts[a].count);
    $('technique-total').textContent = ids.filter(id => id !== 'T0000').length;
    if (!ids.length) { list.innerHTML = '<li class="muted-empty">Techniques appear when alerts arrive.</li>'; return; }
    const max = counts[ids[0]].count;
    list.innerHTML = ids.slice(0, 6).map(id => `<li><div class="bar-top"><span><em class="t-id" style="font-style:normal">${escapeHtml(id === 'T0000' ? '—' : id)}</em>${escapeHtml(counts[id].technique)}</span><b>${counts[id].count}</b></div><div class="bar-track"><div class="bar-fill" style="width:${Math.round(counts[id].count / max * 100)}%"></div></div></li>`).join('');
}

function updateSeverityKpi(stats) {
    const by = stats.by_severity || {}, total = stats.total || 0;
    tweenNumber($('alert-total'), total);
    SEVERITIES.forEach(s => {
        $('sev-' + s.toLowerCase()).textContent = fmtNumber(by[s] || 0);
        const seg = document.querySelector(`#sev-bar .s-${s.toLowerCase()}`);
        seg.style.width = total ? `${(by[s] || 0) / total * 100}%` : '0%';
    });
}

/* ------------------------------------------------------------------ *
 * status and stats
 * ------------------------------------------------------------------ */
function drawSpark(samples) {
    const poly = $('pps-spark').querySelector('polyline');
    if (samples.length < 2) { poly.setAttribute('points', ''); return; }
    const max = Math.max(...samples, 1);
    poly.setAttribute('points', samples.map((v, i) => `${(i / (samples.length - 1) * 120).toFixed(1)},${(30 - v / max * 28).toFixed(1)}`).join(' '));
}

function updateStatus(st) {
    state.status = st;
    clockOffset = typeof st.server_time === 'number' ? st.server_time - Date.now() / 1000 : clockOffset;

    // mode chip
    const chip = $('mode-chip');
    const labels = {live: `Live capture${st.iface ? ' · ' + st.iface : ''}`, replay: 'Demo replay', idle: 'Sensors idle'};
    chip.dataset.mode = st.mode || 'idle';
    chip.querySelector('span').textContent = labels[st.mode] || 'Sensors idle';
    chip.title = labels[st.mode] || 'Sensors idle';

    // packets + rate
    const now = performance.now(), packets = Number(st.packets_processed || 0);
    const samples = state.packetSamples;
    samples.push({t: now, n: packets});
    while (samples.length > 2 && now - samples[0].t > 60000) samples.shift();
    const prev = samples.length > 1 ? samples[samples.length - 2] : null;
    const pps = prev && now > prev.t ? Math.max(0, (packets - prev.n) / ((now - prev.t) / 1000)) : 0;
    state.ppsHistory = (state.ppsHistory || []).concat(pps).slice(-30);
    tweenNumber($('pkt-total'), packets);
    $('pps').textContent = `${pps >= 10 ? Math.round(pps) : pps.toFixed(1)} pkt/s`;
    $('rule-errors').textContent = fmtNumber(st.rule_errors || 0);
    drawSpark(state.ppsHistory);

    // sensors
    const nidsDot = $('nids-dot'), nidsText = $('nids-state');
    if (!st.nids_available) { nidsDot.dataset.state = 'bad'; nidsText.textContent = 'Engine unavailable - check scapy install'; }
    else if (st.mode === 'replay') {
        nidsDot.dataset.state = st.replay_finished ? 'warn' : 'ok';
        nidsText.textContent = st.replay_finished ? `Replay of ${st.pcap || 'sample'} finished` : `Replaying ${st.pcap || 'sample'} (synthetic)`;
    } else if (st.mode === 'live') { nidsDot.dataset.state = st.nids_running ? 'ok' : 'warn'; nidsText.textContent = `Capturing on ${st.iface || 'interface'}`; }
    else { nidsDot.dataset.state = 'warn'; nidsText.textContent = 'Idle'; }
    const gDot = $('guardian-dot'), gText = $('guardian-state');
    gDot.dataset.state = st.guardian_running ? 'ok' : 'bad';
    gText.textContent = st.guardian_running ? `Watching ${st.protected_folder || 'protected folder'}` : 'Not running';
    $('guardian-folder').textContent = st.protected_folder || '—';
    $('guardian-note').textContent = st.auth_required ? 'API token required for this console.' : 'API is open (set HSC_API_TOKEN to require a token).';
    refreshBanner();
}

async function refreshSide() {
    try {
        const [status, stats] = await Promise.all([api('/api/status'), api('/api/stats')]);
        noteSuccess();
        updateStatus(status);
        if (typeof stats.server_time === 'number') clockOffset = stats.server_time - Date.now() / 1000;
        updateGauge(stats.score);
        updateSeverityKpi(stats);
        updateCharts(stats);
        updateSources(stats);
    } catch (error) {
        noteFailure();
    }
}
let sideDebounce = null;
const refreshSideSoon = () => { clearTimeout(sideDebounce); sideDebounce = setTimeout(refreshSide, 400); };

/* ------------------------------------------------------------------ *
 * alert detail drawer
 * ------------------------------------------------------------------ */
const KNOWLEDGE = {
    DDOS: ['A single source sent traffic far above the normal packet rate, enough to overload a host or link.', 'Rate-limit or block the source at the edge firewall and check that service is still reachable.'],
    SYN_FLOOD: ['Many TCP connection requests (SYN) were sent without completing the handshake, exhausting the target\'s connection table.', 'Enable SYN cookies, rate-limit new connections per source and block the offending address.'],
    PORT_SCAN: ['One host probed many different ports, usually to map which services are exposed before an attack.', 'Confirm whether the scan was authorised, then block the source and close services that should not be reachable.'],
    ICMP_FLOOD: ['An unusual volume of ping (ICMP) packets was seen, which can saturate a link or hide other activity.', 'Rate-limit or drop ICMP from the source; check for amplification or tunnelling.'],
    UDP_FLOOD: ['A burst of UDP packets, often to random ports, aimed at exhausting bandwidth or services.', 'Rate-limit UDP from the source and confirm that only required UDP services are open.'],
    DNS_FLOOD: ['An abnormal number of DNS queries in a short time - possible resolver flooding or DNS tunnelling.', 'Inspect the queried names, rate-limit the client and review resolver logs.'],
    PAYLOAD_SUSPICIOUS: ['A packet carried content that matches an injection pattern (SQL injection, script or command markers) or was unusually large.', 'Inspect the request, check the web application logs and patch or filter the vulnerable endpoint.'],
    BEACONING: ['Traffic repeats at a suspiciously regular interval, typical of malware checking in with a command-and-control server.', 'Identify the internal host, isolate it, and investigate the process generating the connections.'],
    C2_BEACON: ['Traffic repeats at a suspiciously regular interval, typical of malware checking in with a command-and-control server.', 'Identify the internal host, isolate it, and investigate the process generating the connections.'],
    DATA_EXFILTRATION: ['Unusually large ICMP or DNS payloads may indicate data being smuggled out of the network.', 'Block the channel, identify the source host and review what data it could access.'],
    MITM: ['The network mapping between addresses and hardware (ARP) changed in a way that suggests someone is intercepting traffic.', 'Verify the gateway MAC address, enable dynamic ARP inspection and isolate the suspicious host.'],
    ARP_SPOOF: ['Conflicting ARP replies suggest an attacker is poisoning the ARP cache to intercept traffic.', 'Verify the gateway MAC address, enable dynamic ARP inspection and isolate the suspicious host.'],
    TCP_ANOMALY: ['A TCP packet had an impossible or malformed flag combination - often scanner or evasion tooling.', 'Review the source; this heuristic is experimental and can produce false positives.'],
    ML_ANOMALY: ['An experimental anomaly model scored this traffic as unusual. The model is unvalidated.', 'Treat as a lead only and correlate with signature alerts.'],
    RANSOMWARE: ['Many files in the protected folder changed or were renamed quickly, or a ransomware-style extension appeared.', 'Disconnect the machine, identify the process writing the files and restore from the backup copy (Guardian restores the original file automatically).'],
    INFOSTEALER: ['The decoy credential file (honeytoken) was touched. Nothing legitimate should ever access it.', 'Treat the host as compromised: find the process that accessed the file and rotate any real credentials stored there.'],
};
function knowledgeFor(type) {
    return KNOWLEDGE[String(type || '').toUpperCase()] || ['This alert type has no built-in explanation yet.', 'Review the details and the raw event, and correlate with other alerts from the same source.'];
}

function drawerFocusables() {
    return Array.from($('drawer').querySelectorAll('button, [href], input, select, summary, [tabindex]:not([tabindex="-1"])')).filter(el => !el.disabled && el.offsetParent !== null);
}
function openDrawer(id) {
    const alert = state.alerts.find(a => String(a.id) === String(id));
    if (!alert) return;
    state.selectedId = alert.id;
    const active = document.activeElement;
    state.lastFocusId = active && active.classList && active.classList.contains('alert-row') ? active.dataset.id : null;
    state.lastFocus = active;
    const sev = sevOf(alert), origin = originOf(alert), [meaning, action] = knowledgeFor(alert.type);
    const m = alert.mitre || {};
    const rows = [
        ['Severity', sev], ['Origin', origin], ['Time', alert.timestamp], ['Source', alert.src_ip], ['Target', alert.dst_ip],
        ['Protocol', alert.proto], ['Ports', (alert.sport || alert.dport) ? `${alert.sport ?? '?'} → ${alert.dport ?? '?'}` : ''],
        ['File', alert.file], ['Reason', alert.reason], ['Confidence', typeof alert.confidence === 'number' ? `${Math.round(alert.confidence * 100)}%` : ''],
        ['ATT&CK', m.mitre_id && m.mitre_id !== 'T0000' ? `${m.mitre_id} · ${m.technique}` : (m.technique || '')],
    ].filter(([, v]) => v !== undefined && v !== null && String(v) !== '');
    const raw = {};
    Object.keys(alert).filter(k => !k.startsWith('_')).forEach(k => { raw[k] = alert[k]; });

    $('drawer-eyebrow').textContent = `Alert #${alert.id ?? '—'}`;
    $('drawer-title').textContent = alert.type || 'UNKNOWN';
    $('drawer-body').innerHTML = `
        <div class="d-badges"><span class="sev-badge s-${sev.toLowerCase()}">${escapeHtml(sev)}</span><span class="origin" data-o="${escapeHtml(origin)}">${escapeHtml(origin)}</span></div>
        ${isSimulated(alert) ? '<div class="d-callout"><strong>Simulated event.</strong> <span style="color:var(--muted)">Created by the demo controls - it did not come from real traffic or a real file change.</span></div>' : ''}
        ${alert.details ? `<div class="d-section"><h3>Details</h3><p>${escapeHtml(alert.details)}</p></div>` : ''}
        <div class="d-section"><h3>What this means</h3><p>${escapeHtml(meaning)}</p></div>
        <div class="d-section"><div class="d-callout warn"><h3>Suggested response</h3><p>${escapeHtml(action)}</p></div></div>
        <div class="d-section"><h3>Facts</h3><dl class="d-grid">${rows.map(([k, v]) => `<dt>${escapeHtml(k)}</dt><dd>${escapeHtml(v)}</dd>`).join('')}</dl></div>
        <details class="raw"><summary>Raw event</summary><pre>${escapeHtml(JSON.stringify(raw, null, 2))}</pre></details>`;

    const foot = $('drawer-actions');
    foot.innerHTML = '<button type="button" class="btn" id="copy-json"><svg class="ico" aria-hidden="true"><use href="#i-copy"/></svg>Copy JSON</button>';
    const canBlock = state.status && state.status.firewall_enabled && !isSimulated(alert) && isExternalIp(alert.src_ip);
    if (canBlock) foot.insertAdjacentHTML('beforeend', '<button type="button" class="btn btn-danger" id="block-ip">Request IP block</button>');
    else if (!isSimulated(alert) && isExternalIp(alert.src_ip)) foot.insertAdjacentHTML('beforeend', '<span class="kpi-note">IP blocking is disabled (set HSC_ENABLE_FIREWALL=1 in an isolated lab).</span>');
    $('copy-json').addEventListener('click', () => copyText(JSON.stringify(raw, null, 2)));
    const blockBtn = $('block-ip');
    if (blockBtn) blockBtn.addEventListener('click', () => confirmBlock(alert.src_ip));

    const drawer = $('drawer');
    $('drawer-backdrop').hidden = false;
    drawer.setAttribute('aria-hidden', 'false');
    requestAnimationFrame(() => { drawer.classList.add('is-open'); $('drawer-close').focus(); });
    state.feedSignature = ''; renderFeed(new Set());      // highlight selected row
}
function closeDrawer() {
    const drawer = $('drawer');
    if (!drawer.classList.contains('is-open')) return;
    drawer.classList.remove('is-open');
    drawer.setAttribute('aria-hidden', 'true');
    $('drawer-backdrop').hidden = true;
    state.selectedId = null;
    state.feedSignature = ''; renderFeed(new Set());
    const back = state.lastFocusId != null ? document.querySelector(`.alert-row[data-id="${CSS.escape(String(state.lastFocusId))}"]`) : null;
    const target = back || (state.lastFocus && document.contains(state.lastFocus) ? state.lastFocus : null);
    if (target) { try { target.focus(); } catch (e) { /* ignore */ } }
}
function confirmBlock(ip) {
    const foot = $('drawer-actions');
    foot.innerHTML = `<div class="confirm"><p>Add a firewall rule that blocks all inbound traffic from <b>${escapeHtml(ip)}</b>? This changes the host firewall.</p>
        <button type="button" class="btn btn-danger" id="confirm-block">Yes, block ${escapeHtml(ip)}</button><button type="button" class="btn" id="cancel-block">Cancel</button></div>`;
    $('cancel-block').addEventListener('click', () => { const id = state.selectedId; closeDrawer(); openDrawer(id); });
    $('confirm-block').addEventListener('click', async () => {
        const btn = $('confirm-block'); btn.disabled = true; btn.textContent = 'Blocking…';
        try {
            const result = await api('/api/block_ip', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({ip})});
            toast(`Firewall rule added for ${result.ip}`, 'success');
            closeDrawer();
        } catch (error) {
            toast(error.message, 'error', 6000);
            btn.disabled = false; btn.textContent = `Yes, block ${ip}`;
        }
    });
}
async function copyText(text) {
    try { await navigator.clipboard.writeText(text); toast('Copied to clipboard', 'success', 2200); return; } catch (e) { /* fall through */ }
    try {
        const ta = document.createElement('textarea'); ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
        document.body.appendChild(ta); ta.select(); const ok = document.execCommand('copy'); ta.remove();
        toast(ok ? 'Copied to clipboard' : 'Copy is not available in this browser', ok ? 'success' : 'error', 2600);
    } catch (e) { toast('Copy is not available in this browser', 'error'); }
}

/* ------------------------------------------------------------------ *
 * demo controls and export
 * ------------------------------------------------------------------ */
const SIMULATIONS = {
    ransomware: [{type: 'RANSOMWARE', severity: 'CRITICAL', details: 'Synthetic ransomware activity for presentation.', file: 'demo/document.txt (simulated)'}],
    infostealer: [{type: 'INFOSTEALER', severity: 'CRITICAL', details: 'Synthetic credential access event for presentation.', file: 'demo/passwords_honeytoken.txt (simulated)'}],
    portscan: [{type: 'PORT_SCAN', severity: 'LOW', details: 'Synthetic network scan for presentation.', file: ''}],
    mitm: [{type: 'MITM', severity: 'CRITICAL', details: 'Synthetic adversary-in-the-middle alert for presentation.', file: ''}],
};
async function runSimulation(button) {
    const kind = button.dataset.sim, items = SIMULATIONS[kind];
    if (!items || button.classList.contains('is-loading')) return;
    button.classList.add('is-loading');
    try {
        for (const item of items) {
            await api('/api/inject_alert', {method: 'POST', headers: {'Content-Type': 'application/json'},
                body: JSON.stringify(Object.assign({src_ip: 'demo-source', dst_ip: 'demo-target'}, item))});
        }
        toast('Simulated alert added to the feed', 'success', 2600);
        loadAlertFeed(); refreshSideSoon();
    } catch (error) {
        toast(error.message, 'error', 6000);
    } finally {
        setTimeout(() => button.classList.remove('is-loading'), 450);
    }
}
async function exportReport() {
    const btn = $('export-btn'), label = btn.querySelector('span');
    if (btn.classList.contains('is-loading')) return;
    btn.classList.add('is-loading'); label.textContent = 'Preparing…';
    try {
        const blob = await api('/api/export_report', {blob: true});
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a'); link.href = url; link.download = 'executive_summary.pdf';
        document.body.appendChild(link); link.click(); link.remove();
        setTimeout(() => URL.revokeObjectURL(url), 1500);
        toast('Executive report downloaded', 'success');
    } catch (error) {
        toast(error.message || 'Report export failed', 'error', 6000);
    } finally {
        btn.classList.remove('is-loading'); label.textContent = 'Export report';
    }
}

/* ------------------------------------------------------------------ *
 * theme, navigation, keyboard
 * ------------------------------------------------------------------ */
function applyTheme(theme) {
    document.documentElement.dataset.theme = theme;
    $('theme-toggle').querySelector('use').setAttribute('href', theme === 'dark' ? '#i-sun' : '#i-moon');
    $('theme-toggle').setAttribute('aria-label', theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme');
    const meta = document.querySelector('meta[name="theme-color"]');
    if (meta) meta.setAttribute('content', theme === 'dark' ? '#0a0f15' : '#f3f6f9');
    restyleCharts();
}
function toggleTheme() {
    const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    safeStore('set', 'hsc.theme', next); applyTheme(next);
}
function initNavHighlight() {
    const links = Array.from(document.querySelectorAll('[data-nav]'));
    const targets = links.map(l => ({link: l, el: $(l.dataset.nav)})).filter(t => t.el);
    if (!('IntersectionObserver' in window) || !targets.length) return;
    const visible = new Set();
    const io2 = new IntersectionObserver(entries => {
        entries.forEach(entry => { entry.isIntersecting ? visible.add(entry.target.id) : visible.delete(entry.target.id); });
        // Highlight the first section (in page order) that is currently in the reading band.
        const current = targets.find(t => visible.has(t.el.id));
        if (current) links.forEach(l => l.classList.toggle('is-active', l === current.link));
    }, {rootMargin: '-15% 0px -70% 0px'});
    targets.forEach(t => io2.observe(t.el));
}

function typingInField(target) {
    return target && (['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName) || target.isContentEditable);
}
document.addEventListener('keydown', event => {
    if (event.key === 'Escape') {
        if ($('drawer').classList.contains('is-open')) { closeDrawer(); event.preventDefault(); }
        else if (typingInField(event.target)) event.target.blur();
        return;
    }
    if (event.key === 'Tab' && $('drawer').classList.contains('is-open')) {
        const items = drawerFocusables();
        if (!items.length) return;
        const first = items[0], last = items[items.length - 1];
        if (event.shiftKey && document.activeElement === first) { last.focus(); event.preventDefault(); }
        else if (!event.shiftKey && document.activeElement === last) { first.focus(); event.preventDefault(); }
        return;
    }
    if (event.ctrlKey || event.metaKey || event.altKey || typingInField(event.target)) return;
    if (event.key === '/') { event.preventDefault(); $('filter-search').focus(); }
    else if (event.key === 'p' || event.key === 'P') setPaused(!state.paused);
    else if (event.key === 't' || event.key === 'T') toggleTheme();
});

/* ------------------------------------------------------------------ *
 * wiring and startup
 * ------------------------------------------------------------------ */
function wire() {
    $('alerts-container').addEventListener('click', event => {
        const row = event.target.closest('.alert-row');
        if (row) openDrawer(row.dataset.id);
    });
    $('drawer-close').addEventListener('click', closeDrawer);
    $('drawer-backdrop').addEventListener('click', closeDrawer);
    $('pause-btn').addEventListener('click', () => setPaused(!state.paused));
    $('new-badge').addEventListener('click', () => setPaused(false));
    $('export-btn').addEventListener('click', exportReport);
    $('theme-toggle').addEventListener('click', toggleTheme);
    document.querySelectorAll('[data-sim]').forEach(btn => btn.addEventListener('click', () => runSimulation(btn)));
    document.querySelectorAll('.chip[data-sev]').forEach(chip => chip.addEventListener('click', () => {
        const sev = chip.dataset.sev, on = !state.filters.sev.has(sev);
        on ? state.filters.sev.add(sev) : state.filters.sev.delete(sev);
        chip.classList.toggle('is-on', on); chip.setAttribute('aria-pressed', String(on));
        state.feedSignature = ''; renderFeed(new Set());
    }));
    $('filter-source').addEventListener('change', e => { state.filters.source = e.target.value; state.feedSignature = ''; renderFeed(new Set()); });
    let searchTimer = null;
    $('filter-search').addEventListener('input', e => {
        clearTimeout(searchTimer);
        searchTimer = setTimeout(() => { state.filters.q = e.target.value.trim().toLowerCase(); state.feedSignature = ''; renderFeed(new Set()); }, 150);
    });
}

function startClock() {
    const tick = () => { $('client-time').textContent = new Date().toLocaleTimeString([], {hour12: false}); };
    tick(); setInterval(tick, 1000);
}

function init() {
    const saved = safeStore('get', 'hsc.theme');
    applyTheme(saved === 'light' ? 'light' : 'dark');
    wire();
    startClock();
    initNavHighlight();
    initEventStream();
    refreshSide();
    setInterval(refreshSide, SIDE_REFRESH_MS);
    setInterval(refreshRelativeTimes, 5000);
}

window.addEventListener('error', e => { if (window.console) console.error('HSC console error:', e.message); });
window.addEventListener('unhandledrejection', e => { if (window.console) console.error('HSC console rejection:', e.reason); });
init();
