# Dashboard UI specification

Files: `app/dashboard/templates/index.html`, `static/css/style.css`,
`static/js/dashboard.js`, `static/vendor/` (socket.io client, Chart.js - both
bundled, no CDN).

## Layout
Left rail (icon-only on tablets, bottom tab bar on phones) -> sticky top bar
(clock, connection pill, theme toggle, export) -> optional notice banner ->
KPI row (risk gauge, alerts, packets, sensors) -> analytics row (30-minute
timeline, alerts by type, top sources) -> threat feed + side column (host
guardian, MITRE ATT&CK, simulate).

## Behaviour
* **Connection pill is real**: LIVE (socket.io connected), POLLING (3 s
  fallback), OFFLINE (two failed requests - banner + automatic retry).
* **Demo-mode banner** when the NIDS is replaying a capture, so start-up
  CRITICAL alerts are never mistaken for live detections.
* **Threat feed**: severity chips, source filter, text search, pause/resume
  with an "N new alerts" badge, relative timestamps, only new rows animate.
* **Alert drawer** (click a row): meaning, suggested response, facts, raw
  JSON (copyable), IP-block with inline confirmation (only when the firewall
  switch is on and the alert is real). Focus is trapped and restored.
* **Risk gauge** uses the backend levels SAFE / CAUTION / DANGER / CRITICAL
  and decays on its own because `/api/stats` is polled every 5 s.
* **Themes**: dark (default) and light, remembered per browser.
* **Keyboard**: `/` search, `P` pause, `T` theme, `Esc` close, Tab cycles.

## Motion
Card entrance stagger, gauge sweep, number count-up, new-row slide + glow,
drawer slide, toasts, pulsing live dot, critical-risk glow, skeleton
shimmer. All motion is disabled under `prefers-reduced-motion`.

## Accessibility / safety
Skip link, visible focus rings, aria-live toasts and status pill, labelled
controls, WCAG-readable contrast in both themes. Every dynamic string is
HTML-escaped. The page makes no external requests.

## Honest limits
Simulate buttons add labelled synthetic alerts only. "Host guardian" cannot
identify or stop a process.
