# HSC Dashboard UI

## Design direction

The dashboard is a dark, compact security operations console. It uses a quiet blue-black background, restrained teal for healthy/live states, and amber/red only for elevated risk. Cards use thin borders, consistent spacing, and small mono labels to make the data easy to scan without the dense neon look of the first mockup.

## Layout

- **Left navigation rail:** Overview, threat feed, sensors, and ATT&CK summary.
- **Top bar:** Current section, local lab label, clock, and event-stream connection status.
- **Summary row:** Risk score and gauge, number of recent feed events, unique mapped techniques, and demo mode.
- **Main area:** Threat feed on the left; host monitor status, ATT&CK counts, and synthetic demo controls on the right.
- **Responsive layout:** Sidebar collapses to an icon rail on tablets; cards stack on narrow screens and event details wrap into two rows on phones.

## Interaction behavior

| Control or display | Behavior |
|---|---|
| Event stream status | Shows connecting, connected, or offline state from Socket.IO events. |
| Risk score | Displays the score provided by the backend for alerts observed in the previous 15 minutes and changes color by level. |
| Threat feed | Displays recent events with severity, source, target, time, and a synthetic marker when supplied by demo injection. |
| ATT&CK techniques | Counts mapped techniques among the alerts currently sent to the UI. Unmapped types stay visible as T0000 rather than implying a mapping. |
| Ransomware and credential demo controls | Insert clearly labeled synthetic alerts. They do not alter files or access credentials. |
| Network demo control | Inserts sample alert records; it does not generate packets or replay a PCAP. |
| Export report | Downloads the generated PDF. |

## Capability labels

The host guardian card describes the current folder-change heuristic and states that process blocking and credential-read monitoring are not implemented. The UI must not label synthetic demo alerts as live detections.

## Visual tokens

- Background: `#0b1118`
- Surfaces: `#111a24` and `#15212d`
- Borders: `#202d39`
- Primary text: `#e9f0f6`
- Muted text: `#8292a2`
- Teal accent: `#5ad6d0`
- Healthy state: `#8fe0bd`
- Warning: `#e9b96d`
- Critical: `#ec8585`
- Typography: Manrope for interface text and DM Mono for telemetry labels, with system fallbacks.
