# A tour of the UI

The store serves a single-page UI at `/`. It has two tabs: the fleet view and one gateway's twin. Everything it shows comes from the [HTTP API](api.md), so anything you see can also be scripted.

## Fleet view

`/#fleet` shows one card per gateway, refreshed every second: its health (`ok`, `degraded`, `stale` or `offline`, with the reasons), events per second with a 60-second sparkline, loss and drop counters, what the twin currently flags, the last alert, the disk the gateway uses against its budget, and the over-the-air bundle it runs. Click a card to open that gateway's twin.

![Fleet view](screenshots/09-fleet-dashboard.png)

## The twin

The timeline at the top marks every alert in the recording in five lanes (security, signals, CAN bus, drops, data loss): bars for fixed rules, diamonds for learned anomalies. Drag on the timeline, use the slider, or use the arrow keys (Shift for 1,000 events) to move the cursor. Every panel below shows the gateway's state at the cursor, rebuilt from the nearest snapshot plus the events after it: decoded signals with their value-table labels, alerts raised so far, CAN ids with their periods, drops by reason and protocol, processes and denied connections, and the raw events just before the cursor.

![Live head](screenshots/01-twin-live-head.png)

Hover an alert marker to see what it was, and click it to jump to the event that raised it.

![Alert marker](screenshots/10-timeline-alert-markers.png)

Once retention has removed the oldest log segments, the timeline starts at the oldest event still stored and says how many earlier events were retired.

## Root-cause hints

Click an alert, on the timeline or in the alert list, to open its root-cause panel. It names the alert, shows where the episode it belongs to began (often seconds before the alert fired), lists the linked alerts in the order their episodes began, and the alerts on other subjects that began just before. "Go to the onset" moves the cursor there. The timeline brackets the stretch from onset to alert. See [Root-cause hints](root-cause.md) for how the chain is built.

![Root-cause hint](screenshots/12-root-cause-hint.png)

## Links into the twin

`/#twin/<gateway>/<index>/<tag>` opens a gateway's twin with the cursor just after the event at `<index>` and the root-cause panel of the alert with that tag open. Alert notifications carry such links, so an operator can go from a Slack message straight to the moment it describes.

## Counterfactual replay

The panel at the bottom replays a range of the log under the production rules and under edited rules and shows both runs side by side on aligned timelines. Preset buttons apply common edits (accept `execve`, tighten the coolant limit, raise the drop-burst threshold, turn off the learned detectors); alerts only one side raised are highlighted, and the change per alert type is totalled.

![Counterfactual replay](screenshots/04-counterfactual-side-by-side.png)
