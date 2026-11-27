# SOC Triage Query Hub

Personal SOC triage playbook by Camil G. Covers Microsoft Defender (365 Defender advanced hunting),
Microsoft Sentinel (Log Analytics KQL), and SentinelOne (Deep Visibility / S1QL) - each platform tab
has its own native-syntax queries, grouped into color-coded categories: Endpoint, Identity, Email,
Cloud apps, SIEM health.

## Run it

```
npm install
npm start
```

Then open http://localhost:3000.

## Layout

- `server.js` - Express app: serves `public/`, the query catalog API, Settings (API key storage),
  and the OSINT lookup proxy.
- `data/queries.defender.js`, `data/queries.sentinel.js`, `data/queries.sentinelone.js` - the query
  sets, one file per platform. Add a query by pushing another object into the array; `category` must
  match a key in `data/categories.json`.
- `data/categories.json` - category labels + accent colors.
- `data/settings.json` - created at runtime; holds your OSINT/AI API keys. Never commit this file.
- `public/` - the frontend (plain HTML/CSS/JS, no build step).
- `scripts/gen-headers.js` - `npm run gen-headers` regenerates the commented-out project-map header
  at the top of every `.js` file. It's inert (prefixed with `//`) by default; delete the `//` on any
  line, or the whole block, if you want to read it as plain text. Safe to re-run any time.

## Settings / OSINT

Open Settings (top right) to paste API keys for VirusTotal, AbuseIPDB, URLScan, GreyNoise, AlienVault
OTX, IPQualityScore and Shodan. Keys are stored server-side in `data/settings.json` and used by
`/api/osint/:provider` to call those APIs directly - so lookups show inline results instead of just
opening a link, for whichever providers you've configured. Providers without a configured key (and
url2png, PortChecker, crt.sh, URLhaus, ThreatFox - which don't need a key for a basic lookup) just
open their site in a new tab.

The "AI provider API key" field is wired to a `/api/ai/summarize` stub - add a key and swap the TODO
in `server.js` for a real call to the provider you use, to make the per-query "AI summarize" button
do more than echo a placeholder.

## Alert-entity auto-extraction

Paste an alert's raw text into the box at the top - IPs, UPNs, a hash, a URL, a device name and a
GUID-shaped Alert ID are pulled out automatically into the fields below, and every query's `<...>`
placeholders are filled from those fields before you copy it. Nothing is sent to the server; it all
runs in `public/app.js` in the browser and clears when you reload.
