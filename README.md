# VIKST CRO Audit

Reusable conversion audit: automated public scan + guided manual walk-through, scored report, PDF + WhatsApp summary.

## Run an audit (20-30 min)
Live: https://settimith.github.io/vikst-cro-audit/
1. Paste the store link, hit **Scan store**. Reads home, collection, one product and the policies (~20 checks with evidence) and runs mobile PageSpeed (needs a free Google API key the first time per browser).
2. Optional: brand, market, prospect/client, sessions / CR / AOV.
3. Audit: walk the store on a phone, confirm auto answers, fill the rest. Notes on fails become report evidence.
4. Report: Save as PDF + Copy WhatsApp summary. Save downloads the audit JSON; Open reloads it later.

Offline fallback: `python3 cro-scan.py store.com` writes `store.com-scan.json`; drop it under "Offline scan file / scanner settings".

## How the scan works
Browsers can't read other sites' HTML (CORS), so `scan.js` fetches pages through a tiny Cloudflare Worker (`worker/proxy.js`, free plan, locked to the tool's origin, public pages only). Its URL is `PROXY_DEFAULT` in `cro-audit.html` (override per browser in scanner settings).
- Deploy/update the worker: dash.cloudflare.com > Workers & Pages > Create > Worker > name `vikst-cro-proxy` > Deploy > Edit code > paste `worker/proxy.js` > Deploy.
- `scan.js` and `cro-scan.py` are the same scanner (same check ids and evidence). Change both together.

## How scoring works
- Pass 1 / Partial 0.5 / Fail 0, weighted by impact (1-3). Category score out of 10; overall weights Offer, PDP, Trust, Cart x3, Browse, Mobile, Market x2, Tracking x1.
- Leak priority = impact x severity x category weight / effort (S 1, M 1.3, L 1.7). Top 3 = "Fix these first".
- Money: revenue (or sessions x CR x AOV) x band range: <5 = 10-20%, 5-7 = 5-12%, 7-8.5 = 2-6%, 8.5+ = 1-3%. Labelled as a scenario, never a promise.
- GCC / Lebanon market adds COD, Arabic/RTL and WhatsApp checks.

## Edit the checklist
`CHECKS` array in `cro-audit.html`: title, why, fix, VIKST build, impact, effort. `auto:1` = the scanner can fill it (key must match `C.id` in `scan.js` and `cro-scan.py`).

## Limits
- Scanner reads HTML, not rendered JS: headless/Hydrogen stores return fewer checks (it warns). Shopify rate-limits repeat scans (429) - wait a minute and re-run.
- Cart drawer contents, popups, checkout and flows always need eyes.

## One-time packages (report "How we fix it")
- **CRO Express** (2-3 wks): fix the audit's leaks on the current theme. Recommended when score >= 6.5 and few medium/large builds.
- **Custom Store** (5-8 wks): the VIKST recipe - brand deep dive, Figma design, custom Shopify build. Recommended when score < 6.5, score < 7.5 with 5+ failed medium/large builds, or both Clear offer and Product page score under 6.
- **Third card adapts:** *Move to Shopify* (8-12 wks) when Platform isn't Shopify (auto-detected by the scan, incl. Salla/Zid/Woo), otherwise *Tailored*.
- Copy and timelines: `PACKS` in `cro-audit.html`; rules: `pickPackage()`.
