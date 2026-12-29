# dns-audit

## Stack
- **Backend:** Python, FastAPI (server.py), uvicorn
- **Frontend:** Vanilla HTML/CSS/JS (static/)
- **Server:** Ubuntu on DigitalOcean (DROPLET_HOST), Cloudflare DNS
- **Domain:** dns-audit.com

## Key files
- `server.py` -- FastAPI app, SSE streaming, caching, rate limiting
- `audit_engine.py` -- orchestrates all 12 security checks
- `result_transformer.py` -- transforms raw results into frontend card format
- `static/app.js` -- frontend logic, SSE client, result rendering
- `static/style.css` -- all styles, responsive breakpoints in one file
- `static/index.html` -- single-page app shell
- `generic_selectors.py` -- generic DKIM fallback sweep; the vendor selectors are Sendermap's catalog
- `dns_tools.py` -- domain normalization and shared DNS helpers; the audit entry point is `audit_engine.run_full_audit`

## Rules
- NEVER use em-dashes (—) or double-hyphens ( -- ) in user-facing text. Rewrite the sentence instead.
- Card statuses (Doc 38) are four states plus "unavailable". fail, red: an
  essential record (DMARC, SPF, DKIM when a selector is named, MX on a mail
  domain, nameservers) is missing, or any record is broken. A DMARC record is
  broken only when v=DMARC1 is not first, it has no usable p= and no valid
  rua=, more than one record is published, a tag is duplicated, or no parser
  can read it (Doc 44). warn, amber: published and working but weak (p=none
  with or without rua, pct below 100, sp weaker than p, DMARC without rua, a
  rua destination that has not authorized the reports (since 2026-10-25; Doc 38
  had it red, but receivers still apply the record), a
  DMARC tag receivers ignore under RFC 9989 section 4.8 such as an unknown
  tag or a malformed optional value, a 1024-bit DKIM key, MTA-STS mode
  testing). SPF ~all and -all both pass: DMARC is the policy layer, so the
  softfail/hardfail choice is the operator's. The DMARC attack surface block
  goes red only when the card fails. pass, green: published and correct. absent, grey: an optional
  protocol (MTA-STS, TLS-RPT, DNSSEC, CAA, DANE, BIMI) is not published; its
  pill says "Optional, not set up" (Doc 92; it said "Not configured"), it has
  its own counter, and it is never counted as a warning. MTA-STS at mode
  none has withdrawn its policy and is absent too, pill "Turned off". The other default
  pills (Doc 92, PILL_* in result_transformer.py): pass "Pass", warn "Could
  be stronger", fail "Needs fixing", not applicable "Does not apply", null MX
  "No mail, by design". unavailable, grey with its own icon and "Not checked": the
  lookup did not complete. The neutral state adds no colour: on the web it
  uses the existing --text-tertiary (text and icons) and --border (tag
  background) tokens, and in the PDF NEUTRAL_CLR (#5a6678, --text-tertiary
  light) and NEUTRAL_BG (#f1f3f6) in pdf_report.py.
- Fail color is --fail (dark #e5484d, light #c93a3f) for fills, borders and
  icons. Doc 35 moved it off #ef4444: the stock red-500 was chosen for
  clarity in isolation and fought the rest of the palette once the greens
  and ambers were calmed down; #e5484d reads just as clearly and sits
  inside the same family. Text in the fail colour uses --fail-text (dark
  #f0767a, light #b3282d) because the fill colour on the card surface is
  under 4.5:1. Same pattern for the other surfaces that carry white text:
  --primary-solid, --pass-solid, --fail-solid, --warn-contrast and
  --dmarcbis-contrast exist so white-on-blue, white-on-green, white-on-red,
  text-on-amber and text-on-teal all clear 4.5:1 in both themes.
  tests/test_palette_contrast.py computes every one of these pairs
  from style.css and fails the build if any drops below 4.5:1, and checks
  that the two light-theme token blocks carry identical values. Dark theme
  default, light mode via prefers-color-scheme.
  A header toggle (static/theme.js, loaded in <head> on every page) saves a
  choice under the localStorage key `theme` and sets data-theme on <html>,
  which overrides prefers-color-scheme. The light-mode rules in style.css
  exist twice for that reason: once inside the media query scoped to
  :not([data-theme="dark"]), once scoped to [data-theme="light"].
- All touch targets must be 44px minimum on mobile
- Text contrast must pass WCAG AA (4.5:1 ratio)
- No personal data in logs (GDPR-safe)
- When editing static/privacy.html body content, update the "Last updated" date in the same commit.

## Architecture
- API: /api/audit (JSON), /api/audit/stream (SSE), /api/audit/{domain}/pdf,
  /api/domain-age (RDAP registration date for the Header Decoder, rdap_age.py;
  readable cross-origin by headers.dns-audit.com only, domain never logged)
- Audit scopes (2026-10-25): four pills, one per question a sender asks, in
  audit_engine.PILL_SCOPES order: deliverability (Inbox readiness, the home
  page default), senders (Who sends as you), email_security (Spoofing
  protection), complete (Full audit). An API call with no scope runs
  complete. dmarc and dns_security stay valid API scopes with no pill. The
  old keys email_full, transport, dns_infra and security_scan still work:
  audit_engine.resolve_scope maps them through LEGACY_SCOPES before anything
  reads the scope, so results, cache keys and the log carry the new key.
  deliverability and senders grade p=none pass (INBOX_SCOPES, Doc 104).
- Server-side scope filtering skips unneeded checks
- Staged DMARC path (#286): staged_path.py picks the next stage from rules, and the
  change set is a stepper. /api/step-check (step_check.py) rereads one record on a
  resolver with no cache and keeps nothing, not even a log line. An enforcing step
  is held after every SPF and DKIM step (plan_records.build_change_set). No language
  model, nothing to a third party, and the stepper keeps its state in the page only,
  so the privacy page stays as it is.
- Cache key format: "domain:selector:scope" (5 min TTL; 30 s, server.CACHE_SHORT_TTL,
  when an essential card is Not checked). `fresh=1` on /api/audit and the stream
  asks for a new run and is honoured once the cached result is 30 s old; the page
  sends it when the same domain and scope are run again. A CT retry that answers
  drops the domain's cached audits whose CT card was Not checked.
- Rate limits are per IP: audits, PDF and /api/ct share 10 a minute; /api/step-check
  has its own 30 a minute; usage notes are per hour. Once a minute `_sweep_ip_tables` deletes, from
  all three tables, every request time that has left its window and every
  address with none left (the privacy page states the timing).
- Audit log: audit.log (JSON-lines, GDPR-safe). Fields: ts, domain, scope,
  duration_s, checks, ua, bot, source, status, vid, plus error when status is
  not "ok", ref when a Referer was sent, and aprf (none, published, ignored,
  unavailable) when the APRF check ran (complete, email_security,
  deliverability and senders scopes, audit_engine.APRF_SCOPES). It is
  the one per card status the log records, kept for an adoption count. Fields
  are added, never renamed or
  removed, so older entries carry fewer of them.
  - Every audit request writes a line (2026-11-03, the privacy page says the
    same). source is "web", "sse" or "pdf". A preflight refusal is status
    "refused" with error domain_not_found, dns_broken or timeout, checks 0.
    A cache hit, or a request that joins an identical audit in flight, writes
    a line with cached: true and no aprf (the field is absent otherwise), so
    "audits run" is the lines without cached; a reader that counts volume,
    durations or repeat domains has to skip cached and refused lines to keep
    the meaning those counts had before.
  - Busy (503) and rate limited (429) refusals write a line with status
    "refused", error server_busy or rate_limited, checks 0, but at most one
    per address and kind a minute (server._should_log_refusal; the address
    is held in memory only, swept with the rate tables). The domain is
    logged only if it validates, else "". Invalid domain, selector or scope
    (400) and a request that joined an audit whose leader was refused as
    busy write no line. The privacy page says the same; nginx's access log
    still has every status code.
  - `ua` is coarse labels only, "<browser family> / <OS family>", never a raw
    user-agent string and never a version number. Browser families: Chrome,
    Firefox, Safari, Edge, other, bot/tool, unknown. OS families: Windows,
    macOS, Linux, iOS, Android, other, unknown.
  - `bot` is a boolean derived in `ua_classify.is_bot()` from the full user
    agent (it matches "bot" as a token, so a CUBOT phone is a person, and
    names Lighthouse, Google-InspectionTool and Pingdom as tools), and it
    has to be computed before `ua_summary()` reduces the string.
    The labels do not carry enough to tell a crawler from a person, so any
    reader that tries to re-derive bot status from `ua` gets nothing. Read the
    `bot` field.
  - Visit notes (source "tool", visit true): the two sister tools send one
    per page load, and since 2026-12-14 so does every page of this site
    (tool "dns-audit", from static/theme.js), with `page` from the closed set
    server._visit_pages() and `ref`, the host that linked the visitor here. An
    audit line's own `ref` is always dns-audit.com, so the visit note is the
    only place an outside referrer shows; join it to audits on `vid`.
  - `tools/rewrite_audit_log_ua.py` applies the same transformation to stored
    history (audit.log and audit.log.N). It backs up originals, leaves entries that
    already have a bot flag alone, and prints before and after line counts.

## Single worker by design
Exactly one uvicorn process: no `--workers` flag, no `WEB_CONCURRENCY`. The
cache, rate limiter, concurrency budget, in-flight map and health memo are
per-process globals in `server.py`, so a second worker silently doubles every
limit. Why, and what scaling out would take: docs/decisions/2026-09-04-single-worker.md.
`_warn_if_multiple_workers()` logs an error at import if it finds more than one.

Related: uvicorn runs WITH proxy headers, trusting only 127.0.0.1 (its
default, named explicitly in the unit file). This file used to say the
opposite; it was wrong from the start. uvicorn takes the rightmost
X-Forwarded-For address that nginx appended, so a client cannot spoof its
way past the rate limiter, and the flag keeps Starlette's trailing-slash
redirects on https. Read the docstring on `_get_client_ip` before touching
it; tests/test_proxy_headers_trust.py pins the behavior.

## Deploy
DROPLET_HOST and DEPLOY_USER are placeholders. The real values live in
deploy.local.md at the repo root, a local file that .gitignore keeps out of
the repo; substitute them before running anything below.
deploy/dns-auditor.service is a template for the same reason.

Merging to main deploys once the Tests workflow passes on main (since
2026-12-29; from 2026-10-25 it deployed on the push, without waiting).
So a merge is live about 16 minutes later, not at once, and a commit that
fails tests or the security job on main is not deployed at all: fix main,
and the fix deploys. To deploy main without waiting, run the Deploy
workflow by hand: `gh workflow run deploy.yml`.
.github/workflows/deploy.yml SSHes to
the droplet with a forced-command key (repo secrets DEPLOY_SSH_KEY,
DEPLOY_HOST, DEPLOY_USER, DEPLOY_KNOWN_HOSTS) that can only run
~/deploy-dns-audit.sh there: fast-forward to origin/main, pip install,
restart, wait for /api/health. The script always takes the tip of main, so
the job deploys only when the tested commit is still the tip; otherwise it
stops and the newer commit's Tests run deploys. The job then checks the
live /api/health version equals the tested commit. A cloud session ships by
merging a PR that passed CI. By hand, the same thing is:

git push && ssh DEPLOY_USER@DROPLET_HOST "cd dns-security-auditor && git pull && ~/.venv/bin/pip install -r requirements.txt && sudo systemctl restart dns-auditor"
The droplet directory keeps the old name on purpose: the repo became dns-audit in Doc 54, the checkout on the server did not move.

The pip install step matters: the server's venv is not kept in sync with
requirements.txt automatically, so a new or bumped dependency (e.g.
cryptography, added for DNSSEC/RSA key generation) installs fine in a
fresh CI venv but crash-loops the live service if this step is skipped.

Python versions: the droplet runs Python 3.12.3, system and ~/.venv alike
(read again 2026-10-22). pyproject.toml's floor is 3.12 because sendermap
requires it, and CI runs every job on 3.12. Read the droplet's version again
after an OS upgrade and update this paragraph; below 3.12 the pip install
step fails on sendermap.

Confirm the restart took: `curl -s https://dns-audit.com/api/health` reports
`version`, the short commit SHA of the running process. The cache-busting
`?v=` strings cannot answer this. They are rewritten only when a file under
`static/` changes, so a commit that touches only Python leaves every asset URL
on the previous build and a skipped restart is indistinguishable from a
successful one from outside.

## Origin firewall
The droplet accepts ports 80 and 443 only from Cloudflare's published
ranges, so nobody can reach the origin around Cloudflare's rate limiting,
WAF and email obfuscation. Port 22 is not part of this and its rules stay
as they are. The rules were added with these two commands; rerun them when
Cloudflare changes its ranges:

```bash
ssh DEPLOY_USER@DROPLET_HOST 'for r in $(curl -s https://www.cloudflare.com/ips-v4) $(curl -s https://www.cloudflare.com/ips-v6); do sudo ufw prepend allow proto tcp from "$r" to any port 80,443 comment cloudflare; done'
ssh DEPLOY_USER@DROPLET_HOST 'sudo ufw deny proto tcp from any to any port 80,443'
```

Check `sudo ufw status` lists the cloudflare rules before running the
second command: if the curl in the first one failed, the deny would take the
site down. `prepend` keeps every allow above the deny, so a range added on a
refresh still matches, and ufw skips rules that already exist. A range
Cloudflare drops has to be removed by hand (`sudo ufw status numbered`, then
`sudo ufw delete N`). Verify from outside afterwards: `curl -s -o /dev/null
-w '%{http_code}' https://dns-audit.com/api/health` prints 200, and the same
request with `--resolve dns-audit.com:443:DROPLET_HOST` times out.

## Cache-busting
After any change to `static/style.css`, `static/app.js`, `static/articles.js` or `static/theme.js`, run this command before committing. The version is the first ten hex characters of the SHA-256 of the four assets in that order, so it changes only when an asset does and survives squash and rebase merges (a commit SHA did not). It rewrites both CSS and JS references across every static HTML page:

```bash
NEW=$(cat static/style.css static/app.js static/theme.js static/articles.js | sha256sum | cut -c1-10) && for f in static/*.html static/articles/*.html; do
  sed -i -E "s|(style\.css\|app\.js\|articles\.js\|theme\.js)\?v=[a-zA-Z0-9]+|\1?v=$NEW|g" "$f"
done && git rm -q --cached --ignore-unmatch 'deploy/asset-version/*' && rm -f deploy/asset-version/* && touch deploy/asset-version/$NEW && git add deploy/asset-version
```

The last step keeps one empty file in `deploy/asset-version/` named after
the version. nginx gives the year long immutable cache only to a `?v=` that
names that file, so a page still holding an older version gets the one hour
policy (deploy/nginx.conf, `$asset_v`). tests/test_asset_version_is_current.py
fails if the file is missing, stale or not alone.

The glob must include `static/articles/`. `static/*.html` does not match
nested paths, so an earlier version of this loop updated only the four
top-level pages and left the four article pages pinned to an older build.
`articles.js` is in the pattern for the same reason: it is a real asset that
needs busting and only `static/articles/index.html` references it.

The older pattern `grep -oP 'v=\K[a-f0-9]+'` is broken: it only matches hex characters, so version strings containing non-hex letters (e.g. `ds17`, `sec9`) produce a partial or empty match and sed silently no-ops. Do not use the old pattern.

## Site chrome
The header and footer on every static page are the canonical
copy for all three apps; docs/site-chrome.html holds the
block and the allowed per-app differences. After changing
either, run python3 tools/check_chrome.py against the live
sites once everything is deployed.

## Testing
Dependencies are declared in pyproject.toml only: runtime under [project] dependencies, test-only under [project.optional-dependencies] dev, never in a workflow file. Then run `python3 tools/gen_requirements.py`; the requirements files are generated and tests/test_requirements_generated.py fails if they drift.

python3 -m pytest tests/ -v
python3 -c "import ast; ast.parse(open('server.py').read()); print('OK')"
curl -s https://dns-audit.com/api/health | python3 -m json.tool
