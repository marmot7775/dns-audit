# Changelog

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
dns-audit has no numbered releases: main deploys to dns-audit.com after each
merge. So entries are dated, and grouped by the review doc that drove them;
the docs themselves are in [docs/history](docs/history/README.md). Docs 16,
17 and 24 predate saving docs to the repo. Seeded from the git log since
1 September 2026, the start of the accuracy work.

## [Unreleased]

### Changed
- CI no longer measures coverage or uploads it to Codecov. Nothing acted on the
  report. pytest-cov stays for local runs.
- Deploy now waits for the Tests workflow to pass on main, where it used to
  run on the push. A commit that fails tests on main is no longer deployed;
  `gh workflow run deploy.yml` deploys main without waiting.
- Sendermap 0.1.21 (from 0.1.19): 34 subprocessor-name proofs re-proved on
  real subprocessor lists; 0.1.20 added `--since` to the command line only.
- Busy (503) and rate limited (429) refusals now write an audit line,
  status "refused" with error server_busy or rate_limited, at most one per
  address and kind a minute, so a flood writes one line a minute rather than
  one per request. The privacy page says so.

### Fixed
- Sendermap 0.1.19: a subdomain with no DMARC record of its own is credited
  with the report addresses of the record receivers would apply (RFC 9989
  tree walk); `v=dmarc1`, `v=stsv1` and DKIM records with the wrong `v=` are
  no longer read as records; a null MX beside other MX hosts warns; report
  destinations that share only a public suffix are not authorized; vendor
  catalog fixes for GoDaddy, Amazon WorkMail, IONOS and SendGrid.
- The Cert Spotter fallback now reads later pages until Cert Spotter sends
  an empty one, the only end of list its docs name. It used to wait for a
  Link header Cert Spotter does not document, so it stopped after the first
  page and presented the oldest certificates as the whole inventory. When
  the page cap or time budget runs out first, the card says the list was
  cut short and makes no expiry claim.

### Changed
- `run_full_audit` in audit_engine.py is split into named steps (report
  authorization, the named DKIM selector lookup, the sender map run, the
  DMARC alignment cross-check, SPF vendor notes, defensive domain waivers,
  change tracking). It went from 1,343 lines to under 600. Results are the
  same: the old and new engine were run side by side on recorded lookups
  for ten domains and their output matched on every run. The steps have
  their own tests in tests/test_audit_orchestration_steps.py. One saving:
  the BIMI check's DMARC inputs are read only when BIMI is in scope.
- `_raw_check_dmarc` is split the same way: 924 lines become a 66 line
  function that calls one step per concern (record format, tag parsing,
  policy tags and their recovery, report addresses, option tags, policy
  gaps). Findings and their order are the same: old and new matched on
  90,000 generated records.
- A result with nothing required to fix opens its list of checks, so a
  domain that passes shows what it passed. The list still starts closed
  when the plan has a fix in it.
- The sender map starts when the DKIM check has its answer, beside the other
  checks, and no longer after the slowest of them. A full audit used to wait
  for the certificate log read and then add the map's seconds on top; two
  test domains went from 9.1 to 7.0 and from 7.7 to 6.1 seconds. A zone that
  dropped the DKIM sweep's probes still gets no map.
- A name that is a CNAME to a target that does not exist is refused with a
  message that says so, in place of "does not exist, verify the spelling".

### Fixed
- Share menu: Escape closes it from the moment it shows (2026-12-14). The
  listener waited on a timer, so a key pressed before the timer ran left the
  menu open. That made the menu's test fail in CI three runs out of four on
  2026-12-14.
- Eight wrong verdicts found by testing live domains on 2026-11-28:
  - Subdomain probe: a name counts as existing only when it answers with
    records. Zones with compact denial (RFC 9824, Cloudflare's DNSSEC
    default) showed all 20 probed names as discovered. A wildcard is named
    in the summary instead of counted as discoveries.
  - BIMI: a declination record (`l=` and `a=` empty) reads as Declined, not
    as configured, and no longer counts toward coverage.
  - Protocol coverage skips checks that do not apply.
  - Provider scorecard: a published but weak MTA-STS, TLS-RPT, DANE or BIMI
    record shows as partial or broken, not as missing.
  - SPF card: no include for a vendor seen only at subdomains (wordpress.org
    and Google Workspace at events.wordpress.org). A vendor seen only by a
    DKIM key gets a conditional note, since the key does not show the
    envelope sender (python.org and Mailjet).
  - Change set: adding rua is its own step at the published policy, ahead
    of any move to enforcement, and np or sp is never set weaker than p.
    Stage 3 asks for rua first when the record has none.
  - SPF: one threshold for overly broad ranges, ip4 /16 and ip6 /32, shared
    by the card and the misconfiguration list. ip6 /47 and /48 are no longer
    called very broad.
  - Record builder and migration path use the marked placeholder report
    address instead of inventing dmarc-reports@ the domain, and the builder
    lists fo= when it drops it.

### Added
- Each page of the site sends one visit note when it opens: the page, from
  the closed set of pages the site serves, and the host that linked the
  visitor here. Until now a reader who ran no audit left no line, and an
  outside referrer was never recorded, because an audit request's Referer is
  always this site. The privacy page lists the note and the changed timing
  for addresses held in memory.
- SEO site audit fixes ([doc](docs/history/seo-site-audit.md)): the home page
  shows the four questions its FAQPage markup describes, every article ends
  with links to the other six, and `/llms.txt` lists the three tools.
  `robots.txt` disallows `/cdn-cgi/`, www redirects to the apex in nginx, and
  the SPF article's title tag is 63 characters.
- Staged DMARC path (#286): the plan shows only the next DMARC stage, with the
  condition for moving on in plain words, the record in the change set, vendor
  rows from Sendermap's catalog, and a plain statement that the site never sees
  DMARC reports. The change set is a stepper with a per-record check
  (`/api/step-check`) that does its own fresh lookup, not the five minute
  cache. A step that makes the policy enforce never comes before the SPF and
  DKIM steps. No language model, nothing sent to a third party, privacy page
  unchanged.
- Audit log (#295): every audit request writes a line. A PDF run is
  `source: "pdf"`, a domain refused before the checks is `status: "refused"`
  with the preflight code, and a cached repeat or a request that joins an
  audit in flight carries `cached: true` (no aprf). The privacy page and
  CLAUDE.md say so.
- ARCHITECTURE.md: the pipeline, the module map, and the rules the code keeps.
- docs/decisions: eight dated decision records.
- CONTRIBUTING.md.
- CI workflow `lint.yml`: `ruff check` as a gate, mypy in report-only mode.
- `tools/gen_requirements.py` and a test that the requirements files match
  pyproject.toml.
- Sendermap, step 1 of 2 (shadow run, nothing a visitor sees):
  `sendermap==0.1.2` as a dependency; `sendermap_adapter.py`, whose
  AuditResolver answers Sendermap from the audit's cached resolver and whose
  map_senders runs a DNS-only map within a budget; and
  `tools/compare_senders.py` with its 20-domain list, which holds the map
  against the fingerprinter. Nothing in the audit calls it yet.
- Sendermap, step 2 of 2: the vendor panel is built by Sendermap. Each
  sender is shown with the record that names it and the records its
  documented setup still needs, each with what was asked. The DKIM card
  names a key's provider from the map, then from Sendermap's catalog. The
  API carries the map whole as `sendermap` (the sendermap/1 contract), and
  `vendors_status` says whether the panel was assessed. A map that does not
  finish inside its 8 s budget leaves the panel "Not checked", with no
  services listed and no missing records claimed.

### Changed
- Dependencies brought up to date (2026-12-02): fastapi 0.165.0 (was
  0.141.1), uvicorn 0.55.0 (was 0.40.0), starlette 1.10 (was 1.3),
  tldextract 5.4.0, python-dateutil 4.0.0, sentry-sdk 2.77.0 (was 2.71.0).
  sentry-sdk stays on 2.x: 3.0 removes `sentry_sdk.scrubber`, which the
  privacy filter in server.py is built on, so that move needs its own
  change with tests/test_sentry_privacy.py reworked.
- sendermap 0.1.18 (was 0.1.16, 2026-12-14). Who sends as you no longer
  waits on Team Cymru's network lookups before it checks sending subdomains.
  Those lookups were the slowest part of a map (a first answer often took 2
  to 5 seconds or never came, measured from the droplet), so the map with
  subdomains often ran past its 8 second budget and the domain-only map
  stood in. A failed network lookup is asked once more, and the answers are
  kept for a day across audits. The map's own DKIM sweep now stops when a
  zone drops queries. 0.1.18 also refuses a public suffix such as co.uk as
  not a domain, and brings the publicsuffixlist package with it.
- The two sender maps an audit runs at once (with and without subdomains)
  share one set of lookups. Before, every question both asked at the domain
  itself went to the resolver twice, apart from DKIM selectors, which the
  probe memo already shared.
- sendermap 0.1.16 (was 0.1.15, 2026-12-14). Who sends as you checks SPF
  the way a receiver would before saying a mailbox provider in MX is missing
  from it, so a record that lists the provider's ranges directly no longer
  raises a false risk. A missing key at Google Workspace's default selector
  is a warning, not "does not sign it", when other selectors exist, since an
  admin can choose another selector name.
- sendermap 0.1.15 (was 0.1.13). Who sends as you knows seven more
  services (SendCloud, Alibaba Cloud Direct Mail, Alibaba Mail, KnowBe4, Adobe
  Journey Optimizer, Vero and GreenArrow) and 23 more patterns, among them
  DKIM selector names for Amazon SES, Customer.io, Mailchimp, Postmark,
  SendGrid and Zendesk. It needs dnspython 2.9.2 or later, which fixes
  excessive memory and CPU use on a hostile DNS answer. The allbirds.com
  recording in tests/fixtures/sendermap gained the 31 answers the new release
  asks for, filled live on 2026-12-02.
- sendermap 0.1.13 (was 0.1.11). Who sends as you shows its new risks under
  Across the domain: a bare `all`, or an SPF term matching every IPv4 or IPv6
  address, authorizes every server. A report address outside the domain is
  credited only when its domain authorizes the reports (RFC 9990 section 4);
  without that the map warns and the vendor panel, on the page and in the PDF,
  no longer lists that report service. Names are encoded with IDNA 2008. The
  audit does not pass stop_early, so dkim_skipped and the dkim_stopped gap stay
  empty.
- What to do, "Value:" lines: a long vendor host wraps at phone width instead
  of running past its box and being cut off.
- The shared TLS adapter refuses verify=False, a custom CA bundle or a client
  cert. urllib3 would have applied any of them to the process-wide SSLContext,
  so one such fetch changed verification for every later one (CodeRabbit on
  #251). No caller passes them today.
- The sender map's losing run is cancelled and drained before its event loop
  closes. It was closed one step after the cancel, so asyncio logged "Task was
  destroyed but it is pending!" on nearly every audit, 17 Sentry issues.
- The asset ?v= is a hash of style.css, app.js, theme.js and articles.js, not a
  commit SHA. Squash merges rewrote the commit the pages named and turned main
  red twice; CI no longer needs full git history for it.
- Results page and PDF: an APRF record that is not published is one collapsed line under Draft standards instead of a full card. The PDF prints the line alone. The 90 day review check for the APRF note warns instead of failing the test run.
- Results page and PDF, fixes first (2026-10-28). The headline counts are the
  What to do counts, and each one jumps to its first row. The first row opens
  with its fix showing, and every row says Show fix or Hide fix. The check
  cards, tiles and Draft standards sit behind one closed "Show all 12 checks"
  toggle under What to do. The sender requirements are a one-line summary
  below the plan. The PDF runs verdict and counts, every fix written out,
  sender requirements, then checks; "Do these first" and the page-one check
  list no longer repeat what follows them.
- The DANE card on a Microsoft 365 legacy MX says "Exchange Online can
  publish it for you" instead of repeating its pill in a sentence the
  results row cut off.
- A domain that does not exist shows "Domain not found" in the body text
  colour with the cursor back in the domain field, instead of a red "Audit
  Failed" with a Try Again button that reran the same name.
- The home page's domain input spans the card like the title and scope
  buttons above it (it stopped at 600px), and the DKIM selector link sits
  under its left edge.
- PDF page 1 ends with every check on one line (plain name, status,
  verdict) instead of blank space. With three long items under "Do these
  first" it drops to a two-column name and status list; the plan always
  starts on page 2.
- Python 3.12 is the floor (`requires-python = ">=3.12"`), because
  sendermap requires it. The 3.11 CI jobs in `tests.yml` and `lint.yml` now
  run on 3.12, and ruff targets py312. Production already runs 3.12.3.
- pyproject.toml is the one place the Python floor and dependencies are
  declared; requirements.txt and requirements-dev.txt are generated from it.
- ruff's rule set is named in pyproject.toml (E4, E7, E9, F) so a ruff upgrade
  cannot widen it.
- README leads with a real audit result and states the floor by reference.

### Fixed
- The SPF lookup counter stops after 100 DNS queries. It had no bound on the
  size of the walk, so three levels of 30 includes each sent 27,931 queries
  from one audit, and the thread kept going after the audit's timeout. Past
  the budget the total is a floor, worded "at least", and still over 10.
- An SPF mx mechanism whose target has more than 10 MX hosts is a PermError
  (RFC 7208 section 4.6.4). It was graded pass.
- An SPF mechanism whose macro uses "=" as a delimiter, such as
  exists:%{l=}.example.com, is read as a mechanism. The syntax check took any
  term with "=" for a modifier and reported an unknown one.
- An MX host with no address is a void lookup. An mx mechanism makes a
  receiver resolve every MX host (RFC 7208 section 5.4), and each empty answer
  counts toward the limit of two (section 4.6.4). Only the MX query was
  checked, so three dead MX hosts passed. The hosts are named in an info note.
- A lookup count past the walk's query budget reads as a floor everywhere:
  "at least N" on the card, trace and lookup budget bar, "N+/10" in the plan
  and the PDF.
- Cards skipped painting off screen (`content-visibility: auto`), which held
  every card below the fifth at a 302px placeholder and showed Your domain's
  DNS and Draft standards as blank boxes in a full-page screenshot. Every
  card paints now.
- The PDF button used the DKIM selector in the input box, not the one the
  results were run with (#192, #193).
- Shared links dropped the DKIM selector; they now carry `sel=`, and the
  address bar follows the result on screen (#195).
- Dotted DKIM selectors such as `march2005.reykjavik` were refused with a
  400 that misquoted RFC 6376 section 3.1, which allows them (#195).
- After an audit the results scrolled under the sticky header; on short
  pages the footer stopped part way down the window (#196).
- PDF: the About page's brand title drew near-black on navy; check status
  labels wrapped; long tables lost their header row on the next page;
  "Optional extras" could end a page alone (#197).
- Result card titles were h3, the same level as the area headings above
  them, so moving by headings showed one flat list. Cards are now h4,
  their Details 5, the sections and panels inside 6.

- Nightly issues 268 to 280 (2026-11-02). SPF vendor coverage counts only
  `+` includes reached before `all`. An MX only vendor gets a conditional
  "if it also sends your mail" note, not an add-this-include recommendation.
  The SPF plan head says a valid DKIM signature aligned with the From domain
  can still let DMARC pass. Lookup failures read "did not get a usable DNS
  answer". The Certificate Transparency card no longer calls a crt.sh timeout
  plus a Cert Spotter error a double timeout, and the Cert Spotter fallback
  follows up to three pages and says how many certificates it checked. The
  PDF appendix prints the complete DKIM record. Each audit resolver budgets
  its lifetime across the nameservers, and one resolver is shared per
  configuration instead of one per query. The DKIM selector probes share
  their definitive answers for 20 seconds (361 to 132 selector queries on the
  test zone). Test only: a timed out sender map stays inside the thread
  ceiling.

### Removed
- The vendor fingerprinter (`advanced_fingerprinting.py`), its pattern table
  (`vendor_patterns.py`), the audit's vendor CNAME wave, `_vendor_missing_records`,
  the SPF include tables in audit_engine and `tools/compare_senders.py`, with
  their tests: Sendermap replaces all of them. The panel no longer drops a
  service under a confidence floor; every service shows with its tier.
- Dead code found by vulture and ruff: `AdvancedFingerprinter._matches_suffix`,
  `config.API_BASE_URL`, four unused PDF colours, and unused locals in
  audit_engine, dmarc_tree_walk, mx_check, pdf_report and result_transformer.

### Type checking
- mypy 2.4.0 reports **0 errors** (`mypy`, config in pyproject.toml), down
  from 131 in 3 files and 438 in 15 before that. The CI step is still report
  only; whether it becomes blocking is a separate decision. The second pass
  covered audit_engine.py (84), spf_recursive.py (19) and
  result_transformer.py (28) with annotations on dict literals and
  variables mypy inferred too narrowly, and explicit None checks that cannot
  change a result. None of the fixes changes behaviour.

## 2026-10: changes outside a numbered doc

- 2026-10-09: APRF article: the working group draft is out ([#191](https://github.com/marmot7775/dns-audit/pull/191))
- 2026-10-09: Hosted SPF check reads only terms that authorize ([#190](https://github.com/marmot7775/dns-audit/pull/190))
- 2026-10-09: Klaviyo owns its kl/kl2 keys; no include advice for hosted or macro SPF ([#189](https://github.com/marmot7775/dns-audit/pull/189))
- 2026-10-09: Vendor plan step 8: missing records per sender; dead sticky bar removed; SPF suggestion fix ([#188](https://github.com/marmot7775/dns-audit/pull/188))
- 2026-10-09: Article lede at body size; APRF article structured for scanning ([#187](https://github.com/marmot7775/dns-audit/pull/187))
- 2026-10-09: PDF: split long record blocks across pages (github.com PDF was 500) ([#186](https://github.com/marmot7775/dns-audit/pull/186))
- 2026-10-09: Headline: fall back to the verdict for older results ([#183](https://github.com/marmot7775/dns-audit/pull/183))
- 2026-10-09: Remove the live validity mark on the domain input ([#179](https://github.com/marmot7775/dns-audit/pull/179))
- 2026-10-09: APRF article: you may see placement data now ([#178](https://github.com/marmot7775/dns-audit/pull/178))
- 2026-10-09: APRF article: accuracy fixes against draft-01, same-month byline ([#177](https://github.com/marmot7775/dns-audit/pull/177))
- 2026-10-09: APRF: pin discovery of the bare record beside live selectors ([#175](https://github.com/marmot7775/dns-audit/pull/175))
- 2026-10-09: APRF article gets its own link preview card ([#174](https://github.com/marmot7775/dns-audit/pull/174))
- 2026-10-09: Preview image URL carries a version (Cloudflare cached a 404) ([#173](https://github.com/marmot7775/dns-audit/pull/173))
- 2026-10-09: Link previews, structured data and crawler access agree ([#171](https://github.com/marmot7775/dns-audit/pull/171))
- 2026-10-09: APRF card: advice matches the article, links to it, field-test fixes ([#172](https://github.com/marmot7775/dns-audit/pull/172))
- 2026-10-08: Vendor panel reads return path, tracking and autodiscover CNAMEs ([#167](https://github.com/marmot7775/dns-audit/pull/167))
- 2026-10-08: APRF article descriptions drop the adoption news line ([#168](https://github.com/marmot7775/dns-audit/pull/168))
- 2026-10-08: Vendor tables catch up with the sender discovery vendors.json ([#163](https://github.com/marmot7775/dns-audit/pull/163))
- 2026-10-08: Vendor panel says the evidence in words: in use, configured, likely, account only ([#165](https://github.com/marmot7775/dns-audit/pull/165))
- 2026-10-08: CI: pin the runner to ubuntu-24.04 ([#164](https://github.com/marmot7775/dns-audit/pull/164))
- 2026-10-08: Plan card link is a 44px touch target on phones ([#162](https://github.com/marmot7775/dns-audit/pull/162))
- 2026-10-08: Vendor panel reads every report address, nested SPF and CNAME hops ([#159](https://github.com/marmot7775/dns-audit/pull/159))
- 2026-10-08: APRF note: a working group draft, not yet a standard ([#161](https://github.com/marmot7775/dns-audit/pull/161))
- 2026-10-08: Cache-bust assets to 5d0f3c2 (main fails the asset version test) ([#160](https://github.com/marmot7775/dns-audit/pull/160))
- 2026-10-08: New article: APRF is now an IETF working group draft ([#158](https://github.com/marmot7775/dns-audit/pull/158))
- 2026-10-08: Vendor panel names every source; reporting services are not senders ([#157](https://github.com/marmot7775/dns-audit/pull/157))
- 2026-10-08: One naming rule for DKIM keys in the card, table and panel ([#156](https://github.com/marmot7775/dns-audit/pull/156))
- 2026-10-08: SPF suggestion includes only vendors that need one ([#155](https://github.com/marmot7775/dns-audit/pull/155))
- 2026-10-08: APRF check, informational only ([#153](https://github.com/marmot7775/dns-audit/pull/153))
- 2026-10-08: Byline on every article, linked to About ([#152](https://github.com/marmot7775/dns-audit/pull/152))
- 2026-10-08: Postmaster Tools article: one verdict wording ([#151](https://github.com/marmot7775/dns-audit/pull/151))
- 2026-10-07: New article: Gmail Postmaster Tools without the reputation ratings ([#150](https://github.com/marmot7775/dns-audit/pull/150))
- 2026-10-07: Keep email addresses out of Cloudflare's email obfuscation ([#148](https://github.com/marmot7775/dns-audit/pull/148))
- 2026-10-07: DKIM and vendor batch: dangling CNAMEs, verification TXT, key settings ([#147](https://github.com/marmot7775/dns-audit/pull/147))
- 2026-10-07: Vendor panel: one shared table, and DKIM keys count as evidence ([#146](https://github.com/marmot7775/dns-audit/pull/146))
- 2026-10-07: Resilience SPF row: v=spf1 -all authorizes no server ([#145](https://github.com/marmot7775/dns-audit/pull/145))
- 2026-10-07: DKIM card names the email service behind each ESP key ([#144](https://github.com/marmot7775/dns-audit/pull/144))
- 2026-10-01: On a plan tie, DMARC leads SPF leads DKIM ([#142](https://github.com/marmot7775/dns-audit/pull/142))
- 2026-10-01: Pct=0 ranks with p=none and says none ([#141](https://github.com/marmot7775/dns-audit/pull/141))
- 2026-10-01: Regression hunt 2 fixes ([#140](https://github.com/marmot7775/dns-audit/pull/140))
- 2026-10-01: Say DKIM for your own domain in the SPF plan head ([#137](https://github.com/marmot7775/dns-audit/pull/137))
- 2026-10-01: Make the results page agree with itself on six real-domain shapes ([#130](https://github.com/marmot7775/dns-audit/pull/130))
- 2026-10-01: A BIMI logo host that does not resolve says so ([#129](https://github.com/marmot7775/dns-audit/pull/129))
- 2026-10-01: Fix MTA-STS unresolvable host, cross-provider SOA serials, CNAME null records, non-delegated NS, Outlook.com label ([#127](https://github.com/marmot7775/dns-audit/pull/127))
- 2026-10-01: Fix the DMARC plan for duplicate records, unauthorized rua and partial pct ([#128](https://github.com/marmot7775/dns-audit/pull/128))
- 2026-10-01: Keep SPF suggestions within 10 lookups; rank SPF PermError critical ([#126](https://github.com/marmot7775/dns-audit/pull/126))
- 2026-10-01: Say what uvicorn's proxy headers actually do, and pin them ([#124](https://github.com/marmot7775/dns-audit/pull/124))
- 2026-10-01: Privacy page: Cloudflare error reports from browsers ([#120](https://github.com/marmot7775/dns-audit/pull/120))

## 2026-10-28: Google's dated DKIM keys are Sendermap's

- The vendor panel maps sending subdomains (em., mail., send. and the
  like), not just the domain itself: disneyplus.com shows 8 services, not
  4, among them Amazon SES, Cheetah Digital and Marketing Cloud on its
  subdomains. A domain-only map runs beside it and stands in when the
  subdomain map runs past SENDER_MAP_BUDGET, so no panel comes back
  emptier than before. Large domains' audits take up to about 6 s longer.
- Who sends as you: risks and warnings that no service's records explain,
  such as an SPF include of a name with no SPF record, show above the map
  under Across the domain. Before, no node carried them, so they were
  never shown.
- Who sends as you: risks read in red, in Across the domain and in a
  service's own Risks list.
- sendermap 0.1.11: the map's JSON now flags an SPF include or redirect
  whose target publishes no SPF record, or several, as a risk.
- sendermap 0.1.10: the vendor panel names Cheetah Digital by its
  cheetahmail.com NS delegation; Amazon SES no longer claims MX hosts
  under mail-manager-smtp.us-east-1.on.aws, whose proof drifted.
- sendermap 0.1.9 (was 0.1.2). Its catalog credits 20161025, 20210112,
  20221208 and 20230601 to Google Workspace as backed only names, so
  google.com's keys show their provider again. Doc 105 had dropped it.
- The DKIM probe asks and credits the names a matched vendor backs
  (Catalog.backs), as Sendermap's engine does, not only that rule's own
  names. The four Google names left LOCAL_SELECTORS.
- The build SHA is read in a git worktree too (#237).

## 2026-10-27: Doc 105. The DKIM sweep is Sendermap's dictionary

- The audit's DKIM probe sends Sendermap's selector sweep (106 names) plus
  `LOCAL_SELECTORS` (15 names this probe found in production that the
  catalog does not carry yet), with the vendors the domain's MX or SPF
  points at first, by the catalog's hints. The 40-name cap and the separate
  ESP wave are gone; the whole sweep is the priority wave, still in chunks
  of `DKIM_WAVE_CHUNK`. The generic fallback is unchanged.
- `comprehensive_selectors.py` is now `generic_selectors.py`: the generic
  fallback and `LOCAL_SELECTORS`. The 1,130-name master list, the ESP list
  and the SPF vendor map with selectors are deleted, as are
  `detect_vendors_from_spf`, `detect_vendors_from_mx` and
  `MX_VENDOR_PATTERNS` in `spf_intelligence.py`. `SPF_VENDOR_MAP` keeps
  vendor and category for the SPF card, without selectors.
- A found key's vendor tag comes from the catalog rules the domain's MX or
  SPF matched. The raw result no longer carries `vendors_detected`.

## 2026-10-28: Records to change

- After What to do, an open "Records to change" block lists every record the
  plan asks for, in the plan's order: step, add / replace / delete, type,
  full host name, the exact value with a copy button, and for a replace the
  value it replaces. "Copy all records" copies the list. The DNS host's click
  path sits directly above it, and a link under it runs the audit again so
  the "Since" panel shows what changed. The PDF has the same table, values in
  monospace, wrapping inside their column.
- Plan rows for SPF, DKIM, MTA-STS, TLS-RPT and BIMI carry records, as the
  DMARC rows did: +all and ?all to ~all, merged duplicate SPF records (not
  when they would pass 10 lookups or use redirect=), DKIM tag fixes, a new
  MTA-STS policy file and TXT, a TLS-RPT record, a dangling DKIM CNAME to
  delete. A DKIM key, a sender's include, a certificate URL or the move to
  enforcement comes from the provider or the owner, and the row says so.
- A report address nobody confirmed is no longer made up: the block shows
  REPLACE-WITH-YOUR-ADDRESS, flagged on the row and in the count. An address
  the domain already publishes is kept. API: `security_roadmap.change_set`
  (`entries`, `placeholders`) and each row's `records`, with `current` and
  `placeholder`. Replaces #221.

## 2026-10-25: The certificate card asks again

- The home page offers three example domains under the box (github.com,
  shopify.com, disney.com); one click runs the audit.
- The offer of help ("If you'd like help with these changes") sits right
  under the plan instead of at the end of the page.

- When crt.sh and Cert Spotter both stay silent, the results no longer
  wait: the Certificate Transparency card shows Not checked, the page asks
  again by itself 15 seconds later through the new `/api/ct` endpoint, and
  swaps the card and the counters in place. If that fails too, the card
  says so and offers Try again. The endpoint skips the 15-minute timeout
  memory, which would only replay the failure, and is rate limited with
  `/api/audit`.

## 2026-10-25: Since your last check

- Run the same domain again and the results open with what changed since
  your last audit in this browser: plan items fixed and new, and checks
  that got better or worse. Kept in local storage only (`auditHistory`,
  ten domains, two audits each), never sent to the server; the Clear
  button removes it with the recent list. Privacy page updated.

## 2026-10-25: Shorter reports, Cert Spotter, fewer buttons

- PDF Report downloads the report a client reads: the short answer, the
  plan, the checks and About this report, without the technical appendix.
  Full report adds the appendix. Inbox readiness PDFs went from 17 to 20
  pages to 6 or 7. The endpoint takes `appendix=0`; without it the PDF is
  the full report, as before.
- In the PDF's Checks section a check no longer jumps whole to the next page
  when it does not fit, which left half pages blank, and DKIM keys show
  their first 24 characters (the appendix key table has the rest).
- Certificate Transparency asks Cert Spotter when crt.sh does not answer,
  and the card names which one did. Only when both fail is it Not checked.
  The card no longer claims the logs list every certificate: names behind
  a wildcard and certificates from private certificate authorities do not
  appear.
- The Sender Map marks a service amber when one of its own records carries
  a risk (a DKIM alias to a name with no key), and opens on it.
- Removed: the RFC 9989 readiness tile in Technical summary (page and PDF;
  the DMARC card keeps the readiness detail), CSV export, and the JSON
  Export button (/api/audit returns the same JSON).

## 2026-10-25: Four questions instead of five scopes

- Who sends as you draws the Sender Map: the domain in the middle and every
  service Sendermap found around it, each coloured by whether its own setup
  is complete (Set up, Needs setup, Found by name, Account only, Gets your
  reports), with its SPF, DKIM, MX, return path and tracking records as
  badges. A line's style says how sure the map is. Selecting a service shows
  its setup, the risks that cite its own records, and how the map found it.
  It opens on the service that needs attention. Below 640px it is a list.

- Inbox readiness and Full audit open with the Gmail, Yahoo, and Microsoft
  sender requirements under the headline: SPF, DKIM and DMARC graded Met,
  Not met or Not confirmed from their cards, and the five requirements no
  DNS lookup can show (alignment, reverse DNS, TLS, one-click unsubscribe,
  spam rate) listed as such, folded. The PDF carries the same block at the
  top of What to do. The API returns it as `sender_requirements`.

- The home page asks "Will your email reach the inbox?" and offers four
  pills, one per question a sender asks: Inbox readiness (the default),
  Who sends as you (new), Spoofing protection and Full audit. DMARC Check
  and DNS Security have no pill; their keys still work in the API, and a
  link that names them lights the nearest pill.
- The pills stay on the results page, and clicking one runs the same
  domain under that question.
- Who sends as you opens the services found in DNS, under the plan.
- The headline box no longer repeats the first plan rows as "Do these
  first"; the plan right under it is the list.
- Shared links always name their scope. A link with a domain and no scope
  opens as a full audit, as it did before.

## 2026-10-25: Reports that are dropped no longer read as a broken record

- A DMARC record whose rua destination has not authorized the reports (RFC
  9990 section 4) grades amber, not red. Receivers still apply its policy;
  only the reports are dropped. The headline said "receivers ignore it",
  which was false; it now says the record is in force and the reports are
  dropped, and the summary no longer calls the record broken. The card fix
  and the plan row still name the destination that has to authorize them.
- Asset version strings point at a commit in the current history again
  (the 2026-10-24 history rewrite left them on old SHAs and failed CI).

## 2026-10-24: Doc 104. p=none graded by the question the scope asks

Review doc: [docs/history/doc-104.md](docs/history/doc-104.md).

- Under Email Deliverability a p=none DMARC record, published or
  inherited, grades pass, because mailbox providers require DMARC of bulk
  senders and do not condition placement on enforcement. The card carries
  `graded_for_scope: "deliverability"` and a first detail line that says
  so; the headline says the record meets the requirement and does not
  block forged mail yet; the plan drops Progress from p=none to
  enforcement. Without rua the card stays amber, for the missing reports.
- Complete Audit, Email Security and DMARC Check still grade p=none amber.
  The spoofing protection tile stays amber, Monitoring only, under every
  scope.

## 2026-10-23: Doc 103. Five audit scopes, grouped by the visitor's question

Review doc: [docs/history/doc-103.md](docs/history/doc-103.md).

- Five scopes grouped by the question a visitor is asking: Complete Audit,
  Email Deliverability (new: DMARC, SPF, DKIM, MX), Email Security, DMARC
  Check and DNS Security. Email Security now also runs DANE.
- Transport Security is folded into Email Security and Security Scan into
  Complete Audit. DNS Infrastructure is renamed DNS Security.
- Old scope keys in links and API calls still work: `email_full` and
  `transport` run Email Security, `dns_infra` runs DNS Security and
  `security_scan` runs Complete Audit. The result, cache, log, PDF and
  share link carry the new key.
- The APRF check also runs for Email Deliverability.

## 2026-10-09: Doc 99. Report copy part 1, address obfuscation, false statements, one name for What to do

Review doc: [docs/history/doc-99.md](docs/history/doc-99.md).

- Report copy part 1 ([#185](https://github.com/marmot7775/dns-audit/pull/185))

## 2026-10-09: Doc 98. Results page cleanup, contact note placement, centered buttons, no debug details

Review doc: [docs/history/doc-98.md](docs/history/doc-98.md).

- Results page cleanup ([#184](https://github.com/marmot7775/dns-audit/pull/184))

## 2026-10-09: Doc 97. Headline box at the top of the results, no validity mark on the input

Review doc: [docs/history/doc-97.md](docs/history/doc-97.md).

- Results headline says whether the domain is protected ([#181](https://github.com/marmot7775/dns-audit/pull/181))

## 2026-10-09: Doc 96. Three additions to the APRF article

Review doc: [docs/history/doc-96.md](docs/history/doc-96.md).

- Three additions to the APRF article ([#176](https://github.com/marmot7775/dns-audit/pull/176))

## 2026-10-08: Doc 95. Retitle the APRF article

Review doc: [docs/history/doc-95.md](docs/history/doc-95.md).

- Retitle the APRF article ([#166](https://github.com/marmot7775/dns-audit/pull/166))

## 2026-10-07: Doc 94. DKIM key records receivers cannot use

Review doc: [docs/history/doc-94.md](docs/history/doc-94.md).

- DKIM key records the card still passes when receivers cannot use them ([#149](https://github.com/marmot7775/dns-audit/pull/149))

## 2026-10-06: Doc 93. ESP selectors in the first DKIM wave

Review doc: [docs/history/doc-93.md](docs/history/doc-93.md).

- Restore ESP selector reach in DKIM discovery, in one parallel wave ([#143](https://github.com/marmot7775/dns-audit/pull/143))

## 2026-10-01: Doc 92. Results people can read

Review doc: [docs/history/doc-92.md](docs/history/doc-92.md).

- Results people can read ([#136](https://github.com/marmot7775/dns-audit/pull/136))

## 2026-10-01: Doc 91. Site copy accuracy

Review doc: [docs/history/doc-91.md](docs/history/doc-91.md).

- Follow-ups from the second review ([#131](https://github.com/marmot7775/dns-audit/pull/131))
- Site copy accuracy ([#125](https://github.com/marmot7775/dns-audit/pull/125))

## 2026-10-01: Doc 90. About page, contact note, PDF contact line, home subtitle

Review doc: [docs/history/doc-90.md](docs/history/doc-90.md).

- About page, contact note, PDF contact line, home subtitle ([#123](https://github.com/marmot7775/dns-audit/pull/123))

## 2026-10-01: Doc 89. Article accuracy pass

Review doc: [docs/history/doc-89.md](docs/history/doc-89.md).

- Smooth five seams left by Doc 89 ([#122](https://github.com/marmot7775/dns-audit/pull/122))
- Article accuracy pass ([#121](https://github.com/marmot7775/dns-audit/pull/121))

## 2026-10-01: Doc 88. Privacy page accuracy and logging

Review doc: [docs/history/doc-88.md](docs/history/doc-88.md).

- Privacy page accuracy and logging ([#119](https://github.com/marmot7775/dns-audit/pull/119))

## 2026-09: changes outside a numbered doc

- 2026-09-30: Upload test coverage to Codecov from CI ([#117](https://github.com/marmot7775/dns-audit/pull/117))
- 2026-09-30: Privacy page: error reports no longer carry the requested address ([b82ddcd](https://github.com/marmot7775/dns-audit/commit/b82ddcd))
- 2026-09-30: Keep the typed domain and framework locals out of Sentry ([8b239d9](https://github.com/marmot7775/dns-audit/commit/8b239d9))
- 2026-09-30: Report server errors to Sentry, without visitor data ([#118](https://github.com/marmot7775/dns-audit/pull/118))
- 2026-09-29: Link the JSON-LD entities by @id ([#116](https://github.com/marmot7775/dns-audit/pull/116))
- 2026-09-29: Keep the RFC toggle inside its bar at 320px ([#115](https://github.com/marmot7775/dns-audit/pull/115))
- 2026-09-29: Nginx: long cache only for /static/ requests that carry ?v= ([#114](https://github.com/marmot7775/dns-audit/pull/114))
- 2026-09-29: Fail CI when the asset ?v= is older than the last asset change ([#113](https://github.com/marmot7775/dns-audit/pull/113))
- 2026-09-29: DKIM note at p=reject: one row for the gap, no inherited firing ([#109](https://github.com/marmot7775/dns-audit/pull/109))
- 2026-09-29: DMARC card: note when p=reject and no DKIM key was found ([#108](https://github.com/marmot7775/dns-audit/pull/108))
- 2026-09-29: SPF article: Mailgun's US servers pass in the worked example ([#104](https://github.com/marmot7775/dns-audit/pull/104))
- 2026-09-23: SPF ~all passes, site copy review, live-audit bug fixes ([#92](https://github.com/marmot7775/dns-audit/pull/92))
- 2026-09-23: Explicit np row keeps the value np inherits from sp ([#90](https://github.com/marmot7775/dns-audit/pull/90))
- 2026-09-23: Fix results page controls that did not do what they named ([#89](https://github.com/marmot7775/dns-audit/pull/89))
- 2026-09-23: Fix plan rows and PDF sections that pointed at the wrong thing ([#88](https://github.com/marmot7775/dns-audit/pull/88))
- 2026-09-23: Fix verdicts that contradicted the record ([#87](https://github.com/marmot7775/dns-audit/pull/87))
- 2026-09-22: Tests: stub dns.query so the golden zone audit stays offline ([#83](https://github.com/marmot7775/dns-audit/pull/83))
- 2026-09-13: Add ruff and pytest-cov, configured but not forced ([#44](https://github.com/marmot7775/dns-audit/pull/44))
- 2026-09-11: Remove contact email address from the site ([b5233ec](https://github.com/marmot7775/dns-audit/commit/b5233ec))
- 2026-09-10: Stop breaking the repo's own dash rule in text visitors read ([3eac059](https://github.com/marmot7775/dns-audit/commit/3eac059))
- 2026-09-09: Give the site a contact path: results note, hero claim, footer email ([d7a50b4](https://github.com/marmot7775/dns-audit/commit/d7a50b4))
- 2026-09-09: Report a DMARC record that fails the version gate as malformed, not absent ([8d27692](https://github.com/marmot7775/dns-audit/commit/8d27692))
- 2026-09-08: Read each version tag the way its own spec defines it ([5e31c17](https://github.com/marmot7775/dns-audit/commit/5e31c17))
- 2026-09-09: Say what each audit scope checks, in text a phone can show ([8f18237](https://github.com/marmot7775/dns-audit/commit/8f18237))
- 2026-09-09: Keep a detail row's text beside its icon instead of under it ([029f252](https://github.com/marmot7775/dns-audit/commit/029f252))
- 2026-09-08: Correct the performance comment, fill five sub-44px gaps, and put DKIM through Copy All Records ([3aa7dc7](https://github.com/marmot7775/dns-audit/commit/3aa7dc7))
- 2026-09-08: Give record "caution" its own colour again instead of reusing warn ([ba33c08](https://github.com/marmot7775/dns-audit/commit/ba33c08))
- 2026-09-08: Build every result card up front, and fix the contrast the hidden ones hid ([0101e03](https://github.com/marmot7775/dns-audit/commit/0101e03))
- 2026-09-08: Clear WCAG AA contrast and 44px touch targets on every page in both themes ([8697493](https://github.com/marmot7775/dns-audit/commit/8697493))
- 2026-09-08: Add a light/dark theme toggle to every page header ([5a3d0b2](https://github.com/marmot7775/dns-audit/commit/5a3d0b2))
- 2026-09-08: Fix a low-priority item taking the biggest-risk slot ([dd2e067](https://github.com/marmot7775/dns-audit/commit/dd2e067))
- 2026-09-08: Dmarcbis article: tree walk finds the org domain, not the policy ([c69e9b9](https://github.com/marmot7775/dns-audit/commit/c69e9b9))
- 2026-09-08: Stop asserting what mail receivers do at p=none ([9cfa80d](https://github.com/marmot7775/dns-audit/commit/9cfa80d))
- 2026-09-08: Vendor list: drop fake vendors, label outbound vs inbound ([b50a70d](https://github.com/marmot7775/dns-audit/commit/b50a70d))
- 2026-09-08: Fix five small copy errors ([474f341](https://github.com/marmot7775/dns-audit/commit/474f341))
- 2026-09-08: DKIM key size wording: 2048 bits is a SHOULD, not a MUST ([9c6aee8](https://github.com/marmot7775/dns-audit/commit/9c6aee8))
- 2026-09-08: DMARCbis readiness: absent np and sp are not compliance gaps ([a03e0d8](https://github.com/marmot7775/dns-audit/commit/a03e0d8))
- 2026-09-08: Fix Certificate Transparency query and the 0-certs pass pill ([0ede888](https://github.com/marmot7775/dns-audit/commit/0ede888))
- 2026-09-08: Pass cards must carry no fix: CAA, Nameservers, MTA-STS ([bc4565a](https://github.com/marmot7775/dns-audit/commit/bc4565a))
- 2026-09-08: Use requests in live_check.py to clear bandit B310 ([0f1e7eb](https://github.com/marmot7775/dns-audit/commit/0f1e7eb))
- 2026-09-08: Name the unprotected spoofing vector instead of counting the protected ones ([5d315fd](https://github.com/marmot7775/dns-audit/commit/5d315fd))
- 2026-09-08: Grade an enforcing policy with no rua amber, not green ([fdf1e8c](https://github.com/marmot7775/dns-audit/commit/fdf1e8c))
- 2026-09-08: Remove the Blocklist check ([aacccd5](https://github.com/marmot7775/dns-audit/commit/aacccd5))
- 2026-09-08: Grade absent BIMI as information rather than three separate nags ([0e805a2](https://github.com/marmot7775/dns-audit/commit/0e805a2))
- 2026-09-08: Make the Proton selectors reachable, not merely present ([ebfef3a](https://github.com/marmot7775/dns-audit/commit/ebfef3a))
- 2026-09-08: Stop the DMARC card asserting a DKIM absence the DKIM card refuses to ([076d7f3](https://github.com/marmot7775/dns-audit/commit/076d7f3))
- 2026-09-08: Stop failing an enforcing DMARC record for an optional tag ([b9d62ab](https://github.com/marmot7775/dns-audit/commit/b9d62ab))
- 2026-09-08: Stop warning about a single MX the provider is fanning out behind ([ec36330](https://github.com/marmot7775/dns-audit/commit/ec36330))
- 2026-09-08: Stop telling hosted domains to publish TLSA they cannot publish ([989b17e](https://github.com/marmot7775/dns-audit/commit/989b17e))
- 2026-09-08: Add a live-site check script ([94a801d](https://github.com/marmot7775/dns-audit/commit/94a801d))
- 2026-09-08: Stop the DMARC tree walk stating a policy across a level it could not read ([e63ff8a](https://github.com/marmot7775/dns-audit/commit/e63ff8a))
- 2026-09-08: Stop the void-lookup message describing the wrong mechanism ([1df9bac](https://github.com/marmot7775/dns-audit/commit/1df9bac))
- 2026-09-08: Drop the SPF merge step added with H3 ([6fa8183](https://github.com/marmot7775/dns-audit/commit/6fa8183))
- 2026-09-07: Fix three defects in the DKIM three-outcome change ([452b9fb](https://github.com/marmot7775/dns-audit/commit/452b9fb))
- 2026-09-07: Stop the DKIM check claiming an absence it cannot establish ([e733705](https://github.com/marmot7775/dns-audit/commit/e733705))
- 2026-09-07: Fix seven smaller defects in the report, the pool and the request path ([aa049cc](https://github.com/marmot7775/dns-audit/commit/aa049cc))
- 2026-09-07: Stop eight checks misattributing, misreading or overstating ([0113eed](https://github.com/marmot7775/dns-audit/commit/0113eed))
- 2026-09-07: Stop five checks stating facts the audit did not establish ([50283c2](https://github.com/marmot7775/dns-audit/commit/50283c2))
- 2026-09-07: Fix stale references in README and .gitignore ([8253d85](https://github.com/marmot7775/dns-audit/commit/8253d85))
- 2026-09-07: Settle the sample audit target on sample.dns-audit.com ([1c3e47b](https://github.com/marmot7775/dns-audit/commit/1c3e47b))
- 2026-09-07: Record the homepage positioning addendum to the redesign spec ([56ce1d1](https://github.com/marmot7775/dns-audit/commit/56ce1d1))
- 2026-09-05: Fix contrast on the inconclusive resilience badge ([7383150](https://github.com/marmot7775/dns-audit/commit/7383150))
- 2026-09-05: Bound the DNS cache before it outlives the answers ([1ae7fd7](https://github.com/marmot7775/dns-audit/commit/1ae7fd7))
- 2026-09-05: Teach the summary layer to hear "I could not check this" ([c799839](https://github.com/marmot7775/dns-audit/commit/c799839))
- 2026-09-04: Fix article headers that CSP was silently discarding ([b858bc7](https://github.com/marmot7775/dns-audit/commit/b858bc7))
- 2026-09-04: Repo cleanup: drop the stale markdown copies and the unused fonts ([dc00ed4](https://github.com/marmot7775/dns-audit/commit/dc00ed4))
- 2026-09-04: Reconcile the two protocol counts in the PDF ([fac68a9](https://github.com/marmot7775/dns-audit/commit/fac68a9))
- 2026-09-04: Make the PDF describe the report it actually is ([4057ae8](https://github.com/marmot7775/dns-audit/commit/4057ae8))
- 2026-09-04: README: stop telling self-hosters to bind 0.0.0.0 ([d4fa0f5](https://github.com/marmot7775/dns-audit/commit/d4fa0f5))
- 2026-09-04: Document and enforce the single-worker assumption ([6713f25](https://github.com/marmot7775/dns-audit/commit/6713f25))
- 2026-09-04: Stop reporting broken DKIM keys as healthy ([bfe2c48](https://github.com/marmot7775/dns-audit/commit/bfe2c48))
- 2026-09-03: Make the front end work under the Content Security Policy it ships with ([ae590e0](https://github.com/marmot7775/dns-audit/commit/ae590e0))
- 2026-09-02: Stop reporting a failed lookup as a finding about the domain ([c34d98d](https://github.com/marmot7775/dns-audit/commit/c34d98d))
- 2026-09-02: Fix six reporting-layer verdicts that told clients the wrong thing ([7a9bb31](https://github.com/marmot7775/dns-audit/commit/7a9bb31))
- 2026-09-02: Fix six SPF verdicts that were wrong on valid records ([7912a39](https://github.com/marmot7775/dns-audit/commit/7912a39))

## 2026-09-29: Doc 87. Root type size inherits the reader's setting

Review doc: [docs/history/doc-87.md](docs/history/doc-87.md).

- Root type size inherits the reader's setting ([#112](https://github.com/marmot7775/dns-audit/pull/112))

## 2026-09-29: Doc 86. Link audit findings to the articles

Review doc: [docs/history/doc-86.md](docs/history/doc-86.md).

- Link audit findings to the articles ([#111](https://github.com/marmot7775/dns-audit/pull/111))

## 2026-09-29: Doc 85. Two copy fixes on live articles

Review doc: [docs/history/doc-85.md](docs/history/doc-85.md).

- Two copy fixes on live articles ([#110](https://github.com/marmot7775/dns-audit/pull/110))

## 2026-09-29: Doc 84. Links between the articles

Review doc: [docs/history/doc-84.md](docs/history/doc-84.md).

- Links between the articles ([#107](https://github.com/marmot7775/dns-audit/pull/107))

## 2026-09-29: Doc 82. SPF lookups article, three edits

Review doc: [docs/history/doc-82.md](docs/history/doc-82.md).

- SPF lookups article, three edits ([#106](https://github.com/marmot7775/dns-audit/pull/106))

## 2026-09-29: Doc 81. New article, what to check before you publish p=reject

Review doc: [docs/history/doc-81.md](docs/history/doc-81.md).

- New article, what to check before you publish p=reject ([#105](https://github.com/marmot7775/dns-audit/pull/105))

## 2026-09-29: Doc 80. New article, SPF lookup limit

Review doc: [docs/history/doc-80.md](docs/history/doc-80.md).

- New article, SPF lookup limit ([#103](https://github.com/marmot7775/dns-audit/pull/103))

## 2026-09-28: Doc 79. Details content fits its panel at every width

Review doc: [docs/history/doc-79.md](docs/history/doc-79.md).

- Details content fits its panel at every width ([#102](https://github.com/marmot7775/dns-audit/pull/102))

## 2026-09-28: Doc 78. No-mail domains, dispositions and small wording

Review doc: [docs/history/doc-78.md](docs/history/doc-78.md).

- No-mail domains, dispositions and small wording ([#101](https://github.com/marmot7775/dns-audit/pull/101))

## 2026-09-28: Doc 77. Plan records drop retired tags, and readiness agrees with the plan

Review doc: [docs/history/doc-77.md](docs/history/doc-77.md).

- Plan records drop retired tags, and readiness agrees with the plan ([#100](https://github.com/marmot7775/dns-audit/pull/100))

## 2026-09-28: Doc 76. Inherited subdomains are judged by the policy that applies to them

Review doc: [docs/history/doc-76.md](docs/history/doc-76.md).

- Inherited subdomains are judged by the policy that applies to them ([#99](https://github.com/marmot7775/dns-audit/pull/99))

## 2026-09-28: Doc 74. Internal validation codes stay out of the page

Review doc: [docs/history/doc-74.md](docs/history/doc-74.md).

- Internal validation codes stay out of the page ([#98](https://github.com/marmot7775/dns-audit/pull/98))

## 2026-09-28: Doc 73. Collapsed cards take their content out of reach

Review doc: [docs/history/doc-73.md](docs/history/doc-73.md).

- Collapsed cards take their content out of reach ([#97](https://github.com/marmot7775/dns-audit/pull/97))

## 2026-09-28: Doc 72. Audit speed, measure then fix the dominant cost

Review doc: [docs/history/doc-72.md](docs/history/doc-72.md).

- Stop the DKIM sweep when a zone drops queries ([#96](https://github.com/marmot7775/dns-audit/pull/96))

## 2026-09-28: Doc 71. SPF lookup count, one rule everywhere

Review doc: [docs/history/doc-71.md](docs/history/doc-71.md).

- Add Doc 71 to the history index ([#95](https://github.com/marmot7775/dns-audit/pull/95))
- Judge the SPF lookup count by one rule everywhere (Doc 71) ([#94](https://github.com/marmot7775/dns-audit/pull/94))

## 2026-09-23: Doc 70. The DMARC output overstates the RFC 9989 change

Review doc: [docs/history/doc-70.md](docs/history/doc-70.md).

- Drop the readiness count beside the label ([#86](https://github.com/marmot7775/dns-audit/pull/86))
- The DMARC output overstates the RFC 9989 change ([#85](https://github.com/marmot7775/dns-audit/pull/85))

## 2026-09-22: Doc 69. The PDF endpoint reports on domains that do not exist

Review doc: [docs/history/doc-69.md](docs/history/doc-69.md).

- The PDF endpoint reported on domains that do not exist ([#81](https://github.com/marmot7775/dns-audit/pull/81))

## 2026-09-20: Doc 68. Three defects on the edges of the report

Review doc: [docs/history/doc-68.md](docs/history/doc-68.md).

- Three defects on the edges of the report ([#79](https://github.com/marmot7775/dns-audit/pull/79))

## 2026-09-20: Doc 67. Every check says what it is first

Review doc: [docs/history/doc-67.md](docs/history/doc-67.md).

- Every check says what it is first ([#78](https://github.com/marmot7775/dns-audit/pull/78))

## 2026-09-20: Doc 66. The report still contradicts itself in five places

Review doc: [docs/history/doc-66.md](docs/history/doc-66.md).

- Five places the report contradicted itself ([#77](https://github.com/marmot7775/dns-audit/pull/77))

## 2026-09-20: Doc 65. The PDF gets the same shape as the page

Review doc: [docs/history/doc-65.md](docs/history/doc-65.md).

- The PDF gets the same shape as the page ([#76](https://github.com/marmot7775/dns-audit/pull/76))

## 2026-09-20: Doc 64. Priorities becomes a plan the reader can follow

Review doc: [docs/history/doc-64.md](docs/history/doc-64.md).

- Priorities becomes a plan the reader can follow ([#75](https://github.com/marmot7775/dns-audit/pull/75))

## 2026-09-20: Doc 63. The results page shows everything at once

Review doc: [docs/history/doc-63.md](docs/history/doc-63.md).

- The results page shows everything at once ([#74](https://github.com/marmot7775/dns-audit/pull/74))

## 2026-09-19: Doc 62. Explicit SPF qualifiers get a valid record failed

Review doc: [docs/history/doc-62.md](docs/history/doc-62.md).

- Explicit SPF qualifiers get a valid record failed ([#73](https://github.com/marmot7775/dns-audit/pull/73))

## 2026-09-17: Doc 61. The Certificate Transparency check sets the audit's wall time

Review doc: [docs/history/doc-61.md](docs/history/doc-61.md).

- The Certificate Transparency check sets the audit's wall time ([#72](https://github.com/marmot7775/dns-audit/pull/72))

## 2026-09-17: Doc 60. The DANE article, rewritten

Review doc: [docs/history/doc-60.md](docs/history/doc-60.md).

- The DANE article, rewritten ([#71](https://github.com/marmot7775/dns-audit/pull/71))

## 2026-09-17: Doc 59. The DNSSEC article, rewritten

Review doc: [docs/history/doc-59.md](docs/history/doc-59.md).

- The DNSSEC article, rewritten ([#70](https://github.com/marmot7775/dns-audit/pull/70))

## 2026-09-17: Doc 58. The DMARC article scrolls sideways on phones

Review doc: [docs/history/doc-58.md](docs/history/doc-58.md).

- The DMARC article scrolls sideways on phones ([#69](https://github.com/marmot7775/dns-audit/pull/69))

## 2026-09-16: Doc 57. The DMARC article, rewritten

Review doc: [docs/history/doc-57.md](docs/history/doc-57.md).

- The DMARC article, rewritten ([#68](https://github.com/marmot7775/dns-audit/pull/68))

## 2026-09-16: Doc 56. About and Privacy, rewritten (sent as a second Doc 55; saved verbatim)

Review doc: [docs/history/doc-56.md](docs/history/doc-56.md).

- About and Privacy, rewritten ([#67](https://github.com/marmot7775/dns-audit/pull/67))

## 2026-09-16: Doc 55. About page copy and heading spacing

Review doc: [docs/history/doc-55.md](docs/history/doc-55.md).

- About page copy and heading spacing ([#66](https://github.com/marmot7775/dns-audit/pull/66))

## 2026-09-14: Doc 54. Rename the repo to dns-audit

Review doc: [docs/history/doc-54.md](docs/history/doc-54.md).

- Rename the repo to dns-audit ([#64](https://github.com/marmot7775/dns-audit/pull/64))

## 2026-09-14: Doc 53. A visible cue that the domain field is ready (sent as a second Doc 52; saved verbatim)

Review doc: [docs/history/doc-53.md](docs/history/doc-53.md).

- A visible cue that the domain field is ready ([#63](https://github.com/marmot7775/dns-audit/pull/63))

## 2026-09-14: Doc 52. The PDF in the site's typefaces

Review doc: [docs/history/doc-52.md](docs/history/doc-52.md).

- The PDF in the site's typefaces ([#62](https://github.com/marmot7775/dns-audit/pull/62))

## 2026-09-14: Doc 51. Repo hygiene and README

Review doc: [docs/history/doc-51.md](docs/history/doc-51.md).

- Repo hygiene and README ([#61](https://github.com/marmot7775/dns-audit/pull/61))

## 2026-09-14: Doc 50. Put the Sept 9 home page back, and the iPad summary row

Review doc: [docs/history/doc-50.md](docs/history/doc-50.md).

- Put the Sept 9 home page back, and the iPad summary row ([#59](https://github.com/marmot7775/dns-audit/pull/59))
- One wordmark in the header, and a headline that fits ([#58](https://github.com/marmot7775/dns-audit/pull/58))

## 2026-09-14: Doc 49. Dead code, dead output, and audit speed

Review doc: [docs/history/doc-49.md](docs/history/doc-49.md).

- Dead code, dead output, and audit speed ([#60](https://github.com/marmot7775/dns-audit/pull/60))

## 2026-09-13: Doc 48. UI defects, consistency, and accessibility

Review doc: [docs/history/doc-48.md](docs/history/doc-48.md).

- UI defects, consistency, and accessibility ([#57](https://github.com/marmot7775/dns-audit/pull/57))

## 2026-09-13: Doc 47. Tone, repetition, plurals, placeholders, and plain wording

Review doc: [docs/history/doc-47.md](docs/history/doc-47.md).

- Tone, repetition, plurals, placeholders, and plain wording ([#56](https://github.com/marmot7775/dns-audit/pull/56))

## 2026-09-13: Doc 46. False and unverified claims in generated text, the articles, and the README

Review doc: [docs/history/doc-46.md](docs/history/doc-46.md).

- False and unverified claims in generated text, the articles, and the README ([#55](https://github.com/marmot7775/dns-audit/pull/55))

## 2026-09-13: Doc 45. The other checks: SPF, DANE, CAA, BIMI, TLS-RPT, MTA-STS, DKIM, MX, and a PDF crash

Review doc: [docs/history/doc-45.md](docs/history/doc-45.md).

- The other checks: SPF, DANE, CAA, BIMI, TLS-RPT, MTA-STS, DKIM, MX, and a PDF crash ([#54](https://github.com/marmot7775/dns-audit/pull/54))

## 2026-09-13: Doc 44. DMARC evaluation grades and verdicts that the RFC does not support

Review doc: [docs/history/doc-44.md](docs/history/doc-44.md).

- DMARC evaluation grades and verdicts that the RFC does not support ([#53](https://github.com/marmot7775/dns-audit/pull/53))

## 2026-09-13: Doc 43. Origin exposure and four hardening gaps

Review doc: [docs/history/doc-43.md](docs/history/doc-43.md).

- Origin exposure and four hardening gaps ([#52](https://github.com/marmot7775/dns-audit/pull/52))

## 2026-09-13: Doc 41. Contact lines with the dns@ alias

Review doc: [docs/history/doc-41.md](docs/history/doc-41.md).

- Contact lines with the dns@ alias ([#51](https://github.com/marmot7775/dns-audit/pull/51))

## 2026-09-13: Doc 40. Homepage copy, one false RFC claim, and the last attacker sentences

Review doc: [docs/history/doc-40.md](docs/history/doc-40.md).

- Homepage copy, one false RFC claim, and the last attacker sentences ([#50](https://github.com/marmot7775/dns-audit/pull/50))

## 2026-09-13: Doc 39. Footer line that says what I do

Review doc: [docs/history/doc-39.md](docs/history/doc-39.md).

- Footer line that says what Neil does ([#46](https://github.com/marmot7775/dns-audit/pull/46))

## 2026-09-13: Doc 38. One visual system for the site, the results page, and the PDF

Review doc: [docs/history/doc-38.md](docs/history/doc-38.md).

- One visual system for the site, the results page, and the PDF ([#49](https://github.com/marmot7775/dns-audit/pull/49))

## 2026-09-13: Doc 37. Remove my email address from the repo

Review doc: [docs/history/doc-37.md](docs/history/doc-37.md).

- Remove the personal email address from the repo ([#48](https://github.com/marmot7775/dns-audit/pull/48))

## 2026-09-10: Doc 36. One header on every page

Review doc: [docs/history/doc-36.md](docs/history/doc-36.md).

- One header on every page ([#43](https://github.com/marmot7775/dns-audit/pull/43))

## 2026-09-10: Doc 35. Palette and type, Phases 1 and 2

Review doc: [docs/history/doc-35.md](docs/history/doc-35.md).

- Palette and type, Phases 1 and 2 ([#42](https://github.com/marmot7775/dns-audit/pull/42))

## 2026-09-10: Doc 34. PDF fixes, then the palette

Review doc: [docs/history/doc-34.md](docs/history/doc-34.md).

- Part A: PDF rendering defects and a false sentence on scoped reports ([#41](https://github.com/marmot7775/dns-audit/pull/41))

## 2026-09-10: Doc 33. Use the audited domain in examples, and delete merged branches

Review doc: [docs/history/doc-33.md](docs/history/doc-33.md).

- Use the audited domain in examples, and delete merged branches ([#40](https://github.com/marmot7775/dns-audit/pull/40))

## 2026-09-10: Doc 32. About page rewrite, pluralization, and tone in app output

Review doc: [docs/history/doc-32.md](docs/history/doc-32.md).

- About page rewrite, pluralization, and tone in app output ([#39](https://github.com/marmot7775/dns-audit/pull/39))

## 2026-09-09: Doc 31. Factual errors in the three articles

Review doc: [docs/history/doc-31.md](docs/history/doc-31.md).

- Factual errors in the three articles ([#38](https://github.com/marmot7775/dns-audit/pull/38))

## 2026-09-09: Doc 30. README, SECURITY.md, and stale references on the site

Review doc: [docs/history/doc-30.md](docs/history/doc-30.md).

- README, SECURITY.md, and stale references on the site ([#37](https://github.com/marmot7775/dns-audit/pull/37))

## 2026-09-09: Doc 29. Homepage wording, layout, and type

Review doc: [docs/history/doc-29.md](docs/history/doc-29.md).

- Homepage wording, layout, and type ([#33](https://github.com/marmot7775/dns-audit/pull/33))

## 2026-09-09: Doc 28. False or unsupported statements in app output

Review doc: [docs/history/doc-28.md](docs/history/doc-28.md).

- False or unsupported statements in app output ([#36](https://github.com/marmot7775/dns-audit/pull/36))

## 2026-09-09: Doc 27. PDF report says things the audit did not find

Review doc: [docs/history/doc-27.md](docs/history/doc-27.md).

- PDF report says things the audit did not find ([#35](https://github.com/marmot7775/dns-audit/pull/35))

## 2026-09-09: Doc 24

- Hold the homepage descriptions and FAQ count to SCOPE_CHECKS ([#34](https://github.com/marmot7775/dns-audit/pull/34))
- Make the deploy checkable from outside, correct the Python floor, and fix the pct verdict ([#32](https://github.com/marmot7775/dns-audit/pull/32))

## 2026-09-08: Doc 17

- Refresh the live baseline to the post-doc-17 state ([b94c2a9](https://github.com/marmot7775/dns-audit/commit/b94c2a9))
- Record the pre-doc-17 live baseline ([f957c6f](https://github.com/marmot7775/dns-audit/commit/f957c6f))

## 2026-09-08: Doc 16

- Fix the doc 16 follow-up review: MX, BIMI, and 759 lines of dead code ([08e6ac3](https://github.com/marmot7775/dns-audit/commit/08e6ac3))
- Fix the remaining doc 16 findings: M4, M5, M6 and L8 ([0d39e5f](https://github.com/marmot7775/dns-audit/commit/0d39e5f))
- Fix the three high-severity findings from the doc 16 cold review ([25eed55](https://github.com/marmot7775/dns-audit/commit/25eed55))
