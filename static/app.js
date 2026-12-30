/* ==========================================================================
   DNS Security Auditor - Frontend Application
   v2.0: scoped audits, severity sorting, every card starts collapsed
   ========================================================================== */

const API_BASE = '/api';

// -- Scope definitions: which checks to show per scope --
// One scope per question a sender asks, in pill order (2026-10-25). The API
// also takes dmarc and dns_security, which have no pill.
const SCOPE_CHECKS = {
    deliverability: ['DMARC', 'SPF', 'DKIM', 'MX Records', 'MX'],
    senders: ['DMARC', 'SPF', 'DKIM', 'MX Records', 'MX'],
    email_security: ['DMARC', 'SPF', 'DKIM', 'MX Records', 'MX',
                     'MTA-STS', 'TLS-RPT', 'DANE', 'BIMI'],
    complete: null, // null = show all
};
// Scope keys with no pill, mapped to the pill that runs at least the same
// checks, so old shared links and bookmarks keep working.
const LEGACY_SCOPES = {
    email_full: 'email_security', transport: 'email_security',
    dns_infra: 'complete', security_scan: 'complete',
    dmarc: 'email_security', dns_security: 'complete',
};
// The scope the home page starts on.
const DEFAULT_SCOPE = 'deliverability';

// The vendor panel when the sender map did not finish inside the audit. The
// PDF prints the same words (pdf_report.VENDORS_UNCHECKED).
const VENDORS_UNCHECKED = 'Not checked. The lookups that find your email services did not finish in time, so no services are listed. Re-run the audit in a few minutes.';
// The same state when the domain's nameservers stopped answering the DKIM
// check (vendors_reason queries_dropped): the map was not drawn at all.
const VENDORS_DROPPED = 'Not checked. Your domain\'s nameservers stopped answering during the DKIM check, so the lookups that find your email services were not run. Re-run the audit in a few minutes.';

// Severity sort order (lower = higher priority = displayed first)
const SEVERITY_ORDER = { fail: 0, warn: 1, pass: 2, absent: 3, unavailable: 4 };

// Doc 101: the result cards sit in three areas, in this order. The one
// place a card name maps to an area; tests/test_check_areas.py fails if the
// engine can emit a card name that is not listed here. `pin` keeps those
// cards first, in that order, ahead of the severity sort.
const CHECK_AREAS = {
    sending: {
        heading: 'Sending your mail',
        lead: 'Proves mail from your domain is really from you.',
        checks: ['DMARC', 'SPF', 'DKIM', 'BIMI'],
        pin: ['DMARC', 'SPF', 'DKIM'],
    },
    receiving: {
        heading: 'Receiving your mail',
        lead: 'Where your mail is delivered and whether it arrives encrypted.',
        checks: ['MX Records', 'MTA-STS', 'TLS-RPT', 'DANE'],
        pin: [],
    },
    dns: {
        heading: "Your domain's DNS",
        lead: 'Protects the records everything else depends on.',
        checks: ['DNSSEC', 'CAA', 'Nameservers', 'Certificate Transparency'],
        pin: [],
    },
};

// The area a card belongs to. A name missing from CHECK_AREAS still renders,
// under the last area, rather than vanishing from the page.
function checkAreaKey(name) {
    const keys = Object.keys(CHECK_AREAS);
    return keys.find(k => CHECK_AREAS[k].checks.includes(name)) || keys[keys.length - 1];
}

// Sorts an area's cards in place: pinned names first in their order, then
// everything else by SEVERITY_ORDER (Array.sort is stable, so equal
// severities keep the engine's order).
function sortAreaChecks(checks, pin) {
    return checks.sort((a, b) => {
        const aPin = pin.indexOf(a.name);
        const bPin = pin.indexOf(b.name);
        if (aPin !== -1 && bPin !== -1) return aPin - bPin;
        if (aPin !== -1) return -1;
        if (bPin !== -1) return 1;
        return (SEVERITY_ORDER[a.status] ?? 3) - (SEVERITY_ORDER[b.status] ?? 3);
    });
}

// The checks grouped by area, in CHECK_AREAS order, each sorted. An area
// the scope leaves empty is left out, so its heading never renders.
function groupChecksByArea(checks) {
    const groups = Object.keys(CHECK_AREAS).map(key => ({ key, area: CHECK_AREAS[key], checks: [] }));
    for (const c of checks) groups.find(g => g.key === checkAreaKey(c.name)).checks.push(c);
    return groups
        .filter(g => g.checks.length > 0)
        .map(g => ({ ...g, checks: sortAreaChecks(g.checks, g.area.pin) }));
}

// The status line beside an area heading, from the same statusCounts the
// summary tiles use, in the tiles' own words, so the areas add up to them.
function areaStatusText(counts) {
    const total = Object.values(counts).reduce((s, n) => s + n, 0);
    if (total > 0 && counts.pass === total) return 'All passing';
    const parts = [];
    if (counts.fail) parts.push(`${counts.fail} need${counts.fail === 1 ? 's' : ''} fixing`);
    if (counts.warn) parts.push(`${counts.warn} could be stronger`);
    if (counts.pass) parts.push(`${counts.pass} passing`);
    if (counts.absent) parts.push(`${counts.absent} optional, not set up`);
    if (counts.not_applicable) parts.push(`${counts.not_applicable} ${counts.not_applicable === 1 ? 'does' : 'do'} not apply`);
    if (counts.unavailable) parts.push(`${counts.unavailable} not checked`);
    return parts.join(' · ');
}

// The shape a domain has to have before we send it to the API. Doc 68 made
// this one constant; it was three identical literals (the ?d= handler, the
// submit handler and the live validity indicator), which is three places to
// miss when the rule changes. It is ASCII only on purpose: normalizeDomain
// punycodes an internationalized name before anything is tested against it.
//
// Source-identical to config.DOMAIN_PATTERN, and
// tests/test_domain_pattern.py fails if the two drift. The three copies were
// a stale fork of it: they ended `\.[A-Za-z]{2,}$`, which rejects every
// punycode TLD, so converting a Cyrillic or Arabic name to xn--e1afmkfd.xn--p1ai
// would have walked it straight into the same refusal.
const DOMAIN_RE = /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.[A-Za-z][A-Za-z0-9-]{1,62}(?<!-)$/;

// One icon set: 16px, stroke 1.75, round caps and joins, drawn in
// currentColor so the wrapper's status class colours it. Five statuses, five
// shapes, so colour is never the only signal.
function iconSvg(body) {
    return '<svg class="icon" viewBox="0 0 16 16" width="16" height="16" fill="none" ' +
        'stroke="currentColor" stroke-width="1.75" stroke-linecap="round" ' +
        'stroke-linejoin="round" aria-hidden="true">' + body + '</svg>';
}

const ICON = {
    pass: iconSvg('<path d="M3.5 8.5l3 3 6-7"/>'),
    warn: iconSvg('<path d="M8 2.25l6.25 11.25H1.75z"/><path d="M8 6.5v3"/><path d="M8 11.75h.01"/>'),
    fail: iconSvg('<path d="M4.25 4.25l7.5 7.5M11.75 4.25l-7.5 7.5"/>'),
    absent: iconSvg('<circle cx="8" cy="8" r="5.75" stroke-dasharray="2.25 2.25"/>'),
    unavailable: iconSvg('<circle cx="8" cy="8" r="5.75"/><path d="M4 12L12 4"/>'),
    info: iconSvg('<circle cx="8" cy="8" r="5.75"/><path d="M8 7.25v3.5"/><path d="M8 5.1h.01"/>'),
    chevron: iconSvg('<path d="M4 6l4 4 4-4"/>'),
    mail: iconSvg('<rect x="1.75" y="3.25" width="12.5" height="9.5" rx="1.5"/><path d="M2.25 4.25L8 8.75l5.75-4.5"/>'),
    history: iconSvg('<path d="M2.5 8a5.5 5.5 0 1 0 1.6-3.9"/><path d="M2.25 2.25v2.5h2.5"/><path d="M8 5.25V8l1.75 1.25"/>'),
    book: iconSvg('<path d="M8 4.25C6.25 3 4 2.75 1.75 3.25v9c2.25-.5 4.5-.25 6.25 1"/><path d="M8 4.25c1.75-1.25 4-1.5 6.25-1v9c-2.25-.5-4.5-.25-6.25 1z"/>'),
    'arrow-right': iconSvg('<path d="M2.75 8h10.5"/><path d="M9.25 4l4 4-4 4"/>'),
    'arrow-up': iconSvg('<path d="M8 13.25V2.75"/><path d="M4 6.75l4-4 4 4"/>'),
    swap: iconSvg('<path d="M2.75 5.25h10.5"/><path d="M10.75 2.75l2.5 2.5-2.5 2.5"/><path d="M13.25 10.75H2.75"/><path d="M5.25 8.25l-2.5 2.5 2.5 2.5"/>'),
};

const STATUS_LABELS = {
    pass: 'Pass', warn: 'Could be stronger', fail: 'Needs fixing', absent: 'Optional, not set up', unavailable: 'Not checked',
};

const COLOR_STATE = { green: 'pass', amber: 'warn', red: 'fail' };

// Doc 92: what the tier pills on the plan say. Display only: the roadmap
// still carries critical, high, medium and low, and the tag class uses them.
const TIER_LABELS = {
    critical: 'Fix now', high: 'Important', medium: 'Recommended', low: 'Optional',
};

// The protocols a domain can leave unpublished without anything being wrong.
// Used, with the low tier, only when a plan row does not say for itself
// whether it is optional.
const OPTIONAL_PROTOCOLS = ['MTA-STS', 'TLS-RPT', 'BIMI', 'DNSSEC', 'CAA', 'DANE'];

// Doc 92: "What's unusual" items carry no protocol field, so the plan row
// that covers each one is matched by title. A row for the same protocol
// already says it, with a record to paste.
const ANOMALY_PROTOCOL = {
    'DMARC enforcement without SPF': 'SPF',
    'MTA-STS configured without TLS-RPT': 'TLS-RPT',
    'BIMI record without DMARC enforcement': 'DMARC',
    'Mixed DKIM key strengths': 'DKIM',
    'Parked domain with live MX records': 'MX Records',
    'DMARC reports sent to unauthorized destinations': 'DMARC',
    'Single nameserver': 'Nameservers',
    'DNSSEC chain broken': 'DNSSEC',
};

function isOptionalPlanItem(item) {
    if (!item) return false;
    if (typeof item.optional === 'boolean') return item.optional;
    // A low-tier row is a nicety (an explicit np= tag), not a fix.
    if (item.priority === 'low') return true;
    return item.status === 'absent' && OPTIONAL_PROTOCOLS.includes(item.protocol);
}

// The card title: the plain name the backend sends, or the protocol name.
// Ids, keys and anchors keep using check.name.
function checkTitle(check) {
    return (check && (check.plain_name || check.name)) || '';
}

// One toggle for the page's collapsible blocks outside the cards: the
// Technical summary, the optional plan rows and the services section. Like
// setCardExpanded, a closed body is inert as well as hidden.
function setDisclosure(toggle, body, open) {
    toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
    body.classList.toggle('is-hidden', !open);
    body.inert = !open;
    // Records inside a section that was hidden could not be measured
    if (open) updateClampButtons(body);
}

function wireDisclosure(toggle) {
    const body = document.getElementById(toggle.getAttribute('aria-controls'));
    if (!body) return;
    setDisclosure(toggle, body, toggle.getAttribute('aria-expanded') === 'true');
    toggle.addEventListener('click', ev => {
        ev.stopPropagation();
        setDisclosure(toggle, body, toggle.getAttribute('aria-expanded') !== 'true');
    });
}

// The one badge component: `tag`, plus a modifier for a status or a tier.
function tagClass(state) {
    const known = ['pass', 'warn', 'fail', 'absent', 'unavailable', 'critical', 'high', 'medium', 'low'];
    return known.includes(state) ? `tag tag-${state}` : 'tag';
}

function sentenceCase(text) {
    const s = String(text || '').replace(/_/g, ' ');
    return s.charAt(0).toUpperCase() + s.slice(1);
}

function statusIconHtml(st) {
    return `<span class="status-icon ${safeClass(st)}">${ICON[st] || ICON.info}</span>`;
}

const DEFAULT_TITLE = document.title;
let currentScope = DEFAULT_SCOPE;
let lastAuditData = null;
// The DKIM selector the shown results were run with, set by renderResults
// beside lastAuditData. The PDF reads this, not the input, which may have
// been edited since.
let lastAuditSelector = '';
let auditStartTime = 0;
let auditController = null;
let auditReader = null;
let auditInFlight = false;
// Counts runAudit calls, so a result's delayed reveal can tell that a newer
// audit has started since.
let auditSeq = 0;
// The domain the latest runAudit call asked for, so a failed audit can put
// its own name in the address bar.
let auditDomain = '';

// Scrolls glide unless the reader asked for reduced motion; then they jump.
// 'auto' defers to the stylesheet, which turns smooth scrolling off for them.
function scrollBehavior() {
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches ? 'auto' : 'smooth';
}
// Ids for the collapsible sections, so each toggle can name what it controls.
let _cdSectionSeq = 0;
let _piGuidanceSeq = 0;
let _planSeq = 0;

// The same sentence under both copies of the end-state record. Two panels
// propose it and a third proposes the next edit at the current policy; the
// labels and this line are what tell the reader which is which.
const END_STATE_NOTE = 'Reach this through the steps in Path to enforcement, moving only when your '
    + 'aggregate reports show every legitimate sender aligned. There is no date on that.';

// The plan row carries the next edit, not the end state, so it says which it
// is where the reader meets it.
const END_STATE_NOTE_PLAN = 'This is the next edit at your current policy. '
    + 'Path to enforcement, on the DMARC card, carries the steps and the enforcement end state.';

// -- DOM References --
const auditForm = document.getElementById('audit-form');
const domainInput = document.getElementById('domain-input');
const auditBtn = document.getElementById('audit-btn');
const loadingSection = document.getElementById('loading-section');
const resultsSection = document.getElementById('results-section');
const servicesToggle = document.getElementById('services-toggle');
if (servicesToggle) wireDisclosure(servicesToggle);

// -- Scope selector --
// The visible line under the buttons and the hover tooltip are the same
// text, read from the active button's title. A title alone never shows on a
// touch screen, so a phone visitor had no way to learn what the five scopes
// meant.
function syncScopeDesc() {
    const desc = document.getElementById('scope-desc');
    const active = document.querySelector('.scope-btn.active');
    if (desc && active) desc.textContent = active.getAttribute('title') || '';
}
syncScopeDesc();

// Marks one scope pill as selected and makes it the scope the next audit runs.
function setActiveScope(scope) {
    currentScope = scope;
    document.querySelectorAll('.scope-btn').forEach(b => {
        const on = b.dataset.scope === scope;
        b.classList.toggle('active', on);
        b.setAttribute('aria-checked', on ? 'true' : 'false');
        b.setAttribute('tabindex', on ? '0' : '-1');
    });
    syncScopeDesc();
}

document.querySelectorAll('.scope-btn').forEach(btn => {
    btn.addEventListener('click', () => {
        // Changed against the results on screen, not against currentScope:
        // the arrow keys and a click during an audit move currentScope
        // without running anything, and comparing with it then swallowed
        // the click that should have run the selected scope.
        const changed = !lastAuditData || _resultScope(lastAuditData) !== btn.dataset.scope;
        setActiveScope(btn.dataset.scope);
        // On a results page the pills switch the question for the same
        // domain: run it again under the new scope.
        if (changed && lastAuditData && !auditInFlight && domainInput.value.trim()) {
            auditForm.requestSubmit();
        }
    });
});

// Arrow key navigation for scope radio group
document.getElementById('scope-selector').addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowRight' && e.key !== 'ArrowLeft') return;
    const btns = Array.from(document.querySelectorAll('.scope-btn'));
    const current = btns.findIndex(b => b.classList.contains('active'));
    if (current === -1) return;
    e.preventDefault();
    const next = e.key === 'ArrowRight'
        ? (current + 1) % btns.length
        : (current - 1 + btns.length) % btns.length;
    btns[current].classList.remove('active');
    btns[current].setAttribute('aria-checked', 'false');
    btns[current].setAttribute('tabindex', '-1');
    btns[next].classList.add('active');
    btns[next].setAttribute('aria-checked', 'true');
    btns[next].setAttribute('tabindex', '0');
    btns[next].focus();
    currentScope = btns[next].dataset.scope;
    syncScopeDesc();
});

// -- Example domains under the box: one click to a real result --
document.querySelectorAll('.try-example').forEach(btn => {
    btn.addEventListener('click', () => {
        domainInput.value = btn.dataset.example;
        auditForm.requestSubmit();
    });
});

// -- DKIM selector toggle --
document.getElementById('selector-toggle').addEventListener('click', () => {
    const field = document.getElementById('selector-field');
    const toggle = document.getElementById('selector-toggle');
    field.classList.toggle('visible');
    toggle.classList.toggle('active');
    toggle.setAttribute('aria-expanded', field.classList.contains('visible') ? 'true' : 'false');
    if (field.classList.contains('visible')) {
        document.getElementById('selector-input').focus();
    }
});

// A selector belongs to the domain it was run with. selectorDomain is that
// domain, or null while the field holds a value the reader has just typed
// (or a shared link carried) and no audit has used yet.
let selectorDomain = null;
document.getElementById('selector-input').addEventListener('input', () => { selectorDomain = null; });

// The selector this audit of this domain should send. A value left over from
// another domain is cleared first: the results page used to hide the field
// and keep its value, so the next domain was graded against a selector
// nobody named for it. While a selector is in use the field stays on the
// results page (has-selector), where it can be read and changed.
function selectorFor(domain) {
    const input = document.getElementById('selector-input');
    if (!input) return '';
    if (input.value.trim() && selectorDomain && selectorDomain !== domain) {
        input.value = '';
        document.getElementById('selector-field').classList.remove('visible');
        const toggle = document.getElementById('selector-toggle');
        toggle.classList.remove('active');
        toggle.setAttribute('aria-expanded', 'false');
    }
    const value = input.value.trim();
    if (value) selectorDomain = domain;
    document.querySelector('.audit-input-section')?.classList.toggle('has-selector', !!value);
    return value;
}

// -- Check URL for domain parameter on load --
document.addEventListener('DOMContentLoaded', () => {
    const params = new URLSearchParams(window.location.search);
    const domain = params.get('d');
    // A shared link from before 2026-10-25 names no scope when it was a
    // complete run, so a domain with no scope opens as a full audit.
    const rawScope = params.get('scope') || (domain ? 'complete' : null);
    const scope = (rawScope && LEGACY_SCOPES[rawScope]) || rawScope;
    if (scope && Object.prototype.hasOwnProperty.call(SCOPE_CHECKS, scope)) {
        setActiveScope(scope);
    }
    // A shared link carries the selector its audit was run with. Same rule
    // as the server's SELECTOR_PATTERN (config.py); anything else is dropped.
    const sel = params.get('sel');
    if (domain && sel && sel.length <= 253 && /^[A-Za-z0-9_-]{1,63}(\.[A-Za-z0-9_-]{1,63})*$/.test(sel)) {
        document.getElementById('selector-input').value = sel;
        document.getElementById('selector-field').classList.add('visible');
        const selToggle = document.getElementById('selector-toggle');
        selToggle.classList.add('active');
        selToggle.setAttribute('aria-expanded', 'true');
    }
    if (domain) {
        const normalized = normalizeDomain(domain);
        if (DOMAIN_RE.test(normalized)) {
            domainInput.value = normalized;
            runAudit(normalized);
        }
    } else {
        // Clear any browser-restored value when there's no ?d= param
        domainInput.value = '';
    }

    // One soft pulse of the focus ring when the page opens with the cursor in
    // the domain field. Not for a shared-result link, which runs an audit,
    // and never on a later focus. autofocus lands after DOMContentLoaded, so
    // the check waits one frame.
    if (!params.has('d')) {
        requestAnimationFrame(() => {
            if (document.activeElement !== domainInput) return;
            const wrapper = domainInput.closest('.input-wrapper');
            const done = (e) => {
                if (e.target !== wrapper) return;
                wrapper.classList.remove('input-wrapper-hello');
                wrapper.removeEventListener('animationend', done);
            };
            wrapper.addEventListener('animationend', done);
            wrapper.classList.add('input-wrapper-hello');
        });
    }

    // Back-to-top button
    const backToTop = document.createElement('button');
    backToTop.innerHTML = ICON['arrow-up'];
    backToTop.className = 'back-to-top';
    backToTop.setAttribute('aria-label', 'Back to top');
    document.body.appendChild(backToTop);
    backToTop.addEventListener('click', () => {
        window.scrollTo({ top: 0, behavior: scrollBehavior() });
    });
    window.addEventListener('scroll', () => {
        backToTop.classList.toggle('visible', window.scrollY > 500);
    }, { passive: true });
});

// -- Clear input on bfcache restore (iOS back-forward cache) --
window.addEventListener('pageshow', function(event) {
    if (!new URLSearchParams(window.location.search).get('d')) {
        document.getElementById('domain-input').value = '';
    }
});

// -- Form submission --
auditForm.addEventListener('submit', (e) => {
    e.preventDefault();
    // Prevent concurrent audits from rapid submissions
    if (auditInFlight) return;
    const raw = domainInput.value.trim();
    if (!raw) {
        _showInlineError('Please enter a domain name.');
        return;
    }

    // Prompt 10: Detect common input mistakes
    const IP_RE = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
    if (IP_RE.test(raw)) {
        _showInlineError('This looks like an IP address. DNS audit checks domain names, not IPs.');
        return;
    }

    const domain = normalizeDomain(raw);
    if (!domain) {
        _showInlineError('Please enter a valid domain name.');
        return;
    }

    // Suggest fix if user pasted a URL
    if (/^https?:\/\//i.test(raw) && domain) {
        domainInput.value = domain;
    }

    // Basic format validation before sending to the server
    if (!DOMAIN_RE.test(domain)) {
        // Provide helpful suggestion
        if (raw.includes('/')) {
            _showInlineError(`Did you mean "${domain}"? Please enter just the domain name.`);
        } else {
            _showInlineError(`"${domain}" does not look like a valid domain name.`);
        }
        return;
    }
    _clearInlineError();
    domainInput.value = domain;
    runAudit(domain);
});

function _showInlineError(msg) {
    let errEl = document.getElementById('domain-inline-error');
    if (!errEl) {
        errEl = document.createElement('div');
        errEl.id = 'domain-inline-error';
        errEl.className = 'domain-inline-error';
        // Announced when it appears, and tied to the input it is about.
        errEl.setAttribute('role', 'alert');
        domainInput.parentNode.insertBefore(errEl, domainInput.nextSibling);
    }
    errEl.textContent = msg;
    errEl.style.display = 'block';
    domainInput.classList.add('input-error');
    domainInput.setAttribute('aria-invalid', 'true');
    domainInput.setAttribute('aria-describedby', 'domain-inline-error');
}

function _clearInlineError() {
    const errEl = document.getElementById('domain-inline-error');
    if (errEl) { errEl.style.display = 'none'; errEl.textContent = ''; }
    domainInput.classList.remove('input-error');
    domainInput.removeAttribute('aria-invalid');
    domainInput.removeAttribute('aria-describedby');
}

// Clear the inline error as the user types. There is no live validity mark:
// a format check passed dns-audit.comds with a green tick, which read as a
// promise the domain exists.
domainInput.addEventListener('input', _clearInlineError);

function normalizeDomain(input) {
    if (!input) return '';
    let d = input.toLowerCase().trim();
    d = d.replace(/^https?:\/\//, '');
    // The server's order (dns_tools.normalize_domain): cut the path, query
    // and fragment before looking for an "@". Only an "@" in the authority
    // names the host; one in /contact?to=a@example.net does not.
    d = d.split('/')[0].split('?')[0].split('#')[0];
    if (d.includes('@')) d = d.split('@').pop();
    // Strip port (e.g. example.com:443)
    if (d.includes(':')) d = d.split(':')[0];
    // Doc 68: punycode, so an internationalized name reaches DOMAIN_RE and
    // the API in the form both expect. The server has always done this
    // (dns_tools.normalize_domain runs idna.encode at the same point); the
    // page did not, so it refused bucher.de with an umlaut as invalid while
    // the API audited it happily. The URL constructor is the browser's own
    // IDNA and needs no library.
    try {
        const host = new URL('http://' + d).hostname;
        // It does not throw on a string that is not a hostname: it
        // percent-encodes what cannot appear in one. That is a rejection,
        // not a conversion, so the typed text is kept and DOMAIN_RE turns it
        // into the inline error the reader already gets.
        if (!host.includes('%')) d = host;
    } catch (e) {
        // Same reasoning, for the inputs it does throw on.
    }
    d = d.replace(/\.+$/, '');
    return d;
}

// -- Main audit runner --
// How long the stream may go without a data line before we give up on it.
const STREAM_IDLE_TIMEOUT_MS = 25000;

async function runAudit(domain) {
    // Cancel any in-flight reader
    if (auditReader) {
        try { auditReader.cancel(); } catch(e) {}
        auditReader = null;
    }
    // Abort any in-flight audit request
    if (auditController) auditController.abort();
    auditController = new AbortController();
    const controller = auditController;
    const signal = controller.signal;
    auditInFlight = true;
    auditSeq += 1;
    auditDomain = domain;

    // Idle watchdog. A stalled TCP connection (Cloudflare drops it, the laptop
    // sleeps, the phone moves from Wi-Fi to LTE) leaves reader.read() hanging:
    // it never resolves and never rejects, so the UI spins until the page is
    // reloaded. Every chunk that arrives pushes the deadline back, including
    // the server's ": keepalive" comments, so the watchdog measures the health
    // of the connection rather than the duration of a check.
    let idleTimer = null;
    let stalled = false;
    const clearIdleTimer = () => {
        if (idleTimer) { clearTimeout(idleTimer); idleTimer = null; }
    };
    const resetIdleTimer = () => {
        clearIdleTimer();
        idleTimer = setTimeout(() => {
            stalled = true;
            controller.abort();
        }, STREAM_IDLE_TIMEOUT_MS);
    };

    auditStartTime = performance.now();
    document.title = `Scanning ${domain}...`;
    showLoading();
    hideResults();

    const selectorVal = selectorFor(domain);
    let streamUrl = `${API_BASE}/audit/stream?domain=${encodeURIComponent(domain)}`;
    if (selectorVal) streamUrl += `&selector=${encodeURIComponent(selectorVal)}`;
    if (currentScope && currentScope !== 'complete') streamUrl += `&scope=${encodeURIComponent(currentScope)}`;
    // Running the audit already on the page again is a rerun: ask the server
    // for a new run, not its saved result from before a DNS change.
    const rerun = !!lastAuditData && lastAuditData.domain === domain
        && _resultScope(lastAuditData) === (currentScope || 'complete');
    if (rerun) streamUrl += '&fresh=1';

    try {
        resetIdleTimer();
        const resp = await fetch(streamUrl, { signal });
        if (!resp.ok) {
            const err = await resp.json().catch(() => ({}));
            const httpErr = new Error(err.detail || `Audit failed (HTTP ${resp.status})`);
            // The server answered: a 4xx (a bad selector, a rate limit) or a
            // 503 at capacity gets the same answer from the JSON endpoint,
            // and asking again costs a second rate limit slot. Only a 500,
            // 502 or 504, which can be the stream itself failing, falls back.
            httpErr.fromServer = resp.status < 500 || resp.status === 503;
            throw httpErr;
        }

        const reader = resp.body.getReader();
        auditReader = reader;
        const decoder = new TextDecoder();
        let buffer = '';

        while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            resetIdleTimer();

            buffer += decoder.decode(value, { stream: true });
            const lines = buffer.split('\n');
            // Keep the last incomplete line in the buffer
            buffer = lines.pop();

            for (const line of lines) {
                if (!line.startsWith('data: ')) continue;
                const payload = line.slice(6);
                let msg;
                try { msg = JSON.parse(payload); } catch { continue; }

                if (msg.error) {
                    // The server sends bare error events for capacity and rate
                    // limiting. Flagging them keeps the catch below from firing
                    // a second full audit at the JSON endpoint, which would
                    // double load exactly when the server is already saturated.
                    const serverErr = new Error(msg.error);
                    serverErr.fromServer = true;
                    throw serverErr;
                }

                if (msg.done) {
                    auditReader = null;
                    if (msg.cached) msg.result._cached = true;
                    renderResults(msg.result, selectorVal);
                    return;
                }

                // Progress update
                updateLoadingProgress(msg.step, msg.progress, msg.detail);
            }
        }

        // If we got here without a done message, fall back to JSON endpoint
        throw new Error('Stream ended without results');
    } catch (err) {
        // Stop the watchdog before the fallback runs, so its deadline cannot
        // abort a fallback request that is still making progress.
        clearIdleTimer();
        if (stalled) {
            hideLoading();
            showError('The connection stalled and the audit stopped responding. Please check your network and try again.');
            return;
        }
        if (err.name === 'AbortError') return;
        if (err.fromServer) {
            hideLoading();
            showError(err.message);
            return;
        }
        console.error('SSE audit error:', err);
        // Fall back to the regular JSON endpoint
        try {
            let auditUrl = `${API_BASE}/audit?domain=${encodeURIComponent(domain)}`;
            if (selectorVal) auditUrl += `&selector=${encodeURIComponent(selectorVal)}`;
            if (currentScope && currentScope !== 'complete') auditUrl += `&scope=${encodeURIComponent(currentScope)}`;
            if (rerun) auditUrl += '&fresh=1';
            const resp = await fetch(auditUrl, { signal });
            if (!resp.ok) {
                const fallbackErr = await resp.json().catch(() => ({}));
                throw new Error(fallbackErr.detail || `Audit failed (HTTP ${resp.status})`);
            }
            const data = await resp.json();
            renderResults(data, selectorVal);
        } catch (fallbackErr) {
            if (fallbackErr.name === 'AbortError') return;
            console.error('Fallback audit error:', fallbackErr);
            hideLoading();
            showError(fallbackErr.message || 'Audit failed. Please check the domain and try again.');
        }
    } finally {
        clearIdleTimer();
        // Only retire the state this call owns. A Recent chip or a subdomain
        // Audit button can start a new audit while this one is still unwinding,
        // and that newer call has already claimed auditController.
        if (auditController === controller) {
            auditController = null;
            auditInFlight = false;
        }
    }
}

// ============================================================
// Loading / Error
// ============================================================

// Map backend step names to friendly status messages
const STEP_MESSAGES = {
    'Tree Walk': 'Resolving DNS records...',
    'DMARC': 'Checking DMARC policy...',
    'MX': 'Checking MX records...',
    'SPF': 'Analyzing SPF configuration...',
    'MTA-STS': 'Validating MTA-STS...',
    'TLS-RPT': 'Checking TLS-RPT...',
    'BIMI': 'Looking for BIMI record...',
    'DNSSEC': 'Verifying DNSSEC chain...',
    'CAA': 'Checking CAA records...',
    'Nameservers': 'Checking nameservers...',
    'DANE': 'Checking DANE TLSA records...',
    'DKIM': 'Discovering DKIM selectors...',
    'Certificate Transparency': 'Querying certificate transparency logs...',
    'Vendor Fingerprinting': 'Fingerprinting email services...',
    'Scoring': 'Finalizing audit...',
};

function showLoading() {
    // Compact the input section so the progress bar is above the fold
    document.querySelector('.audit-input-section')?.classList.add('compact');

    loadingSection.style.display = 'block';
    const card = loadingSection.querySelector('.loading-card');
    // The static markup declares the progressbar role and the live region.
    // Rebuilding the card here throws them away unless the template repeats
    // them, which is how screen reader users got silence for the whole audit.
    card.innerHTML = `
        <div class="loading-bar-track" role="progressbar" aria-valuenow="0"
             aria-valuemin="0" aria-valuemax="100" aria-label="Audit progress">
            <div class="loading-bar-fill" id="loading-bar"></div>
        </div>
        <div class="loading-status" id="loading-status" aria-live="polite">Starting audit...</div>
    `;
    resultsSection.style.display = 'none';
    document.body.classList.remove('showing-results');
    // aria-disabled, not disabled: a browser blurs a disabled button, so a
    // keyboard user who pressed Run Audit was dropped to the page body for
    // the rest of the visit. The submit handler's auditInFlight guard is what
    // stops a second audit.
    auditBtn.setAttribute('aria-disabled', 'true');
    auditBtn.classList.add('is-loading');

    const bar = document.getElementById('loading-bar');
    if (bar) bar.style.width = '0%';

    // Top progress bar
    let topBar = document.querySelector('.top-progress-bar');
    if (!topBar) {
        topBar = document.createElement('div');
        topBar.className = 'top-progress-bar';
        document.body.appendChild(topBar);
    }
    topBar.classList.remove('complete');
    topBar.style.width = '0%';
    topBar.style.opacity = '1';

    // Scroll so the loading bar is visible
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
}

function updateLoadingProgress(step, progressPct, detail) {
    const bar = document.getElementById('loading-bar');
    const status = document.getElementById('loading-status');
    const pct = Math.min(progressPct, 97);
    if (bar) bar.style.width = pct + '%';
    const track = bar?.closest('.loading-bar-track');
    if (track) track.setAttribute('aria-valuenow', Math.round(pct));
    let text = STEP_MESSAGES[step] || `Checking ${step}...`;
    if (detail) text += ` (${detail})`;
    if (status) status.textContent = text;
    const topBar = document.querySelector('.top-progress-bar');
    if (topBar) topBar.style.width = pct + '%';
}

function hideLoading() {
    loadingSection.style.display = 'none';
    auditBtn.removeAttribute('aria-disabled');
    auditBtn.classList.remove('is-loading');
}

function hideResults() {
    resultsSection.style.display = 'none';
    document.body.classList.remove('showing-results');
}

function showError(message, kind = '') {
    document.title = DEFAULT_TITLE;
    // The address bar follows what is on screen. Left on the last good
    // result, a reload or a copied link showed another domain's audit; now a
    // reload asks for the failed domain again.
    if (auditDomain) {
        const url = new URL(window.location);
        url.searchParams.set('d', auditDomain);
        url.searchParams.set('scope', currentScope);
        const sel = document.getElementById('selector-input')?.value?.trim() || '';
        if (sel) url.searchParams.set('sel', sel);
        else url.searchParams.delete('sel');
        url.hash = '';
        window.history.replaceState({}, '', url);
    }
    // Clear the top progress bar. Left at its partial width it reads as
    // "still loading" next to the error card.
    const topBar = document.querySelector('.top-progress-bar');
    if (topBar) {
        topBar.classList.remove('complete');
        topBar.style.width = '0%';
        topBar.style.opacity = '0';
    }
    loadingSection.style.display = 'block';
    const card = loadingSection.querySelector('.loading-card');
    // role="alert" so the failure is announced. This card replaces the polite
    // live region the progress card carried, so without it the audit simply
    // stops talking.
    // A name that does not exist is a typo to fix, not a failure: no red
    // "Audit Failed", and no Try Again, which would run the same name.
    if (kind === 'domain_not_found') {
        card.innerHTML = `
            <div class="error-title error-title-neutral">Domain not found</div>
            <div class="error-message" role="alert">${escapeHtml(message)}</div>
        `;
        domainInput.focus();
        domainInput.select();
        return;
    }
    card.innerHTML = `
        <div class="error-title">Audit Failed</div>
        <div class="error-message" role="alert">${escapeHtml(message)}</div>
        <button class="error-retry" id="retry-btn">Try Again</button>
    `;
    document.getElementById('retry-btn').addEventListener('click', () => {
        const domain = normalizeDomain(domainInput.value.trim());
        if (domain) { runAudit(domain); } else { location.reload(); }
    });
}

// ============================================================
// Render results
// ============================================================

function _resultScope(data) {
    return (data && data.scope) || currentScope || 'complete';
}

function renderResults(data, selector = '') {
    // Set together, so the PDF never pairs one audit's domain with another
    // run's selector.
    lastAuditData = data;
    lastAuditSelector = selector;
    // The spec toggle renders with RFC 9989 active on every audit, so the
    // mode it tracks has to start there too, or the first click after a
    // previous audit's RFC 7489 choice is swallowed as a no-op.
    _specMode = 'dmarcbis';

    // Handle preflight / server errors returned inside the result object
    if (data.error && data.error_message) {
        hideLoading();
        showError(data.error_message, data.error);
        return;
    }

    // Finish loading animation
    const bar = document.getElementById('loading-bar');
    const status = document.getElementById('loading-status');
    if (bar) bar.style.width = '100%';
    if (status) status.textContent = 'Complete';
    const topBar = document.querySelector('.top-progress-bar');
    if (topBar) topBar.classList.add('complete');

    // The scope the data was audited for, not whichever scope button is
    // selected now: clicking another scope mid-audit made the tiles, the
    // share text, the URL and the PDF link describe different runs.
    const scopeAtRender = _resultScope(data);
    // The pills show the question these results answer. A pill clicked
    // while the audit ran used to stay lit over results for another scope.
    if (Object.prototype.hasOwnProperty.call(SCOPE_CHECKS, scopeAtRender)) {
        setActiveScope(scopeAtRender);
    }
    // An audit started inside the next 300 ms owns the page: this timer must
    // not hide its loading state and show these older results over it.
    const renderSeq = auditSeq;
    setTimeout(() => {
        if (renderSeq !== auditSeq) return;
        hideLoading();
        resultsSection.style.display = 'block';
        document.body.classList.add('showing-results');

        // Compact the input section so results are visible above the fold
        document.querySelector('.audit-input-section')?.classList.add('compact');

        // Scroll to top of results, unless the URL names a card: a
        // #check-dmarc link from a report or a shared URL opens that card
        // and lands on it instead of on the top of the list.
        const hashId = (window.location.hash || '').replace(/^#/, '');
        if (hashId && document.getElementById(hashId)) {
            // The section's fade and the cards' entrance start at an 8px and
            // a 12px offset, so a scroll aimed now lands 20px short and the
            // card sits under the sticky header. A reader jumping to a card
            // does not need the entrance; end it first.
            resultsSection.getAnimations({ subtree: true })
                .filter(a => ['fadeIn', 'cardEntrance'].includes(a.animationName))
                .forEach(a => a.finish());
            openCard(hashId);
        } else {
            // Clear the sticky header, or it covers the domain line and the
            // PDF, Export and Share buttons the scroll was meant to show.
            const headerH = document.querySelector('.site-header')?.offsetHeight || 0;
            const y = resultsSection.getBoundingClientRect().top + window.pageYOffset - headerH - 12;
            window.scrollTo({ top: y, behavior: scrollBehavior() });
        }

        // Update URL for sharing
        const url = new URL(window.location);
        url.searchParams.set('d', data.domain);
        url.searchParams.set('scope', scopeAtRender);
        // This render's selector, not the one a link opened with.
        if (selector) url.searchParams.set('sel', selector);
        else url.searchParams.delete('sel');
        // A #check-* hash is read once, above. Left in the URL it opened the
        // same card on every later audit of another domain.
        url.hash = '';
        window.history.replaceState({}, '', url);
    }, 300);

    // Domain banner
    document.getElementById('result-domain').textContent = data.domain;

    // Timestamp + duration
    // The API's own timing when it sent one. A cached result arrives in
    // milliseconds, so the client-side clock read 0.0s for it.
    const auditDuration = (typeof data.elapsed_seconds === 'number'
        ? data.elapsed_seconds : (performance.now() - auditStartTime) / 1000).toFixed(1);
    const auditedAt = data.audited_at ? new Date(data.audited_at) : null;
    const now = (auditedAt && !isNaN(auditedAt)) ? auditedAt : new Date();
    const tsText = now.toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' })
        + ' ' + now.toLocaleTimeString('en-US', { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' });
    const tsEl = document.getElementById('result-timestamp');
    tsEl.textContent = `${tsText}  \u00b7  ${auditDuration}s`;
    // A result the server answered from memory says so and offers a new run.
    if (data._cached || data.cached) {
        const mins = Math.max(0, Math.round((Date.now() - now.getTime()) / 60000));
        const age = mins < 1 ? 'under a minute' : (mins === 1 ? '1 minute' : `${mins} minutes`);
        const note = document.createElement('span');
        note.className = 'audit-cached-note';
        note.append(`  \u00b7  Saved result from ${age} ago. `);
        const again = document.createElement('button');
        again.type = 'button';
        again.className = 'rtc-rerun';
        again.textContent = 'Run it again';
        again.addEventListener('click', () => runAudit(data.domain));
        note.append(again);
        tsEl.append(note);
    }

    // Prompt 2: Record to recent audits in localStorage
    _recordRecentAudit(data.domain);

    // -- Gmail, Yahoo and Microsoft sender requirements, closed, under What to do --
    renderRequirements(data);

    // -- What changed since this browser last audited the domain --
    renderRecheck(data);

    // -- A Certificate Transparency card that came back Not checked --
    scheduleCtRetry(data);

    // -- Executive Summary (Prompt 16) -- render at the very top --
    _execSummary = data.executive_summary || null;
    const esSlot = document.getElementById('executive-summary-slot');
    const techSlot = document.getElementById('tech-summary-slot');
    if (esSlot) {
        if (data.executive_summary) {
            const es = renderExecutiveSummary(data.executive_summary, data.security_roadmap);
            esSlot.innerHTML = es.box;
            esSlot.style.display = 'block';
            if (techSlot) {
                techSlot.innerHTML = es.tech;
                // Panel shortcuts open the DMARC card around their target.
                techSlot.querySelectorAll('[data-scroll-to]').forEach(btn => {
                    btn.addEventListener('click', () => openCard(btn.dataset.scrollTo));
                });
                // Technical summary starts closed on every audit.
                techSlot.querySelectorAll('.es-tech-toggle').forEach(wireDisclosure);
            }
        } else {
            esSlot.innerHTML = '';
            esSlot.style.display = 'none';
            if (techSlot) techSlot.innerHTML = '';
        }
    }

    // -- Advisories banner (www subdomain, partial results, etc.) --
    const existingAdvisories = document.getElementById('advisories-banner');
    if (existingAdvisories) existingAdvisories.remove();
    if (data.advisories && data.advisories.length > 0) {
        const advBanner = document.createElement('div');
        advBanner.id = 'advisories-banner';
        advBanner.className = 'advisories-banner';
        advBanner.innerHTML = data.advisories.map(a => {
            const cls = a.type === 'warning' ? 'advisory-warning' : 'advisory-info';
            return `<div class="advisory ${cls}">
                <strong>${escapeHtml(a.title)}</strong>
                <span>${escapeHtml(a.message)}</span>
            </div>`;
        }).join('');
        // Insert above the status line and the cards
        const summaryGrid = document.getElementById('summary-grid');
        summaryGrid.parentNode.insertBefore(advBanner, summaryGrid);
    }

    // -- Filter checks by scope --
    let checks = data.checks || [];
    const scopeFilter = SCOPE_CHECKS[_resultScope(data)];
    if (scopeFilter) {
        checks = checks.filter(c => {
            const name = (c.name || '').toUpperCase();
            return scopeFilter.some(s => name.includes(s.toUpperCase()));
        });
    }

    // -- Group into the three areas (Doc 101); each area sorts its own
    // cards. `checks` takes the page order, which the plan rows and the
    // card numbering below read. --
    const areaGroups = groupChecksByArea(checks);
    checks = areaGroups.flatMap(g => g.checks);

    // Summary counts (scoped)
    const counts = statusCounts(checks);
    const warnCount = counts.warn;
    const failCount = counts.fail;
    const unavailableCount = counts.unavailable;

    document.getElementById('summary-pass').textContent = counts.pass;
    document.getElementById('summary-warn').textContent = warnCount;
    document.getElementById('summary-fail').textContent = failCount;
    document.getElementById('summary-absent').textContent = counts.absent;
    document.getElementById('summary-na').textContent = counts.not_applicable;
    document.getElementById('summary-na-card')
        .classList.toggle('is-hidden', counts.not_applicable === 0);
    document.getElementById('summary-unavailable').textContent = unavailableCount;
    document.getElementById('summary-unavailable-card')
        .classList.toggle('is-hidden', unavailableCount === 0);

    // Prompt 26: quiet contact note. Doc 90 adds a second variant for a clean
    // audit of a domain that sends mail; a defensive domain, a null MX or a
    // null SPF record (v=spf1 -all) gets none.
    const signals = data.defensive_signals || [];
    const sendsMail = !data.defensive_dns &&
        !signals.includes('null_mx') && !signals.includes('null_spf');
    // Work the Sender Map shows counts as something to change, so the note
    // does not say "No problems found" under a map that says "Needs setup".
    _renderContactNote(failCount, warnCount, unavailableCount, sendsMail);
    const mapOpen = senderMapOpenParts(data).reduce((n, p) => n + p.count, 0);
    if (mapOpen && !failCount && !warnCount) _renderContactNote(0, mapOpen, unavailableCount, sendsMail);

    document.title = auditTabTitle(counts, data.domain);

    // Doc 92: the card list is the technical layer, and says how many checks
    // it holds.
    // The section starts closed when the plan has something to fix: the
    // fixes come first. When the plan holds nothing but optional extras, the
    // checks are the answer, so it starts open and the reader sees each one
    // with its status. The toggle says how many checks are behind it.
    _techCheckCount = checks.length;
    const planItems = (data.security_roadmap && data.security_roadmap.items) || [];
    setTechOpen(checks.length > 0 && !planItems.some(i => !isOptionalPlanItem(i)));

    // -- Authentication Resilience --
    // No longer a panel of its own at the top of the page: it restated the
    // SPF, DKIM and DMARC cards a screen below it. The mechanisms table is a
    // section inside the DMARC card's Details, and the risk sentence is the
    // "why it matters" of the DMARC plan row when the policy is p=none.
    // data.resilience is unchanged in the API response.

    // -- Priorities: the one prioritized list, from the roadmap --
    const prioritySection = document.getElementById('priority-section');
    const priorityList = document.getElementById('priority-list');
    const rm = data.security_roadmap;
    if (rm && rm.items && rm.items.length > 0) {
        prioritySection.style.display = 'block';
        // The headline above already lists these counts as buttons; the
        // heading repeats them only when the headline has none to show.
        const headlineCounts = document.querySelector('#executive-summary-slot .es-count[data-plan-tier]');
        document.getElementById('priority-summary').textContent = headlineCounts ? '' : priorityTierSummary(rm);
        // With a records block, the DNS host's click path moves down to sit
        // directly above it; with none it stays above the plan, as before.
        const recordsBlock = renderChangeSet(rm.change_set, data.dns_host, rm.staged_path);
        priorityList.innerHTML = (recordsBlock ? '' : renderDnsHost(data.dns_host))
            + renderPriorities(rm, checks, data.resilience, data.dns_host)
            + recordsBlock;
        wireChangeSet(priorityList, data);
        // The row opens; the link into the card is a control inside it.
        priorityList.querySelectorAll('.priority-head').forEach(head => {
            const body = document.getElementById(head.getAttribute('aria-controls'));
            const toggle = () => {
                const open = !body.classList.toggle('is-hidden');
                head.setAttribute('aria-expanded', open ? 'true' : 'false');
                const cue = head.querySelector('.priority-cue');
                if (cue) cue.textContent = open ? 'Hide fix' : 'Show fix';
            };
            head.addEventListener('click', toggle);
            head.addEventListener('keydown', ev => {
                if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); toggle(); }
            });
        });
        // Optional extras sit closed at the end of the list.
        priorityList.querySelectorAll('.plan-optional-toggle').forEach(wireDisclosure);
        priorityList.querySelectorAll('[data-scroll-to]').forEach(el => {
            el.addEventListener('click', ev => {
                ev.stopPropagation();
                openCard(el.dataset.scrollTo);
            });
        });
        priorityList.querySelectorAll('.copy-btn').forEach(btn => {
            btn.addEventListener('click', ev => {
                ev.stopPropagation();
                const block = btn.closest('.record-block');
                _copyToClipboard(block?.querySelector('.record-text')?.textContent || '', btn, 'Copy');
            });
        });
        // Each count in the headline goes to its first row and opens it.
        document.querySelectorAll('#executive-summary [data-plan-tier]').forEach(btn => {
            btn.addEventListener('click', () => openPlanTier(btn.dataset.planTier));
        });
    } else {
        priorityList.innerHTML = '';
        prioritySection.style.display = 'none';
    }

    // -- Result cards (sorted; every card starts collapsed) --
    const resultsList = document.getElementById('results-list');
    resultsList.innerHTML = '';

    // The Defensive DNS signals are part of the short answer at the top
    // (renderExecutiveSummary), not a box of their own above the cards.

    // -- Anomalies ("What's Unusual") --
    const anomaliesSection = document.getElementById('anomalies-section');
    const anomaliesList = document.getElementById('anomalies-list');
    anomaliesList.innerHTML = '';

    // Doc 92: an item the plan already covers is said there, with the
    // record to paste, so it is not said again here.
    const planProtocols = new Set(((rm && rm.items) || []).map(i => i.protocol));
    const anomalies = (data.anomalies || []).filter(a =>
        !planProtocols.has(a.protocol || ANOMALY_PROTOCOL[a.title]));
    if (anomalies.length > 0) {
        anomaliesSection.style.display = 'block';
        anomalies.forEach(a => {
            const sevClass = { critical: 'fail', high: 'warn', medium: 'info' }[a.severity] || 'info';
            const sevLabel = { critical: 'Critical', high: 'High', medium: 'Medium' }[a.severity] || escapeHtml(a.severity);
            const item = document.createElement('div');
            item.className = `anomaly-card anomaly-${sevClass}`;
            item.innerHTML = `
                <div class="anomaly-top">
                    <span class="${tagClass(a.severity)}">${sevLabel}</span>
                    <span class="anomaly-title">${escapeHtml(a.title)}</span>
                </div>
                <div class="anomaly-desc">${escapeHtml(a.description)}</div>
                ${a.recommendation ? `<div class="anomaly-rec">${escapeHtml(a.recommendation)}</div>` : ''}
            `;
            anomaliesList.appendChild(item);
        });
    } else {
        anomaliesSection.style.display = 'none';
    }

    // Every card is built here, not lazily. Deferring the cards below the
    // fold to an IntersectionObserver saved 274 nodes out of 1585 and about
    // 80 KB of heap, at a scripting cost of about 10.6ms on a 4x-throttled
    // phone, and it broke four things that all read the DOM: Expand All and
    // Copy All Records silently skipped the cards that had not been built,
    // find-in-page could not find the DNSSEC finding on a page reporting
    // DNSSEC (the word itself appears at scroll 0, in the marketing
    // subtitle), and a screen reader met eight empty boxes. A card that
    // exists only after you scroll past it is not in the document.
    // Doc 101: one section per area, an h3 under the results heading. The
    // card ids are unchanged, so every #check-* link still finds its card.
    const areaLists = new Map();
    areaGroups.forEach(g => {
        const section = document.createElement('section');
        section.className = 'check-area';
        section.id = `area-${g.key}`;
        section.setAttribute('aria-labelledby', `area-${g.key}-heading`);
        const counts = statusCounts(g.checks);
        // The tally behind the status line, for tests and anyone reading the DOM.
        section.dataset.counts = JSON.stringify(counts);
        section.innerHTML = `
            <h3 class="check-area-heading" id="area-${g.key}-heading">
                <span class="check-area-title">${escapeHtml(g.area.heading)}</span>
                <span class="check-area-count">${escapeHtml(areaStatusText(counts))}</span>
            </h3>
            <p class="check-area-lead">${escapeHtml(g.area.lead)}</p>
            <div class="check-area-list"></div>`;
        resultsList.appendChild(section);
        const list = section.querySelector('.check-area-list');
        g.checks.forEach(c => areaLists.set(c, list));
    });
    checks.forEach((check, i) => {
        // Attach tree walk + DMARC eval + subdomain audit data to the DMARC check
        if ((check.name || '').toUpperCase().includes('DMARC') && data.tree_walk) {
            check._tree_walk = data.tree_walk;
        }
        if ((check.name || '').toUpperCase().includes('DMARC') && data.dmarc_eval) {
            check._dmarc_eval = data.dmarc_eval;
        }
        if ((check.name || '').toUpperCase().includes('DMARC') && data.subdomain_audit) {
            check._subdomain_audit = data.subdomain_audit;
        }
        // Attach SPF execution trace + tree to the SPF check
        if ((check.name || '').toUpperCase() === 'SPF' && data.spf_execution) {
            check._spf_execution = data.spf_execution;
        }
        if ((check.name || '').toUpperCase() === 'SPF' && data.spf_tree) {
            check._spf_tree = data.spf_tree;
        }
        // Attach report chain to DMARC check
        if ((check.name || '').toUpperCase().includes('DMARC') && data.report_chain) {
            check._report_chain = data.report_chain;
        }
        // Authentication resilience, which used to have a panel of its own
        // above the cards it restates.
        if ((check.name || '').toUpperCase().includes('DMARC') && data.resilience) {
            check._resilience = data.resilience;
        }
        // Attach change detection history to each check card
        if (data.change_detection && data.change_detection.changes) {
            // The server names the card each change belongs on. Matching
            // the record type against the card name left "mx" off "MX Records".
            const relevant = data.change_detection.changes.filter(c => c.card === check.name);
            if (relevant.length > 0) {
                check._change_history = relevant;
            }
            // First audit message
            if (data.change_detection.status === 'first_audit') {
                check._change_status = 'first_audit';
            }
        }
        // Attach consistency findings to each check card
        if (data.consistency_findings) {
            const checkName = check.name || '';
            const relevant = data.consistency_findings.filter(f => f.protocol === checkName);
            if (relevant.length > 0) {
                check._consistency_findings = relevant;
            }
        }

        areaLists.get(check).appendChild(createResultCard(check, i));
    });

    // Draft standards (APRF): informational cards from their own list, never
    // from data.checks, so statusCounts, the tiles, the heading count and the
    // share text cannot see them.
    const draftSection = document.getElementById('draft-standards-section');
    const draftList = document.getElementById('draft-standards-list');
    draftList.innerHTML = '';
    const drafts = data.draft_standards || [];
    drafts.forEach((card, i) => draftList.appendChild(
        card.collapsed_line ? createDraftLine(card) : createResultCard(card, checks.length + i)));
    draftSection.classList.toggle('is-hidden', drafts.length === 0);
    scheduleClampCheck(document.getElementById('results-section') || document);

    // Every card renders collapsed, so the button offers Expand All. It has
    // to say what the next click will do.
    syncToggleAllLabel();

    // Vendors
    const vendorsSection = document.getElementById('vendors-section');
    const vendorsGrid = document.getElementById('vendors-grid');
    vendorsGrid.innerHTML = '';

    // The sender map did not finish: say so, like a card whose lookup did
    // not complete, rather than show an empty list that reads as "none".
    const vendorsUnchecked = data.vendors_status === 'unavailable';
    const hasVendors = vendorsUnchecked || !!(data.vendors && data.vendors.length > 0);
    if (vendorsUnchecked) {
        vendorsSection.style.display = 'block';
        const note = document.createElement('p');
        note.className = 'vendors-unchecked';
        note.textContent = data.vendors_reason === 'queries_dropped' ? VENDORS_DROPPED : VENDORS_UNCHECKED;
        vendorsGrid.appendChild(note);
    } else if (hasVendors) {
        vendorsSection.style.display = 'block';
        data.vendors.forEach(v => {
            const card = document.createElement('div');
            card.className = 'vendor-card';
            // SPF authorizes a vendor to send as this domain (outbound); MX
            // names who receives its mail (inbound). Naming the vendor
            // alone reads as "handles your mail" when it may be one side.
            const via = (v.sources && v.sources.length) ? v.sources.join(', ') : '';
            // Found only as a report address or a verification token: say
            // what it is, not "detected".
            const detail = v.role === 'reporting'
                ? `Receives your ${escapeHtml(via || 'reports')}. A reporting service, not a sender.`
                : v.role === 'account'
                ? `A trace of an account (${escapeHtml(via || 'TXT')}), with nothing set up to send through it.`
                : v.detected_via
                ? `Detected via ${escapeHtml(via || 'SPF/MX')} (${escapeHtml(v.detected_via)})`
                : via ? `Detected via ${escapeHtml(via)}` : 'Detected via DNS records';
            const tier = v.role === 'reporting' ? 'Reporting service' : (v.tier || '');
            // The record that names the service, the one that set its tier.
            const record = (v.signals && v.signals.length) ? v.signals[0].record : '';
            card.innerHTML = `
                <div class="vendor-name">${escapeHtml(v.name)}${tier ? ` <span class="tag vendor-tier">${escapeHtml(tier)}</span>` : ''}</div>
                <div class="vendor-confidence">${detail}</div>
                ${record ? `<code class="vendor-record">${escapeHtml(record)}</code>` : ''}
                ${(v.missing || []).map(m => `<div class="vendor-missing">${escapeHtml(m)}</div>`).join('')}
            `;
            vendorsGrid.appendChild(card);
        });
    } else {
        vendorsSection.style.display = 'none';
    }

    // Provider Intelligence
    const hasPlatform = renderProviderIntelligence(data.provider_intelligence);

    // Doc 92: both lists sit in one closed section, "Services found in your
    // DNS", which shows only when one of them has something in it.
    const servicesSection = document.getElementById('services-section');
    const servicesBody = document.getElementById('services-body');
    if (servicesSection && servicesBody && servicesToggle) {
        servicesSection.classList.toggle('is-hidden', !(hasVendors || hasPlatform));
        // Who sends as you asks this question, so the list is the answer:
        // open, and placed right under the plan. Other scopes keep it
        // closed at the end of the page.
        const sendersView = _resultScope(data) === 'senders';
        // With the map drawn, the vendor cards would repeat it: the map is
        // the answer and the section keeps only the platform guidance,
        // closed at the end as on the other scopes.
        const mapDrawn = renderSenderMap(data);
        const vendorsBlock = document.getElementById('vendors-section');
        if (vendorsBlock && mapDrawn) vendorsBlock.style.display = 'none';
        if (mapDrawn) servicesSection.classList.toggle('is-hidden', !hasPlatform);
        placeServicesSection(servicesSection, sendersView && !mapDrawn);
        setDisclosure(servicesToggle, servicesBody, sendersView && !mapDrawn);
    }

    // Share button with dropdown
    _initShareDropdown();

    // "Run another audit" + CSV export buttons at bottom of results (Prompts 9, 15)
    let runAnother = document.getElementById('run-another-btn');
    if (!runAnother) {
        runAnother = document.createElement('div');
        runAnother.id = 'run-another-btn';
        runAnother.className = 'run-another';
        runAnother.innerHTML = `
            <div class="run-another-inner">
                <button class="audit-btn run-another-btn" type="button" title="Press R to reset and start a new audit">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
                         stroke-linecap="round" stroke-linejoin="round" width="16" height="16">
                        <polyline points="23 4 23 10 17 10"/>
                        <path d="M20.49 15a9 9 0 1 1-2.12-9.36L23 10"/>
                    </svg>
                    <span>Run Another Audit</span>
                </button>
            </div>
        `;
        resultsSection.appendChild(runAnother);
        runAnother.querySelector('.run-another-btn').addEventListener('click', _resetAndFocusInput);
    }
}

// ============================================================
// Sender Map (2026-10-25): Who sends as you, drawn
// ============================================================

// The domain sits in the middle and every service Sendermap found sits
// around it. A line's style says how sure the map is, a node's colour says
// whether the service's own setup is complete, and selecting a node shows
// the records behind it. Below 640px the same nodes stack as a list.
const SMAP_RECORDS = { spf: 'SPF', dkim: 'DKIM', mx: 'MX', return_path: 'Return path', tracking: 'Tracking' };
const SMAP_TIER_ORDER = ['In use', 'Configured', 'Likely', 'Account only'];

// The risk findings that cite one of this service's own records (name, type
// and value: the apex name is shared by every service there).
const _smapEvKey = e => `${e.name}|${e.rtype}|${e.value}`;
const _smapOwnKeys = svcs => new Set(svcs.flatMap(s => s.claims || []).map(c => c.evidence).filter(Boolean).map(_smapEvKey));
function serviceFindings(svc, map) {
    const own = _smapOwnKeys([svc]);
    return ((map && map.findings) || []).filter(f =>
        (f.evidence || []).some(e => own.has(_smapEvKey(e))));
}

// Risks and warnings that cite no service's records, such as an SPF include
// of a name with no SPF record. No node would show them, so they sit above
// the map. Notes stay out: they inform, and repeat what the nodes show.
function domainFindings(map) {
    const own = _smapOwnKeys((map && map.services) || []);
    return ((map && map.findings) || []).filter(f => f.severity !== 'note' &&
        !(f.evidence || []).some(e => own.has(_smapEvKey(e))));
}

function senderMapNodes(map) {
    const services = (map && map.services) || [];
    const nodes = services.map((svc, i) => {
        const items = (svc.setups || []).flatMap(st => st.items || [])
            .filter(it => it.need !== 'none');
        const missing = items.filter(it => it.need === 'required' && it.state === 'missing');
        // A record of its own that anyone could take over (a DKIM alias to
        // a name with no key) is not "Set up", however complete the rest is.
        const risky = serviceFindings(svc, map).some(f => f.severity === 'risk');
        let state;
        if (svc.role === 'reporting') state = 'reporting';
        else if (svc.tier === 'Account only') state = 'account';
        else if (missing.length) state = 'missing';
        else if (risky) state = 'risk';
        else if (items.some(it => it.need === 'required' && it.state === 'present')) state = 'ready';
        else state = 'unverified';
        return { id: `smap-node-${i}`, svc, items, missing, state };
    });
    const rank = n => n.state === 'reporting' ? 99
        : (SMAP_TIER_ORDER.indexOf(n.svc.tier) + 1 || 50);
    return nodes.sort((a, b) => rank(a) - rank(b));
}

// What the map shows as still to do, in the words of its legend: services
// with a required record missing, services with a risk on a record of their
// own, and risks or warnings no service claims. The headline and the closing
// note read this, so they cannot say "Nothing to fix" around a map that
// says "Needs setup". Empty when the map is not drawn (renderSenderMap).
function senderMapOpenParts(data) {
    const map = data && data.sendermap;
    if (_resultScope(data) !== 'senders' || !map || !(map.services || []).length) return [];
    const nodes = senderMapNodes(map);
    const missing = nodes.filter(n => n.state === 'missing').length;
    const risk = nodes.filter(n => n.state === 'risk').length;
    const across = domainFindings(map).length;
    const parts = [];
    if (missing) parts.push({ jump: 'missing', count: missing, text: `${missing} ${missing === 1 ? 'service needs' : 'services need'} setup` });
    if (risk) parts.push({ jump: 'risk', count: risk, text: `${risk} ${risk === 1 ? 'service has' : 'services have'} a risk` });
    if (across) parts.push({ jump: 'domain', count: across, text: `${across} to check across the domain` });
    return parts;
}

// A count in the headline goes to the map and opens the first service in
// that state; the domain count goes to the list above the map.
function openSenderMapPart(jump) {
    const slot = document.getElementById('sender-map-slot');
    if (!slot) return;
    const target = jump === 'domain'
        ? slot.querySelector('.smap-domain-findings')
        : slot.querySelector(`.smap-node.smap-${jump}`);
    if (!target) return;
    if (jump !== 'domain') { target.click(); target.focus({ preventScroll: true }); }
    const headerH = document.querySelector('.site-header')?.offsetHeight || 0;
    const y = slot.getBoundingClientRect().top + window.pageYOffset - headerH - 12;
    window.scrollTo({ top: y, behavior: scrollBehavior() });
}

const SMAP_STATE_WORD = {
    ready: 'Set up', missing: 'Needs setup', risk: 'Has a risk', unverified: 'Found by name',
    account: 'Account only', reporting: 'Gets your reports',
};

function _smapBadges(node) {
    // An account-only or reporting service is not set up to send, so its
    // records are not a checklist it is failing.
    if (!['ready', 'missing', 'risk', 'unverified'].includes(node.state)) return '';
    const seen = new Set();
    return node.items.filter(it => {
        if (seen.has(it.record)) return false;
        seen.add(it.record);
        return true;
    }).map(it => {
        const st = it.state === 'present' ? 'ok' : it.state === 'missing' ? 'missing' : 'unknown';
        const label = SMAP_RECORDS[it.record] || it.record;
        const word = st === 'ok' ? 'in place' : st === 'missing' ? 'missing' : 'not checked';
        // Not by colour alone (WCAG 1.4.1): a tick, a cross or a slash shows
        // the state, and the hidden word puts it in the button's name, which
        // a title attribute never reached.
        const glyph = st === 'ok' ? ICON.pass : st === 'missing' ? ICON.fail : ICON.unavailable;
        return `<span class="smap-badge smap-badge-${st}" title="${escapeHtml(label)} ${word}">${glyph}${escapeHtml(label)}<span class="sr-only"> ${word}</span></span>`;
    }).join('');
}

function _smapDetail(node, map) {
    const svc = node.svc;
    const findings = serviceFindings(svc, map);
    // One line per kind of evidence: the first record, and how many more.
    const byKind = new Map();
    (svc.claims || []).forEach(c => {
        if (!byKind.has(c.kind)) byKind.set(c.kind, []);
        byKind.get(c.kind).push(c.evidence || {});
    });
    const claims = [...byKind.entries()].map(([kind, evs]) => {
        const ev = evs[0];
        const more = evs.length > 1 ? ` and ${evs.length - 1} more` : '';
        return `<li><span class="smap-claim-kind">${escapeHtml(kind)}${more}</span>
            <code class="smap-claim-rec">${escapeHtml(`${ev.name || ''} ${ev.rtype || ''} ${ev.value || ''}`.trim())}</code></li>`;
    }).join('');
    // Only a service set up to send is missing anything. For an account, the
    // same list says what sending through it would take.
    const sending = ['ready', 'missing', 'risk', 'unverified'].includes(node.state);
    const setup = node.items.map(it => {
        const label = SMAP_RECORDS[it.record] || it.record;
        const need = it.need === 'required' ? 'required' : 'optional';
        const word = it.state === 'present' ? 'In place' : it.state === 'missing' ? 'Missing' : 'Not checked';
        return `<li class="smap-setup-${safeClass(it.state.replace(' ', '_'))}"><strong>${escapeHtml(label)}</strong> (${need}): ${word}${it.state === 'missing' && it.asked ? `. ${sending ? 'Add it at' : 'It would go at'} ${escapeHtml(it.asked.replace(/\b[A-Z]+ at /g, ''))}` : ''}</li>`;
    }).join('');
    const finds = findings.map(f => `<li class="smap-finding-${safeClass(f.severity)}"><strong>${escapeHtml(f.title)}.</strong> ${escapeHtml(f.detail || '')}</li>`).join('');
    return `<div class="smap-detail-head">
            <span class="smap-detail-name">${escapeHtml(svc.name)}</span>
            <span class="smap-detail-cat">${escapeHtml(svc.category || '')}${svc.tier ? ` · ${escapeHtml(svc.tier)}` : ''}</span>
        </div>
        <p class="smap-detail-state">${escapeHtml(SMAP_STATE_WORD[node.state])}${sending && node.missing.length ? `: ${escapeHtml(node.missing.map(m => SMAP_RECORDS[m.record] || m.record).join(', '))} missing` : ''}.</p>
        ${setup ? `<h4 class="smap-detail-sub">${sending ? 'Its setup' : 'If you start sending through it'}</h4><ul class="smap-setup">${setup}</ul>` : ''}
        ${finds ? `<h4 class="smap-detail-sub">Risks</h4><ul class="smap-findings">${finds}</ul>` : ''}
        ${claims ? `<h4 class="smap-detail-sub">How the map found it</h4><ul class="smap-claims">${claims}</ul>` : ''}`;
}

// Sendermap's story ends by naming the lookups this audit leaves off (the
// website, sending subdomains) as "turned off", the words of its command
// line. On this page they read as a setting the visitor can change, so that
// sentence goes. It is the story's last sentence and can hold full stops of
// its own ("crt.sh"), so the cut runs to the end, not to the first stop.
function smapStory(story) {
    return String(story || '').replace(/\s*Not checked:(?=[\s\S]*(?:turned off|--))[\s\S]*$/, '').trim();
}

function renderSenderMap(data) {
    const slot = document.getElementById('sender-map-slot');
    if (!slot) return false;
    const map = data && data.sendermap;
    if (_resultScope(data) !== 'senders' || !map || !(map.services || []).length) {
        slot.innerHTML = '';
        return false;
    }
    const nodes = senderMapNodes(map);
    const counts = nodes.reduce((n, x) => (n[x.state] = (n[x.state] || 0) + 1, n), {});
    const legend = ['ready', 'missing', 'risk', 'unverified', 'account', 'reporting']
        .filter(k => counts[k])
        .map(k => `<span class="smap-legend-item smap-${k}"><span class="smap-dot"></span>${SMAP_STATE_WORD[k]} (${counts[k]})</span>`)
        .join('');
    const domainFinds = domainFindings(map).map(f => `<li class="smap-finding-${safeClass(f.severity)}"><strong>${escapeHtml(f.title)}.</strong> ${escapeHtml(f.detail || '')}</li>`).join('');
    slot.innerHTML = `<section class="smap" aria-labelledby="smap-heading">
        <h2 class="smap-heading" id="smap-heading">Who sends as ${escapeHtml(data.domain)}</h2>
        ${map.story ? `<p class="smap-story">${escapeHtml(smapStory(map.story))}</p>` : ''}
        ${domainFinds ? `<div class="smap-domain-findings"><h3 class="smap-detail-sub">Across the domain</h3><ul class="smap-findings">${domainFinds}</ul></div>` : ''}
        <div class="smap-legend">${legend}</div>
        <div class="smap-canvas">
            <svg class="smap-lines" aria-hidden="true" focusable="false"></svg>
            <div class="smap-hub"><span class="smap-hub-name">${escapeHtml(data.domain)}</span></div>
            ${nodes.map(n => `<button type="button" class="smap-node smap-${n.state} smap-tier-${safeClass((n.svc.tier || 'reporting').toLowerCase().replace(/\s+/g, '-'))}" id="${n.id}" aria-pressed="false" aria-controls="smap-detail">
                <span class="smap-node-name">${escapeHtml(n.svc.name)}</span>
                <span class="smap-node-state">${escapeHtml(SMAP_STATE_WORD[n.state])}</span>
                <span class="smap-badges">${_smapBadges(n)}</span>
            </button>`).join('')}
        </div>
        <div class="smap-detail" id="smap-detail" aria-live="polite">
            <p class="smap-detail-hint">Select a service to see its records and what it still needs.</p>
        </div>
    </section>`;
    const canvas = slot.querySelector('.smap-canvas');
    const detail = slot.querySelector('#smap-detail');
    nodes.forEach(n => {
        const btn = slot.querySelector(`#${n.id}`);
        btn.addEventListener('click', (e) => {
            slot.querySelectorAll('.smap-node').forEach(b => b.setAttribute('aria-pressed', 'false'));
            btn.setAttribute('aria-pressed', 'true');
            detail.innerHTML = _smapDetail(n, map);
            // On a phone the panel is below the whole list: take the reader
            // there when they tap, not when the map opens on its own.
            if (e.isTrusted && window.matchMedia('(max-width: 640px)').matches) {
                detail.scrollIntoView({ behavior: scrollBehavior(), block: 'start' });
            }
        });
    });
    layoutSenderMap(canvas, nodes);
    if (window.ResizeObserver) {
        const ro = new ResizeObserver(() => layoutSenderMap(canvas, nodes));
        ro.observe(canvas);
    }
    // Open on the service that most needs attention, else the first.
    const first = nodes.find(n => n.state === 'risk') || nodes.find(n => n.state === 'missing') || nodes[0];
    if (first) slot.querySelector(`#${first.id}`).click();
    document.querySelectorAll('#executive-summary [data-smap-jump]').forEach(btn => {
        btn.addEventListener('click', () => openSenderMapPart(btn.dataset.smapJump));
    });
    return true;
}

// Positions the nodes on an ellipse around the hub and draws a line to
// each. Done through CSSOM (the CSP refuses style attributes). Below the
// list breakpoint the CSS stacks the nodes and the lines are not drawn.
function layoutSenderMap(canvas, nodes) {
    if (!canvas) return;
    const svg = canvas.querySelector('.smap-lines');
    const hub = canvas.querySelector('.smap-hub');
    const stacked = window.matchMedia('(max-width: 640px)').matches;
    const btns = nodes.map(n => canvas.querySelector(`#${n.id}`));
    if (stacked) {
        canvas.style.height = '';
        [hub, ...btns].forEach(el => { if (el) { el.style.left = ''; el.style.top = ''; } });
        svg.innerHTML = '';
        return;
    }
    const W = canvas.clientWidth;
    const n = nodes.length;
    const rx = Math.max(160, W / 2 - 100);
    const ry = Math.max(140, Math.min(260, 70 + n * 16));
    const H = ry * 2 + 120;
    canvas.style.height = `${H}px`;
    const cx = W / 2, cy = H / 2;
    hub.style.left = `${cx}px`;
    hub.style.top = `${cy}px`;
    let lines = '';
    btns.forEach((el, i) => {
        const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
        const x = cx + rx * Math.cos(a), y = cy + ry * Math.sin(a);
        el.style.left = `${x}px`;
        el.style.top = `${y}px`;
        const node = nodes[i];
        lines += `<line x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}" class="smap-line smap-line-${node.state} smap-line-${safeClass((node.svc.tier || 'reporting').toLowerCase().replace(/\s+/g, '-'))}"/>`;
    });
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    svg.setAttribute('width', W);
    svg.setAttribute('height', H);
    svg.innerHTML = lines;
}

// ============================================================
// Certificate Transparency retry (2026-10-25)
// ============================================================

// crt.sh and Cert Spotter both silent leaves the CT card Not checked. The
// rest of the results do not wait for it: the page asks /api/ct again by
// itself after a pause and swaps the card in place. If that fails too, the
// card offers Try again.
const CT_NAME = 'Certificate Transparency';
const CT_RETRY_DELAY_MS = 15000;
let _ctRetryTimer = null;

function scheduleCtRetry(data) {
    clearTimeout(_ctRetryTimer);
    const ct = (data.checks || []).find(c => c.name === CT_NAME);
    if (!ct || ct.status !== 'unavailable') return;
    _ctRetryTimer = setTimeout(() => retryCt(data, true), CT_RETRY_DELAY_MS);
}

function _ctCardEl() {
    return document.getElementById('check-certificate-transparency');
}

function _ctRetryNote(el, html) {
    if (!el) return;
    let note = el.querySelector('.ct-retry');
    if (!note) {
        note = document.createElement('div');
        note.className = 'ct-retry';
        el.querySelector('.result-header').after(note);
    }
    note.innerHTML = html;
    const btn = note.querySelector('button');
    if (btn) btn.addEventListener('click', () => retryCt(lastAuditData, false));
}

async function retryCt(data, automatic) {
    // A newer audit replaced this one, or the card is gone.
    if (!data || lastAuditData !== data || !_ctCardEl()) return;
    _ctRetryNote(_ctCardEl(), '<p class="ct-retry-text" role="status">Asking the certificate logs again...</p>');
    let card = null;
    try {
        const r = await fetch(`/api/ct?domain=${encodeURIComponent(data.domain)}`);
        if (r.ok) card = await r.json();
    } catch { /* offline or blocked: falls through to Try again */ }
    if (lastAuditData !== data) return;
    if (card && card.name === CT_NAME && card.status !== 'unavailable') {
        const i = data.checks.findIndex(c => c.name === CT_NAME);
        if (i !== -1) data.checks[i] = card;
        const old = _ctCardEl();
        // The swap must not close a card the reader has open, or drop the
        // keyboard focus that was inside it to the top of the page.
        const wasOpen = old.classList.contains('expanded');
        const hadFocus = old.contains(document.activeElement);
        const fresh = createResultCard(card, [...document.querySelectorAll('.result-card')].indexOf(old));
        old.replaceWith(fresh);
        scheduleClampCheck(fresh);
        if (wasOpen) setCardExpanded(fresh, true);
        if (hadFocus) fresh.querySelector('.result-header').focus({ preventScroll: true });
        refreshStatusCounts(data);
        // The summary and plan were built before this answer came in.
        if (card.status === 'warn' || card.status === 'fail') _ctRetryNote(_ctCardEl(), '<p class="ct-retry-text">Checked just now. The summary and plan above were written before this answer. Run the audit again to bring it in.</p>');
        _ctLateNote(card);
        showToast('Certificate Transparency checked');
        return;
    }
    _ctRetryNote(_ctCardEl(),
        '<p class="ct-retry-text">The certificate logs still did not answer. This says nothing about '
        + 'your certificates.</p><button type="button" class="ct-retry-btn">Try again</button>');
}

// The headline and the plan were written by the server before the logs
// answered, and the page cannot rebuild them. When the retried card brings
// something to act on, the headline box says that neither includes it.
function _ctLateNote(card) {
    const slot = document.querySelector('#executive-summary .es-first');
    if (!slot || !['warn', 'fail'].includes(card.status)) return;
    let note = slot.querySelector('.ct-late-note');
    if (!note) {
        note = document.createElement('p');
        note.className = 'es-first-note ct-late-note';
        note.setAttribute('role', 'status');
        slot.appendChild(note);
    }
    note.innerHTML = `The certificate logs answered after this summary and the plan were written, so neither includes the result: ${escapeHtml(card.verdict || card.pill_label || '')}. <button type="button" class="ct-late-open" data-ct-open>Open the Certificate Transparency card</button>`;
    note.querySelector('[data-ct-open]').addEventListener('click', () => openCard('check-certificate-transparency'));
}

// The counters, the tab title and each area's status line, from the checks
// as they are now (after a card was swapped in place).
function refreshStatusCounts(data) {
    const counts = statusCounts(data.checks);
    document.getElementById('summary-pass').textContent = counts.pass;
    document.getElementById('summary-warn').textContent = counts.warn;
    document.getElementById('summary-fail').textContent = counts.fail;
    document.getElementById('summary-absent').textContent = counts.absent;
    document.getElementById('summary-na').textContent = counts.not_applicable;
    document.getElementById('summary-unavailable').textContent = counts.unavailable;
    document.getElementById('summary-unavailable-card')
        .classList.toggle('is-hidden', counts.unavailable === 0);
    document.title = auditTabTitle(counts, data.domain);
    groupChecksByArea([...data.checks]).forEach(g => {
        const section = document.getElementById(`area-${g.key}`);
        if (!section) return;
        const c = statusCounts(g.checks);
        section.dataset.counts = JSON.stringify(c);
        const line = section.querySelector('.check-area-count');
        if (line) line.textContent = areaStatusText(c);
    });
}

// ============================================================
// Recheck (2026-10-25): what changed since your last audit
// ============================================================

// Kept in this browser only (localStorage, like recentAudits): for the last
// ten domain and scope pairs, the card statuses and plan rows of the latest
// audit and the one before it. Re-rendering the same result compares with
// the one before, so a cached result or a re-render does not read as
// "nothing changed".
const RECHECK_KEY = 'auditHistory';
const RECHECK_KEEP = 10;
const RECHECK_WORD = { pass: 'Pass', warn: 'Could be stronger', fail: 'Needs fixing',
                       absent: 'Optional, not set up', unavailable: 'Not checked' };

function _recheckSnapshot(data) {
    const statuses = {};
    (data.checks || []).forEach(c => { if (c.name) statuses[c.plain_name || c.name] = c.status; });
    const actions = ((data.security_roadmap && data.security_roadmap.items) || [])
        .filter(i => !isOptionalPlanItem(i) && i.priority !== 'low')
        // The action ("Publish a DMARC record") reads right under Fixed and
        // New; the plain head describes the problem.
        .map(i => i.action || i.plain_head || '').filter(Boolean);
    return { at: data.audited_at || data.timestamp || '', statuses, actions };
}

function _readRecheck() {
    try {
        const v = JSON.parse(localStorage.getItem(RECHECK_KEY) || '{}');
        return v && typeof v === 'object' && !Array.isArray(v) ? v : {};
    } catch {
        try { localStorage.removeItem(RECHECK_KEY); } catch { /* storage gone */ }
        return {};
    }
}

// Returns the earlier snapshot to compare with, and records this one.
function recheckRemember(data) {
    const key = `${data.domain}|${_resultScope(data)}`;
    const now = _recheckSnapshot(data);
    let before = null;
    try {
        const all = _readRecheck();
        const entry = all[key];
        if (entry && entry.current && entry.current.at === now.at) {
            before = entry.previous || null;
        } else {
            before = entry ? entry.current : null;
            // A check that was not read this time keeps its last known
            // status in storage, so the next run compares with a reading.
            const stored = { ...now, statuses: { ...now.statuses } };
            if (before && before.statuses) {
                Object.keys(stored.statuses).forEach(n => {
                    if (stored.statuses[n] === 'unavailable' && n in before.statuses) {
                        stored.statuses[n] = before.statuses[n];
                    }
                });
            }
            all[key] = { current: stored, previous: before, touched: Date.now() };
            const keys = Object.keys(all).sort((a, b) => (all[b].touched || 0) - (all[a].touched || 0));
            keys.slice(RECHECK_KEEP).forEach(k => delete all[k]);
            localStorage.setItem(RECHECK_KEY, JSON.stringify(all));
        }
    } catch { /* localStorage unavailable: no comparison */ }
    return { before, now };
}

function recheckDiff(before, now) {
    const fixed = before.actions.filter(a => !now.actions.includes(a));
    const added = now.actions.filter(a => !before.actions.includes(a));
    // "Not checked" says the lookup did not complete, nothing about the
    // record, so a move into or out of it is neither better nor worse.
    const moved = Object.keys(now.statuses)
        .filter(n => n in before.statuses && before.statuses[n] !== now.statuses[n])
        .filter(n => before.statuses[n] !== 'unavailable' && now.statuses[n] !== 'unavailable')
        .map(n => ({ name: n, from: before.statuses[n], to: now.statuses[n] }));
    return { fixed, added, moved };
}

function renderRecheck(data) {
    const slot = document.getElementById('recheck-slot');
    if (!slot) return;
    const { before, now } = recheckRemember(data);
    if (!before) { slot.innerHTML = ''; return; }
    const d = recheckDiff(before, now);
    const when = (() => {
        const t = new Date(before.at);
        return isNaN(t) ? 'your last check' : `your last check on ${t.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })}`;
    })();
    const list = (items, cls) => items.length
        ? `<ul class="recheck-list ${cls}">${items.map(i => `<li>${escapeHtml(i)}</li>`).join('')}</ul>` : '';
    const nothing = !d.fixed.length && !d.added.length && !d.moved.length;
    const better = d.moved.filter(m => _recheckRank(m.to) > _recheckRank(m.from));
    const worse = d.moved.filter(m => _recheckRank(m.to) < _recheckRank(m.from));
    const moveLine = m => `${m.name}: ${RECHECK_WORD[m.from] || m.from} to ${RECHECK_WORD[m.to] || m.to}`;
    slot.innerHTML = `<section class="recheck" aria-labelledby="recheck-heading">
        <h2 class="recheck-heading" id="recheck-heading">Since ${escapeHtml(when)}</h2>
        ${nothing ? '<p class="recheck-none">Nothing changed.</p>' : ''}
        ${d.fixed.length ? `<h3 class="recheck-sub recheck-good">Fixed (${d.fixed.length})</h3>${list(d.fixed, 'recheck-fixed')}` : ''}
        ${better.length ? `<h3 class="recheck-sub recheck-good">Better (${better.length})</h3>${list(better.map(moveLine), 'recheck-better')}` : ''}
        ${d.added.length ? `<h3 class="recheck-sub recheck-bad">New (${d.added.length})</h3>${list(d.added, 'recheck-new')}` : ''}
        ${worse.length ? `<h3 class="recheck-sub recheck-bad">Worse (${worse.length})</h3>${list(worse.map(moveLine), 'recheck-worse')}` : ''}
        <p class="recheck-foot">Compared with the last audit you ran here.</p>
    </section>`;
}

function _recheckRank(status) {
    return { fail: 0, warn: 1, unavailable: 1, absent: 2, pass: 3 }[status] ?? 1;
}

// The checklist answers Inbox readiness's question directly, so it shows
// there and on a full audit; the other questions have their own answer.
const REQUIREMENT_SCOPES = ['deliverability', 'complete'];
const REQUIREMENT_STATUS = {
    met: { icon: 'pass', word: 'Met' },
    not_met: { icon: 'fail', word: 'Not met' },
    unknown: { icon: 'unavailable', word: 'Not confirmed' },
    outside_dns: { icon: 'absent', word: 'Not visible in DNS' },
};

function renderRequirements(data) {
    const slot = document.getElementById('requirements-slot');
    if (!slot) return;
    const req = data && data.sender_requirements;
    if (!req || !REQUIREMENT_SCOPES.includes(_resultScope(data))) {
        slot.innerHTML = '';
        return;
    }
    const row = r => {
        const st = REQUIREMENT_STATUS[r.status] || REQUIREMENT_STATUS.unknown;
        const who = r.applies === 'bulk' ? 'Bulk senders' : 'All senders';
        let extra = '';
        if (r.key === 'alignment') {
            extra = ` <button type="button" class="req-link" data-req-scope="senders">See who sends as you</button>`;
        } else if (r.key === 'spam_rate') {
            extra = ` <a class="req-link" href="/articles/postmaster-tools">How to read Postmaster Tools</a>`;
        }
        return `<li class="req-row req-${safeClass(r.status)}">
            ${statusIconHtml(st.icon)}
            <div class="req-text">
                <div class="req-label">${escapeHtml(r.label)}</div>
                ${r.note || extra ? `<div class="req-note">${escapeHtml(r.note || '')}${extra}</div>` : ''}
            </div>
            <div class="req-meta"><span class="req-word">${escapeHtml(st.word)}</span><span class="req-who">${who}</span></div>
        </li>`;
    };
    const inDns = req.rows.filter(r => r.status !== 'outside_dns');
    const outside = req.rows.filter(r => r.status === 'outside_dns');
    // Closed to a heading and the one-line summary, under What to do: the
    // fixes come first, and this is the check against the three providers'
    // rules. Opening it lists every row.
    slot.innerHTML = `<details class="req-block req-state-${safeClass(req.state)}">
        <summary class="req-head">
            <span class="req-head-text">
                <h2 class="req-heading" id="req-heading">Gmail, Yahoo, and Microsoft sender requirements</h2>
                <span class="req-summary">${escapeHtml(req.summary)}</span>
            </span>
            <span class="req-head-chevron" aria-hidden="true">${ICON.chevron}</span>
        </summary>
        <h3 class="req-sub">What your DNS shows</h3>
        <ul class="req-list">${inDns.map(row).join('')}</ul>
        <details class="req-more">
            <summary class="req-sub"><span>What depends on how you send (${outside.length})</span>${ICON.chevron}</summary>
            <ul class="req-list">${outside.map(row).join('')}</ul>
        </details>
        <p class="req-foot">Bulk senders send about 5,000 or more messages a day to one provider's users.</p>
    </details>`;
    slot.querySelectorAll('[data-req-scope]').forEach(btn => {
        btn.addEventListener('click', () => {
            const pill = document.querySelector(`.scope-btn[data-scope="${btn.dataset.reqScope}"]`);
            if (pill) pill.click();
        });
    });
}

// The services section lives at the end of the results; for Who sends as
// you it moves under the plan. Its home is remembered on first call so a
// later run under another scope puts it back.
let _servicesHome = null;
function placeServicesSection(section, top) {
    if (!_servicesHome) _servicesHome = { parent: section.parentNode, next: section.nextSibling };
    const plan = document.getElementById('priority-section');
    if (top && plan) plan.after(section);
    else _servicesHome.parent.insertBefore(section, _servicesHome.next);
    section.classList.toggle('services-first', !!top);
}

// ============================================================
// Deferred inline styles
// ============================================================

// The CSP is "style-src 'self'" with no unsafe-inline, so a style attribute
// written into an innerHTML string is refused and silently does nothing. Values
// that genuinely have to be computed per element (stagger delays, bar widths)
// ship as data attributes and are applied here through CSSOM, which the policy
// does allow. Call this on any subtree built from a template string.
function applyDeferredStyles(root) {
    if (!root) return;
    root.querySelectorAll('[data-anim-delay]').forEach(el => {
        el.style.animationDelay = el.dataset.animDelay;
    });
    root.querySelectorAll('[data-line-delay]').forEach(el => {
        el.style.setProperty('--line-delay', el.dataset.lineDelay);
    });
    root.querySelectorAll('[data-fill-width]').forEach(el => {
        el.style.width = el.dataset.fillWidth;
    });
}

// ============================================================
// Result card: every card starts collapsed
// ============================================================

// A check can also come back "unavailable": it did not run, so it is neither
// passing nor failing. Anything unrecognised still reads as Failed, which is
// the safe direction for a status this file does not know about.
const STATUS_TITLES = {
    pass: 'Pass',
    warn: 'Could be stronger',
    fail: 'Needs fixing',
    absent: 'Optional, not set up',
    unavailable: 'Not checked',
};

// One tally for the tiles, the tab title and both share texts, so the four
// can never disagree. "absent" is an optional protocol not published and
// "unavailable" a check that did not run; neither is a warning or an issue.
// A card whose pill says the check does not apply (a no-mail domain's DKIM,
// MTA-STS or MX) is counted on its own, whatever its status, as in the PDF.
function statusCounts(checks) {
    const counts = { pass: 0, warn: 0, fail: 0, absent: 0, unavailable: 0, not_applicable: 0 };
    const notApplicable = ['Does not apply', 'No mail, by design'];
    for (const c of checks || []) {
        if (notApplicable.includes(c.pill_label)) counts.not_applicable += 1;
        else if (['pass', 'warn', 'fail', 'absent'].includes(c.status)) counts[c.status] += 1;
        else counts.unavailable += 1;
    }
    return counts;
}

function auditTabTitle(counts, domain) {
    if (counts.fail > 0) return `(${counts.fail} issue${counts.fail > 1 ? 's' : ''}) ${domain} | DNS Audit`;
    if (counts.warn > 0) return `(${counts.warn} warning${counts.warn > 1 ? 's' : ''}) ${domain} | DNS Audit`;
    return `${domain} | DNS Audit`;
}

function shareTweetText(d) {
    const counts = statusCounts(d?.checks);
    return `DNS security audit for ${d?.domain || ''}: ${counts.fail} issue${counts.fail !== 1 ? 's' : ''}, ` +
        `${counts.warn} warning${counts.warn !== 1 ? 's' : ''}`;
}

// The one place a result card opens or closes. A closed card hides its body
// with a zero-height grid row, which hides nothing from the keyboard or a
// screen reader, so the body is also inert while the card is closed. inert
// does not touch layout, so the open and close transition is unchanged.
function setCardExpanded(card, open) {
    card.classList.toggle('expanded', open);
    const header = card.querySelector('.result-header');
    if (header) header.setAttribute('aria-expanded', open ? 'true' : 'false');
    const body = card.querySelector('.result-body');
    if (body) body.inert = !open;
    if (open) updateClampButtons(card);
}

// A draft standard that is not published (nearly every domain) is one
// collapsed line, not a card. It reuses the subdomain table's details and
// summary toggle; the note and the advice sit only inside the expanded body.
function createDraftLine(card) {
    const el = document.createElement('details');
    el.className = 'sua-details draft-line';
    el.id = 'draft-' + card.name.toLowerCase();
    const found = (card.paragraphs || [])
        .map(p => `<p class="explanation">${escapeHtml(p)}</p>`).join('');
    el.innerHTML = `
        <summary class="sua-toggle draft-line-summary">
            <span class="sua-toggle-icon">${ICON.chevron}</span>
            ${escapeHtml(card.collapsed_line)}
        </summary>
        <div class="draft-line-body">
            <div class="what-this-is">${escapeHtml(card.what_this_is)}</div>
            ${found}
        </div>`;
    return el;
}

// ============================================================
// Long records: trimmed to three lines with Show full / Show less
// ============================================================

let _clampSeq = 0;
let _clampWidth = window.innerWidth;
let _clampTimer;

// Trims each record that runs past three lines and shows its toggle; a short
// record keeps the toggle hidden. Measuring needs the record on the page, so
// this runs after cards are inserted (never inside createResultCard) and
// again whenever a section or card opens.
function updateClampButtons(root = document) {
    root.querySelectorAll('[data-clamp-target]').forEach(text => {
        const btn = text.closest('.record-block')?.querySelector('[data-toggle-clamp]');
        if (!btn) return;
        if (btn.getAttribute('aria-expanded') === 'true') return;
        // Inside a hidden section nothing has a size yet; the disclosure and
        // card openers call this again once it shows.
        if (!text.getClientRects().length) return;
        text.classList.add('is-clamped');
        const overflowing = text.scrollHeight > text.clientHeight + 1;
        btn.hidden = !overflowing;
        if (!overflowing) text.classList.remove('is-clamped');
    });
}

function attachClampToggle(card) {
    card.querySelectorAll('[data-toggle-clamp]').forEach(btn => {
        if (btn.dataset.clampBound) return;
        btn.dataset.clampBound = '1';
        btn.addEventListener('click', e => {
            e.stopPropagation();
            const text = btn.closest('.record-block')?.querySelector('[data-clamp-target]');
            if (!text) return;
            const open = btn.getAttribute('aria-expanded') !== 'true';
            text.classList.toggle('is-clamped', !open);
            btn.setAttribute('aria-expanded', String(open));
            btn.textContent = open ? 'Show less' : 'Show full';
        });
    });
}

// Measure now, and again once the web fonts are in: JetBrains Mono arriving
// late changes where lines break.
function scheduleClampCheck(root = document) {
    updateClampButtons(root);
    if (document.fonts?.ready) document.fonts.ready.then(() => updateClampButtons(root));
}

// Phones fire resize when the address bar slides; only a width change can
// change how a record wraps.
window.addEventListener('resize', () => {
    clearTimeout(_clampTimer);
    _clampTimer = setTimeout(() => {
        if (window.innerWidth === _clampWidth) return;
        _clampWidth = window.innerWidth;
        updateClampButtons();
    }, 150);
});

function createResultCard(check, index) {
    const card = document.createElement('div');
    // Every card starts collapsed. The header carries the status pill and the
    // one-line verdict, so the closed list reads as one row per check: name,
    // status, verdict. Opening a card is how the reader asks for more.
    card.className = 'result-card';
    card.id = `check-${(check.name || '').toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
    card.dataset.status = check.status;
    card.dataset.check = check.name || '';
    card.style.animationDelay = `${index * 60}ms`;

    const statusLabel = check.pill_label || STATUS_LABELS[check.status] || 'Unknown';

    // Doc 67: the protocol description was a hover tooltip on this title,
    // which a phone never showed and the PDF never carried. It is now the
    // first line inside the opened card, from check.what_this_is.
    // Doc 92: the title leads with the plain name ("Spoofing policy (DMARC)")
    // when the backend sends one; the id above still comes from check.name.
    const titleHtml = `<h4 class="result-title">${escapeHtml(checkTitle(check))}</h4>`;

    const bodyId = `body-${(check.name || '').toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
    card.innerHTML = `
        <div class="result-header">
            <span class="status-icon ${safeClass(check.status)}" title="${STATUS_TITLES[check.status] || 'Failed'}" aria-hidden="true">${ICON[check.status] || ICON.fail}</span>
            ${titleHtml}
            <span class="${tagClass(check.status)}">${escapeHtml(statusLabel)}</span>
            <div class="result-verdict">${escapeHtml(check.verdict || '')}</div>
            <div class="result-chevron" aria-hidden="true">${ICON.chevron}</div>
        </div>
        <div class="result-body" id="${bodyId}">
            <div class="result-body-inner">
                ${renderCheckBody(check)}
            </div>
        </div>
    `;

    // Keyboard accessibility
    const header = card.querySelector('.result-header');
    header.setAttribute('tabindex', '0');
    header.setAttribute('role', 'button');
    header.setAttribute('aria-controls', bodyId);
    setCardExpanded(card, false);
    header.addEventListener('click', () => {
        setCardExpanded(card, !card.classList.contains('expanded'));
    });
    header.addEventListener('keydown', (e) => {
        if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setCardExpanded(card, !card.classList.contains('expanded'));
        }
    });

    // Copy buttons (DNS record blocks + fix record blocks)
    card.querySelectorAll('.copy-btn').forEach(btn => {
        btn.addEventListener('click', (e) => {
            e.stopPropagation();
            let record = '';
            const fixBlock = btn.closest('.fix-record-block');
            if (fixBlock) {
                record = fixBlock.querySelector('.fix-record-value')?.textContent || '';
            } else {
                const block = btn.closest('.record-block');
                record = block?.querySelector('.record-text')?.textContent
                    || block?.textContent?.replace('Copy', '').trim() || '';
            }
            _copyToClipboard(record, btn, 'Copy');
        });
    });

    // Long published records start trimmed to three lines (see updateClampButtons)
    attachClampToggle(card);

    // Change history collapse/expand
    card.querySelectorAll('.cd-header').forEach(hdr => {
        const toggle = () => {
            const body = hdr.closest('.cd-section').querySelector('.cd-body');
            // The collapsed state is a class, not a style attribute: the CSP
            // refuses inline styles, so markup cannot ship one. The chevron
            // rotation follows aria-expanded in the stylesheet.
            const collapsed = body.classList.toggle('is-hidden');
            hdr.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        };
        hdr.addEventListener('click', (e) => { e.stopPropagation(); toggle(); });
        hdr.addEventListener('keydown', (e) => {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); e.stopPropagation(); toggle(); }
        });
    });

    // Doc 92: a panel inside Details repeated its sub-header's title as its
    // own first line. The sub-header is already the heading, so the repeat
    // is hidden.
    card.querySelectorAll('.cd-subsection').forEach(sec => {
        const title = sec.querySelector(':scope > [role="heading"] .cd-header-title');
        const body = sec.querySelector(':scope > .cd-body');
        if (!title || !body) return;
        const text = title.textContent.trim();
        body.querySelectorAll('h6, .as-title, .sua-title, .dbis-title, .spfd-title').forEach(h => {
            if (h.textContent.trim() === text) h.classList.add('panel-title-repeat');
        });
    });

    applyDeferredStyles(card);
    return card;
}

// ============================================================
// Record syntax highlighting
// ============================================================

function highlightRecord(record, checkName) {
    // Escape first, then wrap known tokens in spans
    const escaped = escapeHtml(record);
    const name = (checkName || '').toUpperCase();

    if (name === 'SPF' || escaped.startsWith('v=spf1')) {
        return highlightSpf(escaped);
    }
    if (name === 'DMARC' || escaped.startsWith('v=DMARC1')) {
        return highlightDmarc(escaped);
    }
    if (name === 'DKIM' || escaped.includes('v=DKIM1')) {
        return highlightDkim(escaped);
    }
    // MX records: highlight priority numbers
    if (name.includes('MX')) {
        return escaped.replace(/^(\d+)\s+/gm, '<span class="rec-muted">$1</span> ');
    }
    return escaped;
}

function highlightSpf(text) {
    return text
        // Dangerous: +all, ?all
        .replace(/\+all\b/g, '<span class="rec-danger">+all</span>')
        .replace(/\?all\b/g, '<span class="rec-warn">?all</span>')
        // Safe: -all, ~all
        .replace(/-all\b/g, '<span class="rec-safe">-all</span>')
        .replace(/~all\b/g, '<span class="rec-safe">~all</span>')
        // Mechanisms
        .replace(/\b(include:)([^\s]+)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        .replace(/\b(redirect=)([^\s]+)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        .replace(/\b(ip4:)([^\s]+)/g, '<span class="rec-keyword">$1</span><span class="rec-muted">$2</span>')
        .replace(/\b(ip6:)([^\s]+)/g, '<span class="rec-keyword">$1</span><span class="rec-muted">$2</span>')
        .replace(/\b(a|mx)\b(?![\w=:-])/g, '<span class="rec-keyword">$1</span>')
        // Version tag
        .replace(/^(v=spf1)\b/, '<span class="rec-muted">$1</span>');
}

function highlightDmarc(text) {
    return text
        // Policy tags -- color by strength
        .replace(/\bp=reject\b/g, '<span class="rec-safe">p=reject</span>')
        .replace(/\bp=quarantine\b/g, '<span class="rec-neutral">p=quarantine</span>')
        .replace(/\bp=none\b/g, '<span class="rec-warn">p=none</span>')
        // Subdomain policy
        .replace(/\bsp=(reject|quarantine|none)\b/g, '<span class="rec-keyword">sp=$1</span>')
        // Reporting
        .replace(/\b(rua=)(mailto:[^\s;]+)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        .replace(/\b(ruf=)(mailto:[^\s;]+)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        // Percentage
        .replace(/\b(pct=)(\d+)\b/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        // Alignment
        .replace(/\b(adkim=|aspf=)([rs])\b/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        // Version + fo
        .replace(/^(v=DMARC1)\b/, '<span class="rec-muted">$1</span>')
        .replace(/\b(fo=)([^\s;]+)/g, '<span class="rec-keyword">$1</span><span class="rec-muted">$2</span>');
}

function highlightDkim(text) {
    return text
        .replace(/\b(v=DKIM1)\b/g, '<span class="rec-muted">$1</span>')
        .replace(/\b(k=)(rsa|ed25519)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        .replace(/\b(p=)([A-Za-z0-9+/=]+)/g, '<span class="rec-keyword">$1</span><span class="rec-muted">$2</span>')
        .replace(/\b(h=)([^\s;]+)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>')
        .replace(/\b(t=)([^\s;]+)/g, '<span class="rec-keyword">$1</span><span class="rec-value">$2</span>');
}

function _renderDetailItem(d) {
    const typeClass = {
        error: 'fail-item', warning: 'warn-item',
        info: 'info-item', good: 'pass-item'
    }[d.type] || 'info-item';
    const icon = {
        error: ICON.fail, warning: ICON.warn,
        info: ICON.info, good: ICON.pass
    }[d.type] || ICON.info;
    const businessRisk = d.business_risk
        ? `<div class="business-risk-callout">
            <span class="business-risk-label">Business impact:</span>
            <span class="business-risk-text">${escapeHtml(d.business_risk)}</span>
           </div>`
        : '';
    return `
        <div class="detail-item ${typeClass}">
            <span class="detail-icon" aria-hidden="true">${icon}</span>
            <span>${d.html ? sanitizeHtml(d.text || '') : escapeHtml(d.text || '')}</span>
            ${businessRisk}
        </div>
    `;
}

function renderCheckBody(check) {
    let html = '';

    // Doc 67: what the protocol is, then what this run found. A check with no
    // what_this_is string renders neither the label nor an empty line, and
    // then "What we found" has nothing to contrast with, so it is dropped too.
    if (check.what_this_is) {
        html += `<div class="check-part-label">What this is</div>`;
        html += `<div class="what-this-is">${escapeHtml(check.what_this_is)}</div>`;
        if (check.explanation) {
            html += `<div class="check-part-label">What we found</div>`;
        }
    }

    // Explanation (always visible -- the impact statement)
    if (check.explanation) {
        html += `<div class="explanation">${sanitizeHtml(check.explanation)}</div>`;
    }

    // Split details into critical (error/warning) vs informational (info/good)
    const criticalDetails = [];
    const infoDetails = [];
    if (check.details && check.details.length > 0) {
        const detailOrder = { error: 0, warning: 1, info: 2, good: 3 };
        const sorted = [...check.details].sort((a, b) =>
            (detailOrder[a.type] ?? 4) - (detailOrder[b.type] ?? 4)
        );
        sorted.forEach(d => {
            if (d.type === 'error' || d.type === 'warning') {
                criticalDetails.push(d);
            } else {
                infoDetails.push(d);
            }
        });
    }

    // All details -- flat layout, sorted by severity
    const allDetails = [...criticalDetails, ...infoDetails];
    allDetails.forEach(d => {
        html += _renderDetailItem(d);
    });

    // Deliverability callout (Prompt 37)
    if (check.deliverability) {
        html += renderDeliverabilityCallout(check.deliverability);
    }

    // TTL freshness badge (Prompt 18, Part 2)
    if (check.ttl_info) {
        html += renderTtlBadge(check.ttl_info);
    }

    // Raw record with syntax highlighting
    if (check.record) {
        const highlighted = highlightRecord(check.record, check.name);
        html += `
            <div class="record-block">
                <span class="record-text" id="record-text-${++_clampSeq}" data-clamp-target>${highlighted}</span>
                <button type="button" class="clamp-btn" data-toggle-clamp aria-controls="record-text-${_clampSeq}" aria-expanded="false" hidden>Show full</button>
                <button class="copy-btn" aria-label="Copy to clipboard">Copy</button>
            </div>
        `;
    }

    // Propagation warning (Prompt 18, Part 3)
    if (check.ttl_info && check.fix_records && check.fix_records.length > 0) {
        html += renderPropagationWarning(check.ttl_info, check.name);
    }

    // Fix preview -- before/after DNS records
    if (check.fix_records && check.fix_records.length > 0) {
        html += renderFixPreview(check.fix_records);
    }

    // Structural errors banner. It qualifies everything filed under Details,
    // so it stays above Details rather than inside it.
    if (check.strict_validation && check.strict_validation.has_structural_errors) {
        html += `<div class="sv-error-banner spec-dmarcbis">This record has structural errors that affect parsing, so the results below may be unreliable.</div>`;
    }

    // Everything that explains, validates or traces the finding
    html += renderCardDetails(cardDetailSections(check));

    if (!html) {
        html = '<div class="explanation">No issues detected.</div>';
    }

    return html;
}

// ============================================================
// Authentication Resilience (a section of the DMARC card)
// ============================================================

// The same summary, mechanisms and risk the panel above the cards used to
// show. The risk sentence is omitted here when the DMARC plan row carries
// it, which is when the policy is p=none, so it is said once.
function renderResilience(res, showRisk) {
    if (!res) return '';
    const levelColors = { high: 'pass', moderate: 'warn', low: 'fail', none: 'fail',
        inconclusive: 'info', not_applicable: 'info' };
    const levelClass = levelColors[res.level] || 'info';

    let mechHtml = '';
    for (const [name, info] of Object.entries(res.mechanisms || {})) {
        // 'inconclusive' has to be listed: the final fallback is 'pass', so a
        // mechanism nobody could read used to render green.
        const sClass = info.status === 'missing' || info.status === 'broken' ? 'fail'
            : info.status === 'not_detected' || info.status === 'none'
                || info.status === 'no_mail' ? 'warn'
            : info.status === 'inconclusive' || info.status === 'not_applicable' ? 'info' : 'pass';
        mechHtml += `<div class="resilience-mech">
            <span class="resilience-mech-name">${escapeHtml(name.toUpperCase())}</span>
            <span class="${tagClass(sClass)}">${escapeHtml(sentenceCase(info.status))}</span>
            ${info.note ? `<span class="resilience-mech-note">${escapeHtml(info.note)}</span>` : ''}
        </div>`;
    }

    return `<div class="resilience-block">
        <div class="resilience-summary">
            <span class="${tagClass(levelClass)}">${escapeHtml(sentenceCase(res.level))}</span>
            <span class="resilience-text">${escapeHtml(res.summary || '')}</span>
        </div>
        <div class="resilience-mechanisms">${mechHtml}</div>
        ${showRisk && res.risk ? `<div class="resilience-risk">
            <div class="resilience-risk-text">${escapeHtml(res.risk)}</div>
        </div>` : ''}
    </div>`;
}

// ============================================================
// Details: the reference half of a card
// ============================================================

// An opened card answers "what did you find". Everything that explains,
// validates or traces that finding is filed under one collapsed Details
// section, one sub-section per panel, each labelled with what it holds so
// that a closed Details section reads as a table of contents. Nothing is
// removed and nothing is reworded; the panels render exactly as before,
// one click further in.

function _count(n, word) {
    return `${n} ${word}${n === 1 ? '' : 's'}`;
}

function _strictValidationSummary(sv, spec = 'RFC 9989') {
    if (!sv || !sv.total_count) return '';
    if (sv.fail_count > 0) return `${sv.fail_count} of ${sv.total_count} checks fail`;
    return `Passes ${spec}, ${sv.pass_count} of ${sv.total_count}`;
}

function _attackSurfaceSummary(as) {
    const vectors = (as && as.vectors) || [];
    if (!vectors.length) return '';
    const exposed = vectors.filter(v => v.status === 'exposed').length;
    return exposed > 0
        ? `${exposed} of ${vectors.length} paths exposed`
        : `${_count(vectors.length, 'path')}, none exposed`;
}

function _subdomainAuditSummary(sa) {
    const subs = (sa && sa.subdomains) || [];
    if (!subs.length) return '';
    const probed = sa.total_probed || subs.length;
    // A name that does not exist cannot be exposed. Every probed row carries
    // status "exposed" when the domain publishes no np=, so counting the
    // status alone reported twenty exposed subdomains on a domain that has
    // none.
    const exposed = subs.filter(s => s.exists && s.status === 'exposed').length;
    if (exposed === 1) return `1 of ${probed} probed subdomains exists and is exposed`;
    if (exposed > 1) return `${exposed} of ${probed} probed subdomains exposed`;
    return `${_count(probed, 'subdomain')} probed, none exposed`;
}

function _tagBreakdownSummary(bd) {
    // The breakdown lists every tag DMARC defines, absent ones included, so
    // counting rows reported fourteen tags for a record with four.
    const tags = ((bd && bd.tags) || []).filter(t => !t.is_absent);
    if (!tags.length) return '';
    const removed = tags.filter(t => t.dmarcbis === 'deprecated').length;
    return removed > 0
        ? `${_count(tags.length, 'tag')}, ${removed} removed in RFC 9989`
        : _count(tags.length, 'tag');
}

function _treeWalkSummary(tw) {
    const steps = (tw && tw.steps) || [];
    if (!steps.length) return '';
    if (!tw.policy_source) return 'No policy found';
    const idx = steps.findIndex(s => s.found && s.domain === tw.policy_source);
    if (idx <= 0) return 'Record found at the domain itself';
    return `Found ${_count(idx, 'label')} up`;
}

function _dmarcEvalSummary(ev) {
    if (!ev) return '';
    if (ev.spf_aligned && ev.dkim_aligned) return 'SPF and DKIM can both align';
    return ev.explanation || '';
}

function _reportChainSummary(rc) {
    const dests = (rc && rc.report_destinations) || [];
    if (!dests.length) return '';
    const unauthorized = dests.filter(d => d.authorized === false).length;
    const unconfirmed = dests.filter(d => d.authorization_check_failed).length;
    if (unauthorized > 0) return `${_count(dests.length, 'destination')}, ${unauthorized} not authorized`;
    if (unconfirmed > 0) return `${_count(dests.length, 'destination')}, ${unconfirmed} not confirmed`;
    return `${_count(dests.length, 'destination')}, no authorization failures`;
}

function _spfExecutionSummary(exec) {
    if (!exec || typeof exec.total_lookups !== 'number') return '';
    return `${exec.truncated ? 'At least ' : ''}${_count(exec.total_lookups, 'lookup')} of 10`;
}

function _spfTreeSummary(tree) {
    if (!tree || typeof tree.total_lookups !== 'number') return '';
    return `${tree.truncated ? 'At least ' : ''}${tree.total_lookups} of ${tree.limit || 10} lookups used`;
}

function _dkimDeepSummary(dk) {
    const keys = (dk && dk.keys) || [];
    if (!keys.length) return '';
    const bits = keys.map(k => k.bits).filter(b => b > 0);
    const found = `${_count(keys.length, 'selector')} found`;
    return bits.length ? `${found}, weakest ${Math.min(...bits)}-bit` : found;
}

// One entry per panel, in the order the card used to stack them. `spec` puts
// the RFC-9989-only panels back behind the mode toggle: the class goes on the
// whole sub-section, so the toggle hides its header with its body.
function cardDetailSections(check) {
    const sections = [];

    if (check.strict_validation || check.legacy_validation) {
        let body = '';
        if (check.spec_comparison && check.strict_validation && check.legacy_validation) {
            body += renderSpecToggle(check.spec_comparison);
        }
        if (check.strict_validation) {
            body += `<div class="spec-dmarcbis">${renderStrictValidation(check.strict_validation)}</div>`;
        }
        if (check.legacy_validation) {
            body += `<div class="spec-legacy is-hidden">${renderStrictValidation(check.legacy_validation, 'RFC 7489')}</div>`;
        }
        // One summary per spec, toggled with the rest of the spec content,
        // so RFC 7489 mode does not show the RFC 9989 fail count.
        const bisSum = _strictValidationSummary(check.strict_validation);
        const legSum = _strictValidationSummary(check.legacy_validation, 'RFC 7489');
        sections.push({
            title: 'Strict Record Validation',
            summaryHtml: (check.strict_validation && check.legacy_validation && bisSum !== legSum)
                ? `<span class="spec-dmarcbis">${escapeHtml(bisSum)}</span>`
                  + `<span class="spec-legacy is-hidden">${escapeHtml(legSum)}</span>`
                : escapeHtml(bisSum || legSum),
            html: body,
        });
    }

    if (check.attack_surface) {
        sections.push({
            title: 'Email Spoofing Attack Surface',
            anchor: 'dmarc-attack-surface',
            summary: _attackSurfaceSummary(check.attack_surface),
            html: renderAttackSurface(check.attack_surface),
        });
    }

    if (check._subdomain_audit) {
        sections.push({
            title: 'Subdomain Security',
            summary: _subdomainAuditSummary(check._subdomain_audit),
            html: renderSubdomainAudit(check._subdomain_audit),
        });
    }

    if (check.tag_breakdown) {
        sections.push({
            title: 'DMARC Record Breakdown',
            summary: _tagBreakdownSummary(check.tag_breakdown),
            spec: 'spec-dmarcbis',
            html: `<div class="spec-dmarcbis">${renderDmarcTagBreakdown(check.tag_breakdown)}</div>`,
        });
    }

    if (check._spf_execution) {
        sections.push({
            title: 'SPF Evaluation Trace',
            summary: _spfExecutionSummary(check._spf_execution),
            html: renderSpfExecution(check._spf_execution),
        });
    }

    if (check._tree_walk) {
        sections.push({
            title: 'DMARC Policy Discovery (DNS tree walk)',
            summary: _treeWalkSummary(check._tree_walk),
            html: renderTreeWalk(check._tree_walk),
        });
    }

    if (check.record_builder) {
        sections.push({
            title: check.record_builder.mode === 'first_record'
                ? 'Your First DMARC Record' : 'Record Builder',
            anchor: 'dmarc-record-builder',
            summary: '',
            spec: 'spec-dmarcbis',
            html: `<div class="spec-dmarcbis">${renderRecordBuilder(check.record_builder)}</div>`,
        });
    }

    if (check.dmarcbis_readiness) {
        const tile = (_execSummary && _execSummary.dmarcbis_readiness) || {};
        sections.push({
            title: 'RFC 9989 Readiness',
            summary: tile.label || '',
            spec: 'spec-dmarcbis',
            html: `<div class="spec-dmarcbis">${renderDmarcbisReadiness(check.dmarcbis_readiness)}</div>`,
        });
    }

    if (check._dmarc_eval) {
        sections.push({
            title: 'DMARC Evaluation',
            summary: _dmarcEvalSummary(check._dmarc_eval),
            html: renderDmarcEvaluation(check._dmarc_eval),
        });
    }

    if (check._report_chain) {
        sections.push({
            title: 'DMARC Report Delivery Chain',
            summary: _reportChainSummary(check._report_chain),
            html: renderReportChain(check._report_chain),
        });
    }

    if (check._resilience) {
        sections.push({
            title: 'Authentication resilience',
            summary: sentenceCase(check._resilience.level || ''),
            html: renderResilience(check._resilience, _dmarcPolicy(check) !== 'none'),
        });
    }

    if (check.spf_deep) {
        sections.push({
            title: 'SPF Record Analysis',
            summary: '',
            html: renderSpfDeepAnalysis(check.spf_deep),
        });
    }

    if (check.dkim_deep) {
        sections.push({
            title: 'DKIM Key Analysis',
            summary: _dkimDeepSummary(check.dkim_deep),
            html: renderDkimKeyAnalysis(check.dkim_deep),
        });
    }

    if (check._spf_tree) {
        sections.push({
            title: 'SPF Lookup Budget',
            summary: _spfTreeSummary(check._spf_tree),
            html: renderSpfTree(check._spf_tree),
        });
    }

    if (check._change_history && check._change_history.length > 0) {
        sections.push({
            title: 'Change History',
            icon: ICON.history,
            summary: `${_count(check._change_history.length, 'change')} detected`,
            html: renderChangeHistory(check._change_history),
        });
    } else if (check._change_status === 'first_audit') {
        sections.push({
            title: 'Change History',
            icon: ICON.history,
            summary: 'First audit',
            html: `<div class="cd-first-audit">
                <span class="cd-first-icon">${ICON.history}</span>
                This domain is now tracked; run another audit later to see what changed.
            </div>`,
        });
    }

    if (check._consistency_findings && check._consistency_findings.length > 0) {
        sections.push({
            title: 'Consistency Findings',
            summary: _count(check._consistency_findings.length, 'finding'),
            html: renderConsistencyFindings(check._consistency_findings),
        });
    }

    return sections;
}

// Built the way Change History already is (cd-section, cd-header, cd-body),
// so the card's existing click handler and the is-hidden class carry over.
// The Details count, per spec mode when RFC 9989-only sections are hidden
// in RFC 7489 mode, so the header does not promise sections it hides.
function _detailsCountHtml(shown) {
    const legacyN = shown.filter(s => s.spec !== 'spec-dmarcbis').length;
    if (legacyN === shown.length) {
        return `<span class="cd-header-count">${_count(shown.length, 'section')}</span>`;
    }
    return `<span class="cd-header-count"><span class="spec-dmarcbis">${_count(shown.length, 'section')}</span>`
        + `<span class="spec-legacy is-hidden">${_count(legacyN, 'section')}</span></span>`;
}

function renderCardDetails(sections) {
    const shown = sections.filter(s => s && s.html);
    if (shown.length === 0) return '';

    let inner = '';
    for (const s of shown) {
        const bodyId = `cd-body-${++_cdSectionSeq}`;
        inner += `<div class="cd-section cd-subsection${s.spec ? ' ' + s.spec : ''}"${s.anchor ? ` id="${s.anchor}"` : ''}>
            <div role="heading" aria-level="6">
            <div class="cd-header" role="button" tabindex="0" aria-expanded="false" aria-controls="${bodyId}">
                ${s.icon ? `<span class="cd-header-icon">${s.icon}</span>` : ''}
                <span class="cd-header-title">${escapeHtml(s.title)}</span>
                ${s.summaryHtml ? `<span class="cd-header-count">${s.summaryHtml}</span>`
                    : s.summary ? `<span class="cd-header-count">${escapeHtml(s.summary)}</span>` : ''}
                <span class="cd-chevron">${ICON.chevron}</span>
            </div>
            </div>
            <div class="cd-body is-hidden" id="${bodyId}">${s.html}</div>
        </div>`;
    }

    const outerId = `cd-body-${++_cdSectionSeq}`;
    return `<div class="card-details-wrap">
        <div class="cd-section card-details">
            <div role="heading" aria-level="5">
            <div class="cd-header" role="button" tabindex="0" aria-expanded="false" aria-controls="${outerId}">
                <span class="cd-header-title">Details</span>
                ${_detailsCountHtml(shown)}
                <span class="cd-chevron">${ICON.chevron}</span>
            </div>
            </div>
            <div class="cd-body is-hidden" id="${outerId}">${inner}</div>
        </div>
    </div>`;
}

// ============================================================
// Fix Preview -- before/after DNS records
// ============================================================

function renderFixPreview(fixRecords) {
    let html = '<div class="fix-preview">';
    html += '<div class="fix-preview-label">Suggested Record</div>';

    for (const fr of fixRecords) {
        const value = fr.value || fr.suggested || '';
        if (!value) continue;

        html += '<div class="fix-preview-item">';
        html += `<div class="fix-preview-host">${escapeHtml(fr.type)} record at <strong>${escapeHtml(fr.host)}</strong></div>`;
        html += `<div class="fix-record-block">
            <span class="fix-record-value">${escapeHtml(value)}</span>
            <button class="copy-btn" aria-label="Copy to clipboard">Copy</button>
        </div>`;
        if (fr.comment) {
            html += `<div class="fix-comment">${escapeHtml(fr.comment)}</div>`;
        }
        html += '</div>';
    }

    html += '</div>';
    return html;
}

// ============================================================
// Deliverability Callout (Prompt 37)
// ============================================================

function renderDeliverabilityCallout(text) {
    if (!text) return '';
    return `
        <div class="deliv-callout">
            <div class="deliv-header">
                <span class="deliv-icon">${ICON.mail}</span>
                <span class="deliv-label">Email Deliverability</span>
            </div>
            <div class="deliv-text">${escapeHtml(text)}</div>
        </div>
    `;
}

// ============================================================
// TTL Freshness Badge (Prompt 18, Part 2)
// ============================================================

function renderTtlBadge(ttlInfo) {
    if (!ttlInfo) return '';
    const categoryClass = {
        very_short: 'ttl-very-short',
        short: 'ttl-short',
        standard: 'ttl-standard',
        long: 'ttl-long',
    }[ttlInfo.category] || 'ttl-standard';

    return `
        <div class="ttl-note ${categoryClass}">
            <span class="ttl-value">TTL: ${escapeHtml(String(ttlInfo.ttl))}s (${escapeHtml(ttlInfo.human)})</span>
            <span class="ttl-detail">${escapeHtml(ttlInfo.detail)}</span>
        </div>
    `;
}

// ============================================================
// Change History Timeline (Prompt 18, Part 1)
// ============================================================

function renderChangeHistory(changes) {
    if (!changes || changes.length === 0) return '';

    // The collapsible header and its count now come from the Details section
    // this renders into, so this builds the timeline only.
    let html = '';

    for (const change of changes) {
        const dateStr = change.timestamp ? new Date(change.timestamp + 'Z').toLocaleDateString('en-US', {
            year: 'numeric', month: 'long', day: 'numeric'
        }) : 'Unknown date';

        const improvementClass = change.is_improvement === true ? 'cd-improvement'
            : change.is_improvement === false ? 'cd-regression' : 'cd-neutral';
        const improvementIcon = change.is_improvement === true ? ICON.pass
            : change.is_improvement === false ? ICON.warn : ICON.info;

        html += `
            <div class="cd-change ${improvementClass}">
                <div class="cd-change-header">
                    <span class="cd-change-label">${escapeHtml(change.record_label || change.record_type)} Record Changed</span>
                    <span class="cd-change-date">${escapeHtml(dateStr)}</span>
                </div>
                <div class="cd-diff">
                    <div class="cd-diff-line cd-diff-old"><span class="cd-diff-prefix">Before:</span> ${escapeHtml(change.old_value || '')}</div>
                    <div class="cd-diff-line cd-diff-new"><span class="cd-diff-prefix">After:</span>&nbsp; ${escapeHtml(change.new_value || '')}</div>
                </div>
                <div class="cd-change-desc">
                    <span class="cd-change-icon">${improvementIcon}</span>
                    ${escapeHtml(change.description || 'Record value changed')}
                </div>
            </div>`;
    }

    return html;
}

// ============================================================
// Propagation Warning (Prompt 18, Part 3)
// ============================================================

function renderPropagationWarning(ttlInfo, checkName) {
    if (!ttlInfo) return '';
    const ttl = ttlInfo.ttl;
    const human = ttlInfo.human;

    let extra = '';
    const name = (checkName || '').toUpperCase();
    if (name === 'DMARC' && ttl > 300) {
        extra = ' Consider lowering your TTL to 300 seconds before making policy changes, then raising it back after propagation completes.';
    }

    return `
        <div class="prop-warning">
            <span class="prop-warning-icon">${ICON.info}</span>
            <span class="prop-warning-text">
                Your current ${escapeHtml(checkName || 'DNS')} record has a TTL of ${ttl}s (${escapeHtml(human)}).
                After publishing changes, it may take up to ${escapeHtml(human)} for all DNS resolvers to pick up the new record.
                During this window, some receivers will see the old record and some will see the new one.${extra}
            </span>
        </div>
    `;
}

// ============================================================
// Consistency Findings (Prompt 18, Part 4)
// ============================================================

function renderConsistencyFindings(findings) {
    if (!findings || findings.length === 0) return '';

    let html = '';
    for (const finding of findings) {
        const badgeClass = finding.badge === 'Configuration Drift' ? 'warn' : 'info';
        html += `
            <div class="cf-finding">
                <div class="cf-finding-header">
                    <span class="${tagClass(badgeClass)}">${escapeHtml(finding.badge || 'Note')}</span>
                    <span class="cf-finding-title">${escapeHtml(finding.title)}</span>
                </div>
                <div class="cf-finding-detail">${escapeHtml(finding.detail)}</div>
            </div>`;
    }
    return html;
}

// ============================================================
// Spec Mode Toggle (RFC 7489 vs RFC 9989)
// ============================================================

let _specMode = 'dmarcbis'; // session-persistent toggle state

function renderSpecToggle(comparison) {
    if (!comparison) return '';

    // Strict-validation delta callout
    let futureHtml = '';
    if (comparison.legacy_only_pass && comparison.dmarcbis_only_items.length > 0) {
        let itemsHtml = comparison.dmarcbis_only_items.map(item =>
            `<div class="st-future-item">
                <span class="st-future-msg">${escapeHtml(item.message)}</span>
            </div>`
        ).join('');
        futureHtml = `
            <div class="st-future spec-dmarcbis">
                <div class="st-future-title">This record passes RFC 7489 validation and has findings under RFC 9989</div>
                <div class="st-future-subtitle">${comparison.dmarcbis_only_count} finding${comparison.dmarcbis_only_count !== 1 ? 's' : ''} appear${comparison.dmarcbis_only_count !== 1 ? '' : 's'} only under RFC 9989 validation. ${comparison.dmarcbis_only_count !== 1 ? 'These are edits' : 'This is an edit'} worth making so the record reads cleanly under both specs.</div>
                ${itemsHtml}
            </div>`;
    }

    // Delta banner (switches with toggle)
    let deltaDmarcbis = '';
    if (comparison.dmarcbis_only_count > 0) {
        deltaDmarcbis = `<div class="st-delta spec-dmarcbis">RFC 9989 validation raises ${comparison.dmarcbis_only_count} finding${comparison.dmarcbis_only_count !== 1 ? 's' : ''} that RFC 7489 validation does not.</div>`;
    }
    let deltaLegacy = '';
    if (comparison.dmarcbis_only_count > 0) {
        deltaLegacy = `<div class="st-delta spec-legacy is-hidden">${comparison.dmarcbis_only_count} RFC 9989 finding${comparison.dmarcbis_only_count !== 1 ? 's do' : ' does'} not apply under RFC 7489.</div>`;
    }

    return `
        <div class="st-toggle-bar">
            <p class="st-toggle-note">RFC 9989 replaced RFC 7489 in May 2026, but most receivers still evaluate DMARC the RFC 7489 way, so a record that passes there keeps working. The RFC 9989 view shows what to clean up.</p>
            <div class="st-toggle-label">Validation Mode</div>
            <div class="st-seg-group" role="radiogroup" aria-label="Validation mode">
                <button class="st-seg st-seg-legacy" data-mode="legacy" role="radio" aria-checked="false">RFC 7489</button>
                <button class="st-seg st-seg-dmarcbis st-seg-active" data-mode="dmarcbis" role="radio" aria-checked="true">RFC 9989</button>
            </div>
        </div>
        ${deltaDmarcbis}
        ${deltaLegacy}
        ${futureHtml}`;
}

// Attach toggle handler via event delegation
document.addEventListener('click', function(e) {
    const pill = e.target.closest('.st-seg');
    if (!pill) return;

    const mode = pill.dataset.mode;
    if (mode === _specMode) return;
    _specMode = mode;

    // Update pill active states
    const bar = pill.closest('.st-toggle-bar');
    bar.querySelectorAll('.st-seg').forEach(p => p.classList.remove('st-seg-active'));
    pill.classList.add('st-seg-active');
    bar.querySelectorAll('.st-seg').forEach(p => p.setAttribute('aria-checked', p === pill ? 'true' : 'false'));

    // Find the parent card
    const card = pill.closest('.result-card');
    if (!card) return;

    // Toggle visibility of spec-mode sections
    card.querySelectorAll('.spec-dmarcbis').forEach(el => {
        el.classList.toggle('is-hidden', mode !== 'dmarcbis');
    });
    card.querySelectorAll('.spec-legacy').forEach(el => {
        el.classList.toggle('is-hidden', mode !== 'legacy');
    });
});

// ============================================================
// Attack Surface View
// ============================================================

function renderAttackSurface(as) {
    if (!as || !as.vectors || as.vectors.length === 0) return '';

    const statusLabels = { protected: 'Protected', partial: 'Partly protected', exposed: 'Exposed' };
    const statusIcons = { protected: ICON.pass, partial: ICON.warn, exposed: ICON.fail };

    // Overall score

    // Vectors
    let vectorsHtml = '';
    as.vectors.forEach(v => {
        const statusLabel = statusLabels[v.status] || v.status;
        const icon = statusIcons[v.status] || '';
        vectorsHtml += `
            <div class="as-vector as-vector-${safeClass(v.color)}">
                <div class="as-vector-header">
                    <span class="as-vector-name">${escapeHtml(v.name)}</span>
                    <span class="${tagClass(COLOR_STATE[v.color])}">${icon} ${escapeHtml(statusLabel)}</span>
                </div>
                <div class="as-vector-summary">${escapeHtml(v.summary)}</div>
                <div class="as-vector-detail">${escapeHtml(v.detail)}</div>
            </div>`;
    });

    // Attacker perspective
    let attackerHtml = '';
    if (as.attacker_path) {
        // The box follows the block: amber unless the block itself is red.
        attackerHtml = `<div class="as-attacker as-attacker-${safeClass(as.overall.color)}">${escapeHtml(as.attacker_path)}</div>`;
    }

    return `
        <div class="as-block">
            <div class="as-header">
                <div class="as-header-left">
                    <span class="as-title">Email Spoofing Attack Surface</span>
                </div>
                <span class="${tagClass(COLOR_STATE[as.overall.color])}">${escapeHtml(as.overall.label)}</span>
            </div>
            <div class="as-overall-summary">${escapeHtml(as.overall.summary)}</div>
            ${attackerHtml}
            <div class="as-vectors">${vectorsHtml}</div>
        </div>`;
}

// ============================================================
// Subdomain Security Audit (Prompt 17)
// ============================================================

function renderSubdomainAudit(sa) {
    if (!sa || !sa.subdomains || sa.subdomains.length === 0) return '';

    const statusIcons = { protected: statusIconHtml('pass'), partial: statusIconHtml('warn'), exposed: statusIconHtml('fail') };

    // Summary stats
    let summaryHtml = '';
    (sa.summary_lines || []).forEach(line => {
        summaryHtml += `<div class="sua-summary-line">${escapeHtml(line)}</div>`;
    });

    // Callout
    let calloutHtml = '';
    if (sa.callout) {
        calloutHtml = `<div class="sua-callout">${escapeHtml(sa.callout)}</div>`;
    }

    // Table rows
    let rowsHtml = '';
    sa.subdomains.forEach(s => {
        const icon = statusIcons[s.status] || '';
        const existsText = s.exists ? 'Yes' : 'No';
        let mailText = 'n/a';
        if (s.exists) {
            mailText = s.sends_mail ? `Yes (${escapeHtml(s.mail_signals || '')})` : 'No';
        }
        const dmarcText = s.exists ? (s.has_own_dmarc ? 'Yes' : 'No') : 'n/a';

        rowsHtml += `
            <tr class="sua-row sua-row-${safeClass(s.color)}">
                <td class="sua-cell-sub">
                    <span class="sua-sub-name">${escapeHtml(s.subdomain)}</span>
                </td>
                <td>${existsText}</td>
                <td>${mailText}</td>
                <td>${dmarcText}</td>
                <td class="sua-cell-policy">${escapeHtml(s.policy_display)}</td>
                <td class="sua-cell-status">${icon} ${escapeHtml(s.status_label)}</td>
                <td class="sua-cell-action">
                    <button class="sua-audit-btn" data-domain="${escapeHtml(s.subdomain)}"
                            title="Audit ${escapeHtml(s.subdomain)} with the scope selected above">Audit ${ICON['arrow-right']}</button>
                </td>
            </tr>`;
    });

    return `
        <div class="sua-block">
            <div class="sua-header">
                <span class="sua-title">Subdomain Security</span>
                <span class="tag">${sa.total_probed} probed</span>
            </div>
            ${summaryHtml}
            ${calloutHtml}
            <details class="sua-details">
                <summary class="sua-toggle">
                    <span class="sua-toggle-icon">${ICON.chevron}</span>
                    Show ${sa.subdomains.length} subdomain${sa.subdomains.length === 1 ? '' : 's'}
                </summary>
                <div class="sua-table-wrap">
                    <table class="sua-table">
                        <thead>
                            <tr>
                                <th>Subdomain</th>
                                <th>Exists</th>
                                <th>Sends Mail</th>
                                <th>Own DMARC</th>
                                <th>Effective Policy</th>
                                <th>Status</th>
                                <th><span class="sr-only">Audit</span></th>
                            </tr>
                        </thead>
                        <tbody>${rowsHtml}</tbody>
                    </table>
                </div>
            </details>
        </div>`;
}

// Wire up "Audit" buttons for subdomain rows (delegated)
document.addEventListener('click', function(e) {
    const btn = e.target.closest('.sua-audit-btn');
    if (!btn) return;
    const sub = btn.dataset.domain;
    if (!sub) return;
    const input = document.getElementById('domain-input');
    if (input) input.value = sub;
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
    // Small delay so scroll starts before audit triggers
    setTimeout(() => { runAudit(sub); }, 120);
});

// ============================================================
// RFC 9989 Strict Validation
// ============================================================

function renderStrictValidation(sv, specLabel = 'RFC 9989') {
    if (!sv || !sv.categories || sv.categories.length === 0) return '';

    const statusIcon = {
        pass: `<span class="sv-icon sv-pass">${ICON.pass}</span>`,
        fail: `<span class="sv-icon sv-fail">${ICON.fail}</span>`,
        warn: `<span class="sv-icon sv-warn">${ICON.warn}</span>`
    };

    // Summary badge
    const summaryClass = sv.fail_count > 0 ? 'sv-summary-fail'
        : sv.warn_count > 0 ? 'sv-summary-warn' : 'sv-summary-pass';

    // Build category sections
    let categoriesHtml = '';
    sv.categories.forEach(cat => {
        let checksHtml = '';
        cat.checks.forEach(c => {
            const icon = statusIcon[c.status] || statusIcon.warn;
            checksHtml += `
                <div class="sv-check sv-check-${c.status}">
                    ${icon}
                    <span class="sv-check-msg">${escapeHtml(c.message)}</span>
                </div>`;
        });

        const catPass = cat.checks.filter(c => c.status === 'pass').length;
        const catTotal = cat.checks.length;
        const catClass = cat.checks.some(c => c.status === 'fail') ? 'sv-cat-fail'
            : cat.checks.some(c => c.status === 'warn') ? 'sv-cat-warn' : 'sv-cat-pass';

        categoriesHtml += `
            <div class="sv-category ${catClass}">
                <div class="sv-cat-header">
                    <span class="sv-cat-label">${escapeHtml(cat.label)}</span>
                    <span class="sv-cat-score">${catPass}/${catTotal}</span>
                </div>
                <div class="sv-checks">${checksHtml}</div>
            </div>`;
    });

    return `
        <div class="sv-block">
            <div class="sv-header">
                <div class="sv-header-left">
                    <span class="tag">${escapeHtml(specLabel)}</span>
                    <h6 class="sv-title">Strict Record Validation</h6>
                </div>
                <div class="sv-header-right">
                    <span class="sv-summary ${summaryClass}">${statusIconHtml(summaryClass.slice('sv-summary-'.length))}<span>${escapeHtml(sv.summary)}</span></span>
                    <span class="sv-score">${sv.pass_count}/${sv.total_count}</span>
                </div>
            </div>
            ${categoriesHtml}
        </div>`;
}

// ============================================================
// DMARC Record Breakdown
// ============================================================

function renderDmarcTagBreakdown(bd) {
    if (!bd || !bd.tags || bd.tags.length === 0) return '';

    // RFC 9989 status badge classes
    const dmarcbisClasses = {
        'current': 'rb-bis-current',
        'deprecated': 'rb-bis-deprecated',
        'new': 'rb-bis-new',
        'imported': 'rb-bis-new'
    };
    const dmarcbisLabels = {
        'current': 'Current',
        'deprecated': 'Removed in RFC 9989',
        'new': 'New in RFC 9989',
        // np is not new in RFC 9989: it was brought in from RFC 9091.
        'imported': 'From RFC 9091'
    };

    // Health verdict colors (5 states)
    const verdictClasses = {
        'ready': 'rb-verdict-ready',
        'compatible': 'rb-verdict-compatible',
        'monitoring': 'rb-verdict-monitoring',
        'attention': 'rb-verdict-attention',
        'misconfigured': 'rb-verdict-misconfigured'
    };

    // --- Health verdict header (Prompt 3) ---
    let verdictHtml = '';
    if (bd.health) {
        const h = bd.health;
        const cls = verdictClasses[h.status] || 'rb-verdict-attention';
        let reasonsHtml = '';
        if (h.reasons && h.reasons.length > 0) {
            reasonsHtml = h.reasons.map(r => `<span class="rb-verdict-reason">${escapeHtml(r)}</span>`).join('');
        }
        verdictHtml = `
            <div class="rb-verdict ${cls}">
                <div class="rb-verdict-top">
                    <span class="${tagClass({ ready: 'pass', monitoring: 'warn', attention: 'warn', misconfigured: 'fail' }[h.status])}">${escapeHtml(h.label)}</span>
                    <span class="rb-verdict-summary">${escapeHtml(h.summary)}</span>
                </div>
                ${reasonsHtml ? `<div class="rb-verdict-reasons">${reasonsHtml}</div>` : ''}
            </div>`;
    }

    // --- Tag rows ---
    let tagsHtml = '';
    bd.tags.forEach(tag => {
        const bisClass = dmarcbisClasses[tag.dmarcbis] || '';
        const bisLabel = dmarcbisLabels[tag.dmarcbis] || '';

        // Value display
        let valueDisplay;
        if (tag.is_absent && tag.value == null) {
            valueDisplay = '<span class="rb-absent">not set</span>';
        } else if (tag.is_default) {
            valueDisplay = `<span class="rb-default">${escapeHtml(tag.value)} <span class="rb-default-label">(default)</span></span>`;
        } else {
            valueDisplay = `<span class="rb-value">${escapeHtml(tag.value || '')}</span>`;
        }

        // Per-tag warnings
        let warningsHtml = '';
        if (tag.warnings && tag.warnings.length > 0) {
            warningsHtml = tag.warnings.map(w => {
                const warnClass = w.level === 'warning' ? 'rb-kv-warn' : 'rb-kv-info';
                return `<div class="${warnClass}">${escapeHtml(w.text)}</div>`;
            }).join('');
        }

        // Fallback chain (for np= absent)
        let chainHtml = '';
        if (tag.fallback_chain && tag.fallback_chain.length > 0) {
            const links = tag.fallback_chain.map(link => {
                const val = link.value != null ? `=${escapeHtml(link.value)}` : '';
                const cls = link.active ? 'rb-chain-active' : 'rb-chain-inactive';
                return `<span class="rb-chain-link ${cls}">${escapeHtml(link.tag)}${val}</span>`;
            }).join('<span class="rb-chain-arrow">&#8594;</span>');
            chainHtml = `<div class="rb-fallback-chain">${links}</div>`;
        }

        // RFC 9989 note callout
        let noteHtml = '';
        if (tag.dmarcbis_note) {
            noteHtml = `<div class="rb-bis-note"><span class="rb-bis-note-label">RFC 9989</span> ${escapeHtml(tag.dmarcbis_note)}</div>`;
        }

        tagsHtml += `
            <div class="rb-kv-row">
                <div class="rb-kv-header">
                    <code class="rb-kv-name">${escapeHtml(tag.tag)}=</code>
                    ${valueDisplay}
                    ${bisLabel ? `<span class="${bisClass === 'rb-bis-deprecated' ? 'tag tag-warn' : 'tag'}">${escapeHtml(bisLabel)}</span>` : ''}
                </div>
                <div class="rb-kv-label">${escapeHtml(tag.label)}</div>
                <div class="rb-kv-explain">${escapeHtml(tag.explanation || '')}</div>
                ${chainHtml}
                ${warningsHtml}
                ${noteHtml}
            </div>`;
    });

    // --- Configuration Warnings (Prompt 2) ---
    let configWarningsHtml = '';
    // A hidden warning is already said by the card's explanation and details.
    const shownWarnings = (bd.config_warnings || []).filter(w => !w.hidden);
    if (shownWarnings.length > 0) {
        let items = '';
        shownWarnings.forEach(w => {
            const cls = w.level === 'critical' ? 'rb-cw-critical'
                : w.level === 'info' ? 'rb-cw-info' : 'rb-cw-advisory';
            const icon = w.level === 'critical' ? ICON.fail
                : w.level === 'info' ? ICON.info : ICON.warn;
            const tagPills = w.tags.map(t => `<code class="tag tag-mono">${escapeHtml(t)}</code>`).join(' ');
            items += `
                <div class="rb-cw-item ${cls}">
                    <div class="rb-cw-header">
                        <span class="rb-cw-icon">${icon}</span>
                        <span class="rb-cw-title">${escapeHtml(w.title)}</span>
                        ${tagPills}
                    </div>
                    <div class="rb-cw-text">${w.html ? sanitizeHtml(w.text) : escapeHtml(w.text)}</div>
                </div>`;
        });
        configWarningsHtml = `
            <div class="rb-config-warnings">
                <div class="rb-cw-label">Configuration Analysis</div>
                ${items}
            </div>`;
    }

    // --- Migration Wizard (Prompt 3) ---
    let migrationHtml = '';
    if (bd.migration && bd.migration.steps && bd.migration.steps.length > 0) {
        let stepsHtml = '';
        bd.migration.steps.forEach(s => {
            const hasRecord = s.record_after ? `
                <div class="mw-record" tabindex="0">
                    <span class="mw-record-text">${escapeHtml(s.record_after)}</span>
                </div>` : '';
            const tagBadges = (s.tags_changed || []).map(t =>
                `<code class="tag tag-mono">${escapeHtml(t)}</code>`
            ).join(' ');

            stepsHtml += `
                <div class="mw-step">
                    <div class="mw-step-num">${s.step}</div>
                    <div class="mw-step-body">
                        <div class="mw-step-action">${escapeHtml(s.action)} ${tagBadges}</div>
                        <div class="mw-step-why">${escapeHtml(s.why)}</div>
                        ${hasRecord}
                    </div>
                </div>`;
        });

        migrationHtml = `
            <div class="mw-block">
                <div class="mw-header">
                    <h6 class="mw-title">Path to enforcement</h6>
                    <span class="mw-progress">${bd.migration.total_steps} step${bd.migration.total_steps === 1 ? '' : 's'}</span>
                </div>
                <div class="mw-steps">${stepsHtml}</div>
                <div class="mw-target">
                    <div class="mw-target-label">End state: enforcement</div>
                    <div class="record-block record-block-inset">
                        <span class="record-text">${escapeHtml(bd.migration.target_record)}</span>
                        <button class="copy-btn" aria-label="Copy to clipboard">Copy</button>
                    </div>
                    <div class="mw-target-note">${END_STATE_NOTE}</div>
                </div>
            </div>`;
    } else if (bd.migration && bd.migration.status === 'ready') {
        migrationHtml = `
            <div class="mw-block mw-ready">
                <span class="mw-ready-check">${ICON.pass}</span>
                <span class="mw-ready-text">No migration needed. This record is RFC 9989 Ready.</span>
            </div>`;
    }

    // --- Why RFC 9989? Education Section (Prompt 4) ---
    let whyHtml = '';
    if (bd.why_dmarcbis && bd.why_dmarcbis.sections) {
        let sectionsHtml = '';
        bd.why_dmarcbis.sections.forEach(sec => {
            let body = '';
            if (sec.content) {
                body += `<p class="wd-content">${escapeHtml(sec.content)}</p>`;
            }
            if (sec.items && sec.items.length > 0) {
                body += sec.items.map(item =>
                    `<div class="wd-item">${escapeHtml(item)}</div>`
                ).join('');
            }
            if (sec.verdict_scale) {
                body += '<div class="wd-scale">';
                sec.verdict_scale.forEach(v => {
                    const active = v.status === sec.current_verdict ? ' wd-scale-active' : '';
                    body += `<span class="wd-scale-item wd-scale-${safeClass(v.color)}${active}"${active ? ' aria-current="true"' : ''}>${escapeHtml(v.label)}</span>`;
                });
                body += '</div>';
            }
            sectionsHtml += `
                <div class="wd-section">
                    <div class="wd-section-title">${escapeHtml(sec.title)}</div>
                    ${body}
                </div>`;
        });

        whyHtml = `
            <div class="wd-block">
                <details>
                    <summary class="wd-summary">
                        <span class="wd-summary-icon">${ICON.book}</span>
                        <span class="wd-summary-text">Why RFC 9989?</span>
                    </summary>
                    <div class="wd-body">${sectionsHtml}</div>
                </details>
            </div>`;
    }

    // --- Record Builder ("Fix It For Me") ---
    let builderHtml = '';
    if (bd.record_builder) {
        builderHtml = renderRecordBuilder(bd.record_builder);
    }

    return `
        <div class="record-breakdown">
            <div class="rb-header">
                <h6 class="rb-title">DMARC Record Breakdown</h6>
            </div>
            ${verdictHtml}
            <div class="rb-kvs">${tagsHtml}</div>
            ${configWarningsHtml}
            ${migrationHtml}
            ${builderHtml}
            ${whyHtml}
        </div>`;
}

// ============================================================
// Record Builder
// ============================================================

function renderRecordBuilder(rb) {
    if (!rb) return '';

    // ── Ready mode: no changes needed ──
    if (rb.mode === 'ready') {
        let suggestionsHtml = '';
        if (rb.suggestions && rb.suggestions.length > 0) {
            const items = rb.suggestions.map(s =>
                `<div class="rcb-suggestion">
                    <code class="tag tag-mono">${escapeHtml(s.tag)}</code>
                    <span>${escapeHtml(s.reason)}</span>
                </div>`
            ).join('');
            suggestionsHtml = `
                <div class="rcb-suggestions">
                    <div class="rcb-suggestions-label">Optional improvements</div>
                    ${items}
                </div>`;
        }
        return `
            <div class="rcb-block rcb-ready">
                <div class="rcb-header">
                    <h6 class="rcb-title">Record Builder</h6>
                    <span class="tag tag-pass">No changes needed</span>
                </div>
                <p class="rcb-ready-msg">Your DMARC record is RFC 9989 Ready. No modifications required.</p>
                ${suggestionsHtml}
            </div>`;
    }

    const isFirst = rb.mode === 'first_record';
    const title = isFirst ? 'Your First DMARC Record' : 'Record Builder';

    // ── Diff view ──
    let diffHtml = '';
    if (!isFirst && rb.current_record) {
        // Parse both records into tag maps for diff coloring
        const curTags = _parseRecordTags(rb.current_record);
        const recTags = _parseRecordTags(rb.recommended_record);
        const changedTagNames = new Set(rb.changes.map(c => c.tag));

        diffHtml = `
            <div class="rcb-diff">
                <div class="rcb-diff-side rcb-diff-current">
                    <div class="rcb-diff-label">Current Record</div>
                    <div class="rcb-diff-record">${_renderDiffRecord(curTags, changedTagNames, 'current', rb.changes)}</div>
                </div>
                <div class="rcb-diff-arrow">${ICON['arrow-right']}</div>
                <div class="rcb-diff-side rcb-diff-recommended">
                    <div class="rcb-diff-label">Recommended Record</div>
                    <div class="rcb-diff-record">${_renderDiffRecord(recTags, changedTagNames, 'recommended', rb.changes)}</div>
                </div>
            </div>`;
    }

    // ── Changes list ──
    let changesHtml = '';
    if (rb.changes && rb.changes.length > 0) {
        const items = rb.changes.map(c => {
            let actionLabel, actionClass;
            if (c.action === 'added') { actionLabel = 'Added'; actionClass = 'rcb-added'; }
            else if (c.action === 'removed') { actionLabel = 'Removed'; actionClass = 'rcb-removed'; }
            else { actionLabel = 'Changed'; actionClass = 'rcb-changed'; }

            let valueDisplay = '';
            if (c.action === 'removed') {
                valueDisplay = `<code class="rcb-val-old">${escapeHtml(c.tag)}=${escapeHtml(c.old)}</code>`;
            } else if (c.action === 'changed' && c.old) {
                valueDisplay = `<code class="rcb-val-old">${escapeHtml(c.old)}</code> <span class="rcb-arrow">&rarr;</span> <code class="rcb-val-new">${escapeHtml(c.tag)}=${escapeHtml(c.value)}</code>`;
            } else {
                valueDisplay = `<code class="rcb-val-new">${escapeHtml(c.tag)}=${escapeHtml(c.value)}</code>`;
            }

            return `
                <div class="rcb-change ${actionClass}">
                    <div class="rcb-change-top">
                        <span class="${tagClass({ 'rcb-added': 'pass', 'rcb-removed': 'fail', 'rcb-changed': 'warn' }[actionClass])}">${actionLabel}</span>
                        ${valueDisplay}
                    </div>
                    <div class="rcb-change-reason">${escapeHtml(c.reason)}</div>
                </div>`;
        }).join('');

        changesHtml = `
            <div class="rcb-changes">
                <div class="rcb-changes-label">${rb.changes.length} change${rb.changes.length !== 1 ? 's' : ''}</div>
                ${items}
            </div>`;
    }

    // ── First record note ──
    let firstNoteHtml = '';
    if (isFirst) {
        firstNoteHtml = `<div class="rcb-first-note">Start with monitoring. Once you have reviewed reports and confirmed legitimate senders align, follow Path to enforcement to full enforcement.</div>`;
    }

    // ── Deploy instructions ──
    let deployHtml = '';
    if (rb.deploy && rb.deploy.inherited_from && rb.deploy.inherited_policy === 'reject') {
        // Already reject by inheritance: nothing published at this name
        // protects it further, and the records above are the parent's.
        deployHtml = `
            <div class="rcb-deploy">
                <div class="rcb-deploy-label">Deployment</div>
                <div class="rcb-deploy-item">The policy is inherited from ${escapeHtml(rb.deploy.inherited_from)}, and changes are made there.</div>
            </div>`;
    } else if (rb.deploy) {
        const d = rb.deploy;
        const replaceNote = d.replace_existing
            ? 'Replace your existing DMARC record. Do not add a second one.'
            : 'Add this as a new TXT record.';
        const inheritedNote = d.inherited_from
            ? `<div class="rcb-deploy-item">This record is at ${escapeHtml(d.inherited_from)}, the organizational domain. This name has no record of its own and inherits its policy from there, so changes are made at ${escapeHtml(d.inherited_from)}.</div>`
            : '';
        deployHtml = `
            <div class="rcb-deploy">
                <div class="rcb-deploy-label">Deployment</div>
                <div class="rcb-deploy-item"><strong>Host:</strong> <code>${escapeHtml(d.host)}</code></div>
                <div class="rcb-deploy-item"><strong>Type:</strong> TXT</div>
                ${inheritedNote}
                <div class="rcb-deploy-item">${escapeHtml(replaceNote)}</div>
                <div class="rcb-deploy-item">${escapeHtml(d.note_ttl)}</div>
                <div class="rcb-deploy-item">After publishing, re-run this audit to verify.</div>
            </div>`;
    }

    return `
        <div class="rcb-block">
            <div class="rcb-header">
                <h6 class="rcb-title">${escapeHtml(title)}</h6>
            </div>
            ${firstNoteHtml}
            ${diffHtml}
            ${changesHtml}
            <div class="rcb-result">
                <div class="rcb-result-label">${isFirst ? 'Recommended starting record' : 'End state: enforcement'}</div>
                <div class="rcb-result-record record-block record-block-inset">
                    <span class="record-text">${escapeHtml(rb.recommended_record)}</span>
                    <button class="copy-btn" aria-label="Copy to clipboard">Copy</button>
                </div>
                ${isFirst ? '' : `<div class="mw-target-note">${END_STATE_NOTE}</div>`}
            </div>
            ${deployHtml}
        </div>`;
}

function _parseRecordTags(record) {
    const tags = [];
    if (!record) return tags;
    record.split(';').forEach(part => {
        part = part.trim();
        if (!part) return;
        const eq = part.indexOf('=');
        if (eq > 0) {
            tags.push({ key: part.substring(0, eq).trim().toLowerCase(), raw: part.trim() });
        }
    });
    return tags;
}

function _renderDiffRecord(tags, changedSet, side, changes) {
    // Build a set of removed tags (only relevant for current side)
    const removedTags = new Set(changes.filter(c => c.action === 'removed').map(c => c.tag));
    const addedTags = new Set(changes.filter(c => c.action === 'added').map(c => c.tag));

    return tags.map(t => {
        let cls = '';
        if (changedSet.has(t.key)) {
            if (side === 'current') {
                if (removedTags.has(t.key)) cls = 'rcb-hl-removed';
                else cls = 'rcb-hl-modified';
            } else {
                if (addedTags.has(t.key)) cls = 'rcb-hl-added';
                else cls = 'rcb-hl-modified';
            }
        }
        const hl = { 'rcb-hl-removed': ' tag-fail rcb-hl-removed', 'rcb-hl-added': ' tag-pass',
            'rcb-hl-modified': ' tag-warn' }[cls] || '';
        return `<span class="tag tag-mono${hl}">${escapeHtml(t.raw)}</span>`;
    }).join('<span class="rcb-diff-sep">;</span> ');
}

// ============================================================
// Tree Walk Visualization
// ============================================================

function renderTreeWalk(tw) {
    if (!tw || !tw.steps || tw.steps.length === 0) return '';

    // Simple mode: domain has its own DMARC record (1 step, found at author domain)
    const isSimple = tw.steps.length === 1 && tw.steps[0].found && !tw.is_subdomain;
    return isSimple ? renderTreeWalkSimple(tw) : renderTreeWalkFull(tw);
}

function renderTreeWalkSimple(tw) {
    const domain = escapeHtml(tw.domain);
    const policy = escapeHtml(tw.effective_policy || 'none');
    const policyClass = policy === 'reject' ? 'tag-pass'
        : policy === 'quarantine' ? 'tag-warn'
            : '';

    return `
        <div class="tree-walk tree-walk-simple tw-animated">
            <div class="tw-header-row">
                <h6 class="tree-walk-header">DMARC Policy Discovery (DNS tree walk)</h6>
                <a class="tag tag-hit" href="https://www.rfc-editor.org/rfc/rfc9989.html"
                   target="_blank" rel="noopener">RFC 9989</a>
            </div>
            <div class="tw-simple-body">
                <span class="tw-simple-check">${ICON.pass}</span>
                <span><strong>${domain}</strong> publishes its own DMARC record. No policy inheritance needed.</span>
            </div>
            <div class="tw-simple-policy">
                Policy: <span class="tag tag-mono ${policyClass}">${policy}</span>
            </div>
            <div class="tw-footnote">
                Under <a href="https://www.rfc-editor.org/rfc/rfc9989.html" target="_blank" rel="noopener">RFC 9989</a>,
                receivers walk up the DNS hierarchy to find an applicable DMARC policy when a domain lacks its own record.
                This domain has a direct record, so the walk is not needed.
            </div>
        </div>`;
}

function renderTreeWalkFull(tw) {
    const specUrl = 'https://www.rfc-editor.org/rfc/rfc9989.html';
    const stepCount = tw.steps.length;
    // Each step lands 150ms after the previous; metadata appears after the last step
    const stepInterval = 0.15;            // seconds between steps
    const lastStepLands = 0.05 + (stepCount - 1) * stepInterval + 0.35; // delay + anim duration
    const metaDelay = (lastStepLands + 0.1).toFixed(2);

    let html = `
        <div class="tree-walk tw-animated">
            <div class="tw-header-row">
                <h6 class="tree-walk-header">DMARC Policy Discovery (DNS tree walk)</h6>
                <a class="tag tag-hit" href="${specUrl}" target="_blank" rel="noopener">RFC 9989</a>
            </div>`;

    // Educational intro
    if (!tw.policy_source) {
        html += `<div class="tw-intro">This domain does not have its own DMARC record.
            Under <a href="${specUrl}" target="_blank" rel="noopener">RFC 9989</a>,
            receivers walk up the DNS hierarchy looking for an applicable policy.
            <strong>No policy was found.</strong></div>`;
    } else if (tw.is_subdomain) {
        html += `<div class="tw-intro">This domain does not have its own DMARC record.
            Under <a href="${specUrl}" target="_blank" rel="noopener">RFC 9989</a>,
            receivers walk up the DNS hierarchy to find an applicable policy.</div>`;
    }

    // Timeline steps  --  pre-scan to find policy source index for line coloring
    const policyIdx = tw.steps.findIndex((s, i) =>
        s.found && tw.policy_source && s.domain === tw.policy_source && tw.is_subdomain);

    html += '<div class="tree-walk-steps">';
    tw.steps.forEach((step, i) => {
        const isLast = i === tw.steps.length - 1;
        const isPolicySource = step.found && tw.policy_source &&
            step.domain === tw.policy_source && tw.is_subdomain;
        const statusClass = step.found ? 'tw-found' : 'tw-notfound';
        const sourceClass = isPolicySource ? 'tw-policy-source' : '';
        const connector = isLast ? 'tw-last' : '';
        // Line on the step before the policy source turns green (leads into it)
        const lineColor = (policyIdx > 0 && i === policyIdx - 1) ? 'tw-line-to-found' : '';

        const stepDelay = (0.05 + i * stepInterval).toFixed(2);
        const lineDelay = (0.05 + i * stepInterval + 0.13).toFixed(2);

        html += `<div class="tw-step ${statusClass} ${sourceClass} ${lineColor} ${connector}" data-anim-delay="${stepDelay}s">`;
        html += `<div class="tw-connector" data-line-delay="${lineDelay}s"><div class="tw-dot"></div></div>`;
        html += `<div class="tw-content">`;
        html += `<div class="tw-domain">${escapeHtml(step.query || '_dmarc.' + step.domain)}</div>`;
        html += `<div class="tw-label">${escapeHtml(step.label)}`;
        if (isPolicySource) html += ` <span class="tag">Policy source</span>`;
        if (step.stop_reason) html += ` &middot; stopped (${escapeHtml(step.stop_reason)})`;
        html += `</div>`;
        // A lookup that never completed learned nothing, which is not the
        // same as a level with no record (dmarc_tree_walk.py).
        if (step.found && step.record) {
            html += `<div class="tw-record">${escapeHtml(step.record)}</div>`;
        } else if (step.lookup_failed) {
            html += `<div class="tw-norecord tw-lookup-failed">${statusIconHtml('unavailable')}<span>Lookup failed</span></div>`;
        } else {
            html += `<div class="tw-norecord">No DMARC record</div>`;
        }
        html += `</div></div>`;
    });
    html += '</div>';

    if (tw.walk_incomplete) {
        html += `<div class="tw-footnote tw-incomplete">At least one lookup in this walk did not complete, so a policy published at that level could not be read.</div>`;
    }

    // Metadata summary
    if (tw.policy_source) {
        const policy = escapeHtml(tw.effective_policy || 'none');
        const policyClass = policy === 'reject' ? 'tag-pass'
            : policy === 'quarantine' ? 'tag-warn'
                : '';
        const tag = tw.applied_tag || 'p';
        const tagExplanation = getTagExplanation(tag, tw);

        html += `<div class="tw-meta" data-anim-delay="${metaDelay}s">`;

        if (tw.org_domain) {
            html += `<div class="tw-meta-row">
                <span class="tw-meta-label">Organizational Domain</span>
                <span class="tw-meta-value"><code>${escapeHtml(tw.org_domain)}</code></span>
            </div>`;
        }

        html += `<div class="tw-meta-row">
            <span class="tw-meta-label">Effective Policy</span>
            <span class="tw-meta-value"><span class="tag tag-mono ${policyClass}">${policy}</span>
                from <strong>${escapeHtml(tw.policy_source)}</strong></span>
        </div>`;

        html += `<div class="tw-meta-row">
            <span class="tw-meta-label">Applied Tag</span>
            <span class="tw-meta-value"><code>${escapeHtml(tag)}</code>: ${tagExplanation}</span>
        </div>`;

        const walkQueries = tw.query_count != null ? tw.query_count : (tw.steps.length - 1);
        html += `<div class="tw-meta-row">
            <span class="tw-meta-label">Walk Queries</span>
            <span class="tw-meta-value">${walkQueries} of 7 max, after the lookup at the domain itself</span>
        </div>`;

        html += `</div>`;

        // Note for inherited policies
        if (tw.is_subdomain) {
            html += `<div class="tw-footnote" data-anim-delay="${metaDelay}s">
                This subdomain has no DMARC record of its own, so receivers apply the policy found at the domain named above.
            </div>`;
        }
    } else {
        html += `<div class="tw-summary tw-no-policy" data-anim-delay="${metaDelay}s">No DMARC policy found in the DNS hierarchy.</div>`;
    }

    html += '</div>';
    return html;
}

function getTagExplanation(tag, tw) {
    switch (tag) {
        case 'sp':
            return 'the parent domain\'s <code>sp</code> (subdomain policy), which it explicitly set for subdomains';
        case 'np':
            return 'the parent domain\'s <code>np</code> (non-existent subdomain policy), because this domain does not exist in DNS';
        case 'p':
            if (tw.is_subdomain) {
                return 'the parent domain\'s <code>p</code> (domain policy), used as fallback because no <code>sp</code> tag was set';
            }
            return 'this domain\'s own <code>p</code> (domain policy)';
        default:
            return `<code>${escapeHtml(tag)}</code>`;
    }
}

// ============================================================
// RFC 9989 Readiness
// ============================================================

// The executive summary of the result on screen, set by renderResults
// before any card renders.
let _execSummary = null;

function renderDmarcbisReadiness(readiness) {
    if (!readiness || readiness.status === 'no_record') return '';

    // Doc 70: no pass count beside it. The label is the DMARC health verdict
    // and the checklist is a different list, so a count could read 2/2 next
    // to "In progress"; the label and the row icons carry it.
    // One label and one colour per result: the executive summary's RFC 9989
    // tile. This block used to keep its own table, which put a red "Needs
    // Update" beside an amber "In Progress" tile for the same record.
    const tile = (_execSummary && _execSummary.dmarcbis_readiness) || {};
    const statusLabel = tile.label || '';
    const statusClass = COLOR_STATE[tile.color];

    // Checklist items
    let checklistHtml = '';
    readiness.checklist.forEach(item => {
        const iconClass = item.status === 'pass' ? 'tw-hit'
            : item.status === 'warn' ? 'tw-psd'
                : 'dbis-info-icon';
        const icon = item.status === 'pass' ? ICON.pass
            : item.status === 'warn' ? ICON.warn
                : ICON.info;
        const detail = item.detail
            ? `<span class="tag tag-mono">${escapeHtml(item.detail)}</span>`
            : '';

        // Per-tag deprecation details (expanded under the checklist item).
        // Each row shows a source badge so the reader can tell whether the
        // change is mandated by RFC 9989 or our editorial suggestion.
        let subDetailsHtml = '';
        if (item.deprecated_details && item.deprecated_details.length > 0) {
            let depItems = '';
            item.deprecated_details.forEach(dep => {
                const source = dep.source || 'editorial';
                const isSpec = source === 'spec_required';
                const badgeClass = isSpec ? 'tag tag-warn' : 'tag';
                const badgeLabel = isSpec ? 'Spec-required' : 'Editorial';
                const ref = dep.spec_reference
                    ? `<span class="dbis-spec-ref">${escapeHtml(dep.spec_reference)}</span>`
                    : '';
                depItems += `
                    <div class="dbis-dep-item">
                        <span class="tag tag-mono">${escapeHtml(dep.tag)}</span>
                        <span class="${badgeClass}">${badgeLabel}</span>
                        ${ref}
                        <span class="dbis-dep-reason">${escapeHtml(dep.reason)}</span>
                    </div>`;
            });
            subDetailsHtml = `<div class="dbis-dep-details">${depItems}</div>`;
        }

        // NP precedence chain
        if (item.np_chain && item.np_chain.length > 0) {
            let chainItems = item.np_chain.map(link => {
                const val = link.value != null ? `=${escapeHtml(link.value)}` : '';
                const cls = link.active ? 'dbis-chain-active' : 'dbis-chain-inactive';
                return `<span class="dbis-chain-link ${cls}">${escapeHtml(link.tag)}${val}</span>`;
            }).join('<span class="dbis-chain-arrow">&#8594;</span>');
            let fallbackNote = item.np_fallback_note
                ? `<div class="dbis-chain-note">${escapeHtml(item.np_fallback_note)}</div>`
                : '';
            // RFC 9989 §4.7 does not require np to be present, so any
            // suggestion to add it is editorial. Render a badge + the
            // full editorial recommendation text when one is available.
            let editorialBlock = '';
            if (item.recommendation) {
                editorialBlock = `
                    <div class="dbis-editorial-note">
                        <span class="tag">Editorial</span>
                        <span class="dbis-editorial-text">${escapeHtml(item.recommendation)}</span>
                    </div>`;
            }
            subDetailsHtml += `<div class="dbis-np-chain">
                <div class="dbis-chain-label">Non-existent subdomain policy precedence:</div>
                <div class="dbis-chain-links">${chainItems}</div>
                ${fallbackNote}
                ${editorialBlock}
            </div>`;
        }

        checklistHtml += `
            <div class="dbis-check-item">
                <span class="${iconClass}">${icon}</span>
                <span class="dbis-check-label">${escapeHtml(item.label)}</span>
                ${detail}
            </div>
            ${subDetailsHtml}`;
    });

    // Suggested record with changes
    let suggestedHtml = '';
    if (readiness.suggested_record && readiness.changes && readiness.changes.length > 0) {
        let changesHtml = '';
        readiness.changes.forEach(change => {
            const changeClass = change.type === 'removed' ? 'tag tag-fail' : 'tag tag-pass';
            const changeLabel = change.type === 'removed' ? 'Removed' : 'Added';
            changesHtml += `
                <div class="dbis-change">
                    <span class="${changeClass}">${changeLabel}</span>
                    <span class="tag tag-mono">${escapeHtml(change.tag)}</span>
                    <span class="dbis-change-reason">${escapeHtml(change.reason)}</span>
                </div>`;
        });

        suggestedHtml = `
            <div class="dbis-suggested">
                <div class="dbis-suggested-label">Next edit: clean up the record, same policy</div>
                <div class="record-block record-block-inset-lg">
                    <span class="record-text">${escapeHtml(readiness.suggested_record)}</span>
                </div>
                <div class="dbis-changes">${changesHtml}</div>
            </div>`;
    }

    return `
        <div class="dbis-readiness-block">
            <div class="dbis-header">
                <div class="dbis-header-left">
                    <span class="tag">RFC 9989</span>
                    <span class="dbis-title">RFC 9989 Readiness</span>
                </div>
                <div class="dbis-header-right">
                    ${statusLabel ? `<span class="${tagClass(statusClass)}">${escapeHtml(statusLabel)}</span>` : ''}
                </div>
            </div>
            <div class="dbis-checklist">${checklistHtml}</div>
            ${suggestedHtml}
        </div>`;
}

// ============================================================
// Executive Summary (Prompt 16)
// ============================================================

function renderExecutiveSummary(es, roadmap) {
    if (!es) return { box: '', tech: '' };

    const sp = es.spoofing_protection || {};
    const pc = es.protocol_coverage || {};

    // Progress ring SVG for protocol coverage
    const pct = pc.total ? (pc.configured / pc.total) : 0;
    const circumference = 2 * Math.PI * 18;
    const dashOffset = circumference * (1 - pct);
    // Coverage counts what is adopted; it is not a defect, so it is never
    // red or amber. Neutral when nothing in the denominator was assessable.
    const ringColor = pc.total ? 'var(--primary)' : 'var(--text-tertiary)';
    const ringText = pc.total ? `${pc.configured}/${pc.total}` : 'n/a';

    const ringSvg = `<svg class="es-ring" width="44" height="44" viewBox="0 0 44 44">
        <circle cx="22" cy="22" r="18" fill="none" stroke="var(--border)" stroke-width="3"/>
        <circle cx="22" cy="22" r="18" fill="none" stroke="${ringColor}" stroke-width="3"
            stroke-dasharray="${circumference}" stroke-dashoffset="${dashOffset}"
            stroke-linecap="round" transform="rotate(-90 22 22)"/>
    </svg>`;

    // The panel shortcuts point at panels inside the DMARC card's collapsed
    // Details; openCard opens every section around them. A run with no DMARC
    // card (dns_security) gets neither.
    let techActions = '';
    const dmarcCard = (lastAuditData && lastAuditData.checks || []).find(c => c.name === 'DMARC');
    if (dmarcCard && dmarcCard.attack_surface) {
        techActions += `<button class="es-action" data-scroll-to="dmarc-attack-surface">View Attack Surface</button>`;
    }
    if (es.has_record_builder && dmarcCard && dmarcCard.record_builder) {
        techActions += `<button class="es-action" data-scroll-to="dmarc-record-builder">Copy Recommended Record</button>`;
    }

    // The headline box answers the question; the tiles and the
    // deliverability sentence are evidence, kept in a closed Technical
    // summary at the top of the technical layer instead of in the box.
    const box = `<div class="es-block es-state-${safeClass(es.headline_state || 'neutral')}" id="executive-summary">
        ${_headlineHtml(es, roadmap)}
        ${_defensiveHtml(lastAuditData)}
        ${_unreadNoteHtml(es)}
    </div>`;

    const tech = `<div class="es-tech-wrap">
        <button class="es-action es-tech-toggle" type="button" aria-expanded="false" aria-controls="es-tech">Technical summary</button>
        <div class="es-tech is-hidden" id="es-tech">
            <div class="es-metrics">
                <div class="es-metric">
                    <div class="es-metric-value es-color-${safeClass(sp.color)}">${escapeHtml(sp.label)}</div>
                    <div class="es-metric-label">Spoofing Protection</div>
                    <div class="es-metric-detail">${escapeHtml(sp.detail)}</div>
                </div>
                <div class="es-metric">
                    <div class="es-metric-ring">${ringSvg}<span class="es-ring-text">${escapeHtml(ringText)}</span></div>
                    <div class="es-metric-label">Protocol Coverage</div>
                </div>
            </div>

            ${es.deliverability_summary ? `<div class="es-deliverability">
                <span class="deliv-icon">${ICON.mail}</span>
                <span><strong>Email deliverability:</strong> ${escapeHtml(es.deliverability_summary)}</span>
            </div>` : ''}

            ${techActions ? `<div class="es-actions es-tech-actions">${techActions}</div>` : ''}
        </div>
    </div>`;

    return { box, tech };
}

// One glyph per headline state. The headline carries the meaning, so the
// icon is hidden from assistive technology.
const HEADLINE_ICONS = {
    'shield-check': '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    'shield-x': '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m14.5 9.5-5 5"/><path d="m9.5 9.5 5 5"/>',
    'shield-half': '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 2.6V21.9C8 20.5 5 18 5 13V6.2c2.4 0 5-1.3 7-3.6z" fill="currentColor" stroke="none"/>',
    'warning': '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4"/><path d="M12 17h.01"/>',
    'refresh': '<path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/>',
};

// Counts from the same tally the What to do heading uses, so the two
// cannot disagree. Optional extras count once, as optional.
function planCounts(rm) {
    const n = { critical: 0, high: 0, medium: 0, low: 0 };
    let optional = 0;
    ((rm && rm.items) || []).forEach(i => {
        if (isOptionalPlanItem(i)) optional += 1;
        else if (Object.prototype.hasOwnProperty.call(n, i.priority)) n[i.priority] += 1;
    });
    return { n, fixes: n.critical + n.high + n.medium, optional: n.low + optional };
}

// The count at the head of What to do and the count in the headline box
// are one list of parts, so they cannot disagree. Each part names the tier
// its rows carry.
function planTierParts(rm) {
    const { n, optional } = planCounts(rm);
    const parts = [];
    if (n.critical) parts.push({ tier: 'critical', text: `${n.critical} to fix now` });
    if (n.high) parts.push({ tier: 'high', text: `${n.high} important` });
    if (n.medium) parts.push({ tier: 'medium', text: `${n.medium} recommended` });
    if (optional) parts.push({ tier: 'low', text: `${optional} optional` });
    return parts;
}

// "What to do: 1 important, 1 recommended, 5 optional", each count a button
// that scrolls to its first row.
function headlineSubline(rm, data) {
    const parts = planTierParts(rm);
    // On Who sends as you the map can hold work the plan has no row for.
    const mapParts = senderMapOpenParts(data);
    if (!parts.length && !mapParts.length) return '<span class="es-subline-text">Nothing to fix.</span>';
    const links = parts.map(p => `<button type="button" class="es-count" data-plan-tier="${p.tier}">${escapeHtml(p.text)}</button>`)
        .concat(mapParts.map(p => `<button type="button" class="es-count" data-smap-jump="${p.jump}">${escapeHtml(p.text)}</button>`));
    return `<span class="es-subline-text">What to do:</span> <span class="es-counts">${links.join('')}</span>`;
}

function _headlineHtml(es, roadmap) {
    const state = ['pass', 'warn', 'fail'].includes(es.headline_state) ? es.headline_state : 'neutral';
    const paths = HEADLINE_ICONS[es.headline_icon];
    const icon = paths
        ? `<span class="es-icon" aria-hidden="true"><svg viewBox="0 0 24 24" width="22" height="22" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" focusable="false">${paths}</svg></span>`
        : '';
    // A result from before the headline existed shows its verdict, as the
    // PDF does. An explicit null is a run that left DMARC out: no headline.
    const headline = Object.prototype.hasOwnProperty.call(es, 'headline')
        ? (es.headline || '') : (es.verdict || '');
    // The no-mail headline already ends "Nothing to fix.", and the audit
    // could not rank anything when a lookup failed: no subline for either.
    const unread = es.biggest_risk_severity === 'unknown'
        || (es.biggest_risk || '').startsWith('This audit could not read');
    // The server says so since #396; an older cached result has no field.
    const hide = typeof es.hide_counts === 'boolean'
        ? es.hide_counts : (unread || /Nothing to fix\.?$/.test(headline));
    const sub = hide ? '' : headlineSubline(roadmap, lastAuditData);
    return `<div class="es-head es-head-${state}">
        ${icon}
        <div class="es-head-text">
            ${headline ? `<div class="es-verdict">${escapeHtml(headline)}</div>` : ''}
            ${sub ? `<p class="es-subline">${sub}</p>` : ''}
        </div>
    </div>`;
}

// The headline box used to repeat the first three plan rows as "Do these
// first", right above the plan that lists them (removed 2026-10-25). It
// keeps only the could-not-read message, which has no plan row.
function _unreadNoteHtml(es) {
    const risk = es.biggest_risk || '';
    const unread = es.biggest_risk_severity === 'unknown' || risk.startsWith('This audit could not read');
    return `<div class="es-first">${unread ? `<p class="es-first-note">${escapeHtml(risk)}</p>` : ''}</div>`;
}

// The Defensive DNS signals, which used to be a box of their own above the
// cards, as part of the short answer.
function _defensiveHtml(data) {
    if (!data || !data.defensive_dns) return '';
    const signalLabels = {
        'null_mx': 'Null MX (no inbound email)',
        'null_spf': 'Null SPF (no outbound email)',
        'dmarc_reject': 'DMARC reject (block spoofing)',
    };
    const signalHtml = (data.defensive_signals || []).map(s =>
        `<span class="defensive-signal">${escapeHtml(signalLabels[s] || s)}</span>`
    ).join('');
    return `<div class="es-defensive">
        <div class="es-defensive-body"><strong>Defensive DNS.</strong> This domain publishes records that close some or all of its email directions. The signals below show which. Publishing them is a security best practice for domains that do not send or receive mail.</div>
        <div class="defensive-signals">${signalHtml}</div>
    </div>`;
}

// ============================================================
// Priorities
// ============================================================

// The count beside the heading, in the words the pills use. Optional extras
// are counted once, as optional, whatever their tier.
function priorityTierSummary(rm) {
    return planTierParts(rm).map(p => p.text).join(', ');
}

// One row per roadmap item, in the roadmap's order, with the optional
// extras gathered at the end under one closed toggle. The icon is the
// card's status: fail, warn or absent, and info for a suggestion on a
// passing card. Doc 92: a closed row leads with the plain consequence when
// the backend sends one, with the instruction under it; opening it answers
// why it matters, what to paste, who does it and how to confirm it worked.
function renderPriorities(rm, checks, resilience, dnsHost) {
    const cards = {};
    (checks || []).forEach(c => { if (c && c.name) cards[c.name] = c; });

    const items = (rm && rm.items) || [];
    const main = items.filter(i => !isOptionalPlanItem(i));
    const extras = items.filter(i => isOptionalPlanItem(i));

    // The first row, the most severe, opens with its fix on show: the reader
    // should not have to find a chevron to learn what to paste. When nothing
    // but optional extras remain, the group opens to show its first row.
    const openFirstExtra = main.length === 0;
    let html = main.map((item, i) => _priorityRow(item, cards, resilience, false, dnsHost, i === 0)).join('');
    if (extras.length > 0) {
        const groupId = `plan-optional-${++_planSeq}`;
        html += `<div class="plan-optional">
            <button type="button" class="plan-optional-toggle" aria-expanded="${openFirstExtra}" aria-controls="${groupId}">
                <span>Optional extras (${extras.length})</span>
                <span class="priority-chevron" aria-hidden="true">${ICON.chevron}</span>
            </button>
            <div class="plan-optional-body${openFirstExtra ? '' : ' is-hidden'}" id="${groupId}">
                ${extras.map((item, i) => _priorityRow(item, cards, resilience, true, dnsHost, openFirstExtra && i === 0)).join('')}
            </div>
        </div>`;
    }
    return html;
}

// The first row of a tier, opened and scrolled to. A row in the closed
// optional group opens the group first.
function openPlanTier(tier) {
    const row = document.querySelector(`#priority-list .priority-row[data-tier="${tier}"]`);
    if (!row) return;
    const group = row.closest('.plan-optional-body');
    if (group && group.classList.contains('is-hidden')) {
        const toggle = document.querySelector(`[aria-controls="${group.id}"]`);
        if (toggle) toggle.click();
    }
    const head = row.querySelector('.priority-head');
    if (head && head.getAttribute('aria-expanded') !== 'true') head.click();
    const headerH = document.querySelector('.site-header')?.offsetHeight || 0;
    const y = row.getBoundingClientRect().top + window.pageYOffset - headerH - 12;
    window.scrollTo({ top: y, behavior: scrollBehavior() });
}

function _priorityRow(item, cards, resilience, optional, dnsHost, open) {
    const st = ['fail', 'warn', 'absent'].includes(item.status) ? item.status : 'info';
    const anchor = `check-${(item.protocol || '').toLowerCase().replace(/[^a-z0-9]/g, '-')}`;
    const card = cards[item.protocol];
    const bodyId = `plan-body-${++_planSeq}`;

    const why = _planWhy(item, card, resilience);
    const what = _planWhat(item, card, anchor);
    const confirm = _planConfirm(card, what.hasPropagation);

    // A row in the optional group says so, whatever tier it came with.
    const tier = optional ? 'low' : item.priority;
    const tierLabel = TIER_LABELS[tier] || sentenceCase(tier || '');
    const plain = item.plain_head && item.plain_head !== item.action ? item.plain_head : '';

    const part = (label, body) => `<div class="plan-part">
        <div class="plan-part-label">${label}</div>
        <div class="plan-part-body">${body}</div>
    </div>`;

    // Every row says what a click does, in words: the chevron alone gave no
    // cue that the fix was inside.
    return `<div class="priority-row" data-tier="${safeClass(tier)}">
        <div class="priority-head" role="button" tabindex="0"
             aria-expanded="${open ? 'true' : 'false'}" aria-controls="${bodyId}">
            <span class="status-icon ${st}">${ICON[st]}</span>
            <span class="priority-text">
                ${plain ? `<span class="priority-plain">${escapeHtml(plain)}</span>` : ''}
                <span class="priority-action${plain ? ' priority-action-sub' : ''}">${escapeHtml(item.action)}</span>
            </span>
            <span class="priority-meta">
                <span class="priority-protocol">${escapeHtml(item.protocol)}</span>
                <span class="tag tag-${safeClass(tier)}">${escapeHtml(tierLabel)}</span>
            </span>
            <span class="priority-toggle">
                <span class="priority-cue" aria-hidden="true">${open ? 'Hide fix' : 'Show fix'}</span>
                <span class="priority-chevron" aria-hidden="true">${ICON.chevron}</span>
            </span>
        </div>
        <div class="priority-body${open ? '' : ' is-hidden'}" id="${bodyId}">
            ${why ? part('Why it matters', why) : ''}
            ${part(what.hasRecord ? 'What to paste' : 'What to change', what.html)}
            ${item.who ? part('Who does this', escapeHtml(_planWho(item.who, dnsHost))) : ''}
            ${part('How to confirm', escapeHtml(confirm))}
            <button class="plan-card-link" data-scroll-to="${anchor}">Open the ${escapeHtml(item.protocol)} card</button>
        </div>
    </div>`;
}

// The DNS host's name after "Your DNS host" when the nameservers name one.
function _planWho(who, dnsHost) {
    return who === 'Your DNS host' && dnsHost ? `${who}, ${dnsHost.name} (steps above)` : who;
}

// Inline `code` in a host tip, after escaping.
function _tipHtml(text) {
    return escapeHtml(text).replace(/`([^`]+)`/g, '<code>$1</code>');
}

// Where to paste: the DNS host the nameservers belong to and its steps for
// adding a record, from dns_hosts.py. Nothing when no one host is known.
function renderDnsHost(host) {
    if (!host || !host.steps) return '';
    const tips = [host.name_tip, host.value_tip].filter(Boolean)
        .map(t => `<p class="dns-host-tip">${_tipHtml(t)}</p>`).join('');
    const warning = host.warning
        ? `<p class="dns-host-warning">${_tipHtml(host.warning)}</p>` : '';
    return `<section class="dns-host" aria-labelledby="dns-host-title">
        <h3 class="dns-host-title" id="dns-host-title">Your DNS is at ${escapeHtml(host.name)}. To add a record there:</h3>
        <ol class="dns-host-steps">${host.steps.map(st => `<li>${escapeHtml(st)}</li>`).join('')}</ol>
        ${tips}${warning}
        <a class="dns-host-source" href="${escapeHtml(host.source)}" target="_blank" rel="noopener">${escapeHtml(host.name)}'s help page</a>
    </section>`;
}

// Why it matters: the item's impact, and for a monitoring DMARC policy the
// resilience risk sentence.
function _planWhy(item, card, resilience) {
    const impact = item.impact || '';
    let html = impact ? escapeHtml(impact) : '';

    // The Authentication Resilience panel used to sit above this list and say
    // this about a monitoring policy. Its risk sentence belongs on the row
    // about that policy, not in a panel of its own. It covers the same ground
    // as the card's fix text, so only one of the two is appended.
    const risk = (resilience && resilience.risk && item.protocol === 'DMARC'
        && _dmarcPolicy(card) === 'none') ? resilience.risk : '';
    if (risk) return html ? `${html} ${escapeHtml(risk)}` : escapeHtml(risk);

    // The card's fix text is not appended here. It is what to change, and
    // "What to change" prints it when the row has no record, so appending
    // it printed the same text twice, or put one row's fix under another.
    return html;
}

function _dmarcPolicy(card) {
    // The policy this name gets. An inherited subdomain's card shows the
    // parent's record, whose p= is not necessarily the one that applies.
    if (card && card.effective_policy) return card.effective_policy;
    const m = /(^|;)\s*p\s*=\s*([a-z]+)/i.exec((card && card.record) || '');
    return m ? m[2].toLowerCase() : '';
}

const CHANGE_OPS = {
    add: 'Add', replace: 'Replace', delete: 'Delete', file: 'Publish',
};

// The line above a record: what to do, the type and the name. A policy
// file is served over HTTPS, so its "name" is the URL.
function _recordHostLine(rec) {
    const op = CHANGE_OPS[rec.op] || 'Add';
    if (rec.op === 'file') return `${op} the policy file at <strong>${escapeHtml(rec.host || '')}</strong>`;
    return `${op} the ${escapeHtml(rec.type || 'TXT')} record at <strong>${escapeHtml(rec.host || '')}</strong>`;
}

// One record from the plan, inside a plan row: its exact value with a copy
// button, or, when DNS cannot tell us the value, who supplies it.
function _changeRecordBlock(rec, notes) {
    const value = rec.value === null || rec.value === undefined
        ? `<div class="plan-record-from"><span class="plan-record-from-label">Value:</span> ${escapeHtml(rec.value_from || '')}</div>`
        : `<div class="record-block record-block-inset${rec.op === 'file' ? ' record-block-file' : ''}">
            <span class="record-text">${escapeHtml(rec.value)}</span>
            <button class="copy-btn" aria-label="Copy to clipboard">Copy</button>
        </div>`;
    const by = rec.by ? `<div class="plan-record-note">Published by ${escapeHtml(rec.by)}, not by you.</div>` : '';
    const warn = rec.placeholder ? `<div class="plan-record-note rtc-placeholder-note">${escapeHtml(RC_PLACEHOLDER_WARNING)}</div>` : '';
    return `<div class="plan-record">
        <div class="plan-record-host">${_recordHostLine(rec)}</div>
        ${value}${by}${warn}
        ${(notes || []).map(n => `<div class="plan-record-note">${escapeHtml(n)}</div>`).join('')}
    </div>`;
}

function _planRecordBlock(host, type, value, comment) {
    return `<div class="plan-record">
        <div class="plan-record-host">${escapeHtml(type || 'TXT')} record at <strong>${escapeHtml(host || '')}</strong></div>
        <div class="record-block record-block-inset">
            <span class="record-text">${escapeHtml(value)}</span>
            <button class="copy-btn" aria-label="Copy to clipboard">Copy</button>
        </div>
        ${comment ? `<div class="fix-comment">${escapeHtml(comment)}</div>` : ''}
    </div>`;
}

const RC_PLACEHOLDER_WARNING = 'Replace REPLACE-WITH-YOUR-ADDRESS with a mailbox or report service you read before you publish. This audit does not know your address.';

const RC_OPS = { add: 'Add', replace: 'Replace', delete: 'Delete', file: 'Publish' };

// The text one row contributes to "Copy all records": the step, what to do
// and where, then the value, or who supplies it.
function _rcPlainRow(e) {
    const what = e.op === 'file' ? `Publish the policy file at ${e.host}`
        : `${RC_OPS[e.op] || 'Add'} ${e.type} record at ${e.host}`;
    const lines = [`${e.step}. ${what}`];
    if (e.op === 'delete') {
        if (e.current) lines.push(`Current value: ${e.current}`);
    } else if (e.value !== null && e.value !== undefined) {
        lines.push(e.value);
    } else {
        lines.push(`Value from: ${e.value_from || 'your DNS host'}`);
    }
    return lines.join('\n');
}

function rcCopyAllText(cs) {
    return ((cs && cs.entries) || []).map(_rcPlainRow).join('\n\n');
}

function _rcRow(e, last) {
    const op = RC_OPS[e.op] || 'Add';
    const hasValue = e.value !== null && e.value !== undefined;
    let valueHtml;
    if (e.op === 'delete') {
        valueHtml = `<div class="rtc-field"><span class="rtc-label">Delete</span>
            <p class="rtc-plain">Remove this record. Nothing replaces it.</p></div>`;
    } else if (hasValue) {
        valueHtml = `<div class="rtc-field"><span class="rtc-label">${e.op === 'replace' ? 'New value' : 'Value'}</span>
            <div class="record-block record-block-inset${e.op === 'file' ? ' record-block-file' : ''}">
                <span class="record-text">${escapeHtml(e.value)}</span>
                <button class="copy-btn" aria-label="Copy value for step ${e.step}">Copy</button>
            </div></div>`;
    } else {
        valueHtml = `<div class="rtc-field"><span class="rtc-label">Value</span>
            <p class="rtc-from"><strong>Comes from someone else.</strong> ${escapeHtml(e.value_from || '')}</p></div>`;
    }
    const current = e.current
        ? `<div class="rtc-field"><span class="rtc-label">${e.op === 'delete' ? 'Current value' : 'Current value, replaced'}</span>
            <div class="rtc-current"><span class="rtc-current-text">${escapeHtml(e.current)}</span></div></div>`
        : '';
    const warn = e.placeholder ? `<p class="rtc-placeholder">${escapeHtml(RC_PLACEHOLDER_WARNING)}</p>` : '';
    const by = e.by ? `<p class="rtc-note">Published by ${escapeHtml(e.by)}, not by you.</p>` : '';
    const notes = (e.notes || []).map(n => `<p class="rtc-note">${escapeHtml(n)}</p>`).join('');
    return `<li class="rtc-row" data-rtc-step="${e.step}">
        <div class="rtc-head" tabindex="-1">
            <span class="rtc-step" aria-label="Step ${e.step}">${e.step}</span>
            <span class="rtc-op rtc-op-${escapeHtml(e.op)}">${op}</span>
            <span class="rtc-type">${escapeHtml(e.type)}</span>
            <span class="rtc-proto">${escapeHtml(e.protocol)}</span>
            ${e.optional ? '<span class="tag tag-low">Optional</span>' : ''}
        </div>
        <div class="rtc-field"><span class="rtc-label">${e.op === 'file' ? 'URL' : 'Host name'}</span>
            <div class="record-block record-block-inset rtc-host-block">
                <span class="record-text rtc-host">${escapeHtml(e.host)}</span>
                <button class="copy-btn" aria-label="Copy ${e.op === 'file' ? 'URL' : 'host name'} for step ${e.step}">Copy</button>
            </div></div>
        ${valueHtml}${current}${warn}${by}${notes}${_rcStepBar(e, last)}
    </li>`;
}

// The controls under one record: the hold on an enforcing step, the result
// of the last check, and the buttons that move through the steps.
function _rcStepBar(e, last) {
    const hold = e.hold
        ? `<div class="rtc-hold"><p class="rtc-hold-text">${escapeHtml(e.hold)}</p>
            <label class="rtc-confirm"><input type="checkbox" data-rtc-confirm>
            <span>My DMARC reports show every service that sends as me passing.</span></label></div>`
        : '';
    const publish = e.checkable
        ? `<button type="button" class="rtc-check" data-rtc-check>Check that it is live</button>`
        : `<button type="button" class="rtc-check" data-rtc-published>I published it</button>`;
    return `<div class="rtc-stepbar">${hold}
        <p class="rtc-result" role="status" aria-live="polite" data-rtc-result></p>
        <div class="rtc-buttons">
            <button type="button" class="rtc-back" data-rtc-back>Back</button>
            ${publish}
            <button type="button" class="rtc-next" data-rtc-next disabled>${last ? 'Finish' : 'Next step'}</button>
            ${e.optional ? '<button type="button" class="rtc-skip" data-rtc-skip>Skip this optional step</button>' : ''}
        </div>
    </div>`;
}

// Records to change: every record the plan asks for, in the plan's order,
// one row each. Rows that edit one record share a row whose value carries
// all their edits, so working down the list never undoes a step. Open, right
// after What to do, with the DNS host's click path above it.
function renderChangeSet(cs, host, staged) {
    const entries = (cs && cs.entries) || [];
    if (entries.length === 0) return '';
    const parts = [`${entries.length} ${entries.length === 1 ? 'record' : 'records'}`];
    if (cs.from_provider) parts.push(`${cs.from_provider} with a value that comes from someone else`);
    if (cs.placeholders) parts.push(`${cs.placeholders} with an address for you to fill in`);
    const rest = cs.rows_without_records
        ? `<p class="rtc-foot">${cs.rows_without_records} plan ${cs.rows_without_records === 1 ? 'item is' : 'items are'} not listed here: the change is not a DNS record, or this audit cannot say which record. The plan above covers ${cs.rows_without_records === 1 ? 'it' : 'them'}.</p>`
        : '';
    return `<section class="records-block" id="records-to-change" aria-labelledby="records-title">
        <h3 class="records-title" id="records-title">Records to change <span class="priority-summary">${escapeHtml(parts.join(', '))}</span></h3>
        <p class="rtc-intro">One record at a time, in the order of the plan above. Publish it, then check that record. A step that makes your policy enforce always comes after the steps that cover your senders. Where two plan items change one record, it appears once with both changes in it.</p>
        ${renderStagedPath(staged)}
        ${renderDnsHost(host)}
        <p class="rtc-progress" data-rtc-progress aria-live="polite"></p>
        <ol class="rtc-list rtc-stepper" data-rtc-list>${entries.map((e, n) => _rcRow(_dropStageRepeat(e, staged), n === entries.length - 1)).join('')}</ol>
        <div class="rtc-actions">
            <button type="button" class="rtc-copy-all" data-rtc-copy-all>Copy all records</button>
            <button type="button" class="rtc-showall" data-rtc-showall aria-pressed="false">Show every record at once</button>
        </div>
        ${rest}
        <p class="rtc-recheck">After you publish, <button type="button" class="rtc-rerun" data-rtc-rerun>run this audit again</button>. The panel headed "Since" near the top of the page lists what changed. DNS changes can take a few minutes to reach resolvers.</p>
    </section>`;
}

// The stage box above the steps already says when to move on; the step that
// carries the same sentence as a note would print it a second time.
function _dropStageRepeat(e, staged) {
    if (!staged || !staged.condition || !(e.notes || []).includes(staged.condition)) return e;
    return { ...e, notes: e.notes.filter(n => n !== staged.condition) };
}

// The staged DMARC path: the next stage only, in plain words. The same
// fields print in the PDF (pdf_report._staged_path_block).
function renderStagedPath(sp) {
    if (!sp) return '';
    const senders = (sp.senders || []).map(v => {
        const how = v.detected_via ? ` <span class="staged-via">seen in ${escapeHtml(v.detected_via)}</span>` : '';
        const inc = v.spf_include ? `SPF include: <code>${escapeHtml(v.spf_include)}</code>. ` : '';
        const state = v.state === 'covered'
            ? 'Its setup looks complete in DNS.'
            : `Setup incomplete. ${(v.missing || []).map(escapeHtml).join(' ')}`;
        return `<li class="staged-sender"><strong>${escapeHtml(v.name)}</strong>${how}<br>${inc}${state}</li>`;
    }).join('');
    const senderBlock = senders
        ? `<h4 class="staged-sub">Services that send as you</h4><ul class="staged-senders">${senders}</ul>`
        : `<p class="staged-note">${escapeHtml(sp.senders_note || '')}</p>`;
    return `<section class="staged-path" id="staged-path" aria-labelledby="staged-title">
        <h4 class="staged-title" id="staged-title">${escapeHtml(sp.title)}</h4>
        <p class="staged-do">${escapeHtml(sp.do)}</p>
        <p class="staged-cond"><strong>Before this step:</strong> ${escapeHtml(sp.condition)}</p>
        ${senderBlock}
        <p class="staged-notice">${escapeHtml(sp.reports_notice)}</p>
    </section>`;
}

// The step check: one record, looked up fresh on the server (no audit cache,
// no DNS answer cache), answered live or not yet.
async function checkStep(domain, e) {
    const q = new URLSearchParams({ domain, host: e.host, type: e.type, op: e.op });
    const expect = e.op === 'delete' ? e.current : e.value;
    if (expect) q.set('expect', expect);
    try {
        const r = await fetch('/api/step-check?' + q.toString(), { cache: 'no-store' });
        if (r.status === 429) return { state: 'unavailable', note: 'Too many checks in a short time. Wait a minute and try again.' };
        if (!r.ok) return { state: 'unavailable', note: 'The check could not run. Try again in a moment.' };
        return await r.json();
    } catch (_) {
        return { state: 'unavailable', note: 'The check could not run. Check your connection and try again.' };
    }
}

const RC_SENDER_PROTOCOLS = ['SPF', 'DKIM'];

function wireChangeSet(root, data) {
    const block = root.querySelector('#records-to-change');
    if (!block) return;
    const all = block.querySelector('[data-rtc-copy-all]');
    if (all) all.addEventListener('click', () => {
        _copyToClipboard(rcCopyAllText(data.security_roadmap.change_set), all, 'Copy all records');
    });
    const again = block.querySelector('[data-rtc-rerun]');
    if (again) again.addEventListener('click', () => {
        if (data.domain) runAudit(data.domain);
    });
    wireStepper(block, data);
}

// The stepper over the change set. State lives in this page view only: it is
// not written to the browser's storage, so the privacy page stays true.
function wireStepper(block, data) {
    const entries = (data.security_roadmap.change_set.entries) || [];
    const rows = [...block.querySelectorAll('.rtc-row')];
    const list = block.querySelector('[data-rtc-list]');
    const progress = block.querySelector('[data-rtc-progress]');
    const showAll = block.querySelector('[data-rtc-showall]');
    if (!rows.length || !list) return;
    // 'todo', 'live', 'published' (confirmed by hand), 'skipped', 'not_yet', 'unavailable'
    const state = entries.map(() => 'todo');
    const confirmed = entries.map(() => false);
    // The blocker sentence last written to each row's result line, so it can
    // be taken away once its condition is met.
    const blocked = entries.map(() => '');
    const busy = entries.map(() => false);
    let current = 0;
    let all = false;
    const done = i => ['live', 'published', 'skipped'].includes(state[i]);
    // An enforcing step waits for the steps that cover the senders and for the
    // owner to say the reports are clean. The server already orders it last.
    const blocker = i => {
        const e = entries[i];
        if (!e.hold) return '';
        const open = entries.findIndex((x, j) => j < i && RC_SENDER_PROTOCOLS.includes(x.protocol) && !done(j));
        if (open >= 0) return `Finish step ${entries[open].step} first. It covers a service that sends as you.`;
        if (!confirmed[i]) return 'Tick the box once your reports show every sender passing.';
        return '';
    };
    const paint = () => {
        rows.forEach((row, i) => {
            row.hidden = !all && i !== current;
            row.dataset.state = state[i];
            const b = blocker(i);
            const check = row.querySelector('[data-rtc-check]');
            const pub = row.querySelector('[data-rtc-published]');
            const next = row.querySelector('[data-rtc-next]');
            const back = row.querySelector('[data-rtc-back]');
            if (check) check.disabled = !!b;
            if (pub) pub.disabled = !!b;
            if (next) next.disabled = !done(i);
            if (back) back.hidden = i === 0 || all;
            if (next) next.hidden = all;
            const result = row.querySelector('[data-rtc-result]');
            if (result && state[i] === 'todo') {
                if (b) {
                    result.textContent = b;
                    blocked[i] = b;
                } else if (blocked[i]) {
                    if (result.textContent === blocked[i]) result.textContent = '';
                    blocked[i] = '';
                }
            }
        });
        const doneCount = state.filter((_, i) => done(i)).length;
        progress.textContent = all
            ? `${doneCount} of ${entries.length} steps done.`
            : `Step ${current + 1} of ${entries.length}. ${doneCount} done.`;
    };
    // Moving to another step hides the row that held the focused button.
    // Focus goes to the new step's heading line, not to the top of the page.
    const focusStep = i => {
        const head = rows[i].querySelector('.rtc-head');
        if (head) head.focus({ preventScroll: true });
        rows[i].scrollIntoView({ block: 'nearest' });
    };
    const say = (i, text, cls) => {
        const r = rows[i].querySelector('[data-rtc-result]');
        r.textContent = text;
        r.className = 'rtc-result' + (cls ? ' ' + cls : '');
    };
    rows.forEach((row, i) => {
        const e = entries[i];
        const q = sel => row.querySelector(sel);
        const confirm = q('[data-rtc-confirm]');
        if (confirm) confirm.addEventListener('change', () => { confirmed[i] = confirm.checked; paint(); });
        const check = q('[data-rtc-check]');
        if (check && e.checkable) check.addEventListener('click', async () => {
            if (blocker(i) || busy[i]) return;
            // Not the disabled attribute: a disabled button loses keyboard
            // focus, and it would not come back when the answer arrives.
            busy[i] = true;
            check.setAttribute('aria-disabled', 'true');
            say(i, 'Looking it up now, with no saved answer.', '');
            const res = await checkStep(data.domain, e);
            busy[i] = false;
            check.removeAttribute('aria-disabled');
            state[i] = res.state === 'live' ? 'live' : res.state === 'not_yet' ? 'not_yet' : 'unavailable';
            const found = (res.found || []).length
                ? ` Published now: ${res.found.join(' | ')}` : '';
            say(i, `${res.state === 'live' ? 'Live. ' : res.state === 'not_yet' ? 'Not yet. ' : 'Not checked. '}${res.note || ''}${res.state === 'live' ? '' : found}`,
                res.state === 'live' ? 'rtc-live' : 'rtc-notyet');
            paint();
        });
        const pub = q('[data-rtc-published]');
        if (pub) pub.addEventListener('click', () => {
            if (blocker(i)) return;
            state[i] = 'published';
            say(i, 'Marked as published. This audit cannot read this record back, so run the audit again to confirm it.', 'rtc-live');
            paint();
        });
        const next = q('[data-rtc-next]');
        if (next) next.addEventListener('click', () => {
            if (!done(i)) return;
            if (i + 1 < rows.length) { current = i + 1; paint(); focusStep(current); }
            else { say(i, 'That was the last step. Run this audit again to see the whole result.', 'rtc-live'); }
        });
        const back = q('[data-rtc-back]');
        if (back) back.addEventListener('click', () => { if (i > 0) { current = i - 1; paint(); focusStep(current); } });
        const skip = q('[data-rtc-skip]');
        if (skip) skip.addEventListener('click', () => { state[i] = 'skipped'; paint(); if (i + 1 < rows.length) { current = i + 1; paint(); focusStep(current); } });
    });
    if (showAll) showAll.addEventListener('click', () => {
        all = !all;
        showAll.setAttribute('aria-pressed', all ? 'true' : 'false');
        showAll.textContent = all ? 'Show one record at a time' : 'Show every record at once';
        paint();
    });
    paint();
}

// What to change: a record the reader can publish, or the card's own fix
// text when there is no record to publish. Nothing here is invented: a row
// with neither says so and sends the reader to the card.
function _planWhat(item, card, anchor) {
    // A check whose fix is not a DNS record says where the change is made.
    // Without it the row fell through to a button that sent the reader back
    // to a card with no record to publish.
    if (item.what_note) {
        return { html: `<div class="plan-fix">${escapeHtml(item.what_note)}</div>`,
                 hasPropagation: false };
    }

    // A DMARC row carries its own record, the one that does what the row
    // says. The readiness panel's suggested record went on every DMARC row,
    // so a row about sp offered a record that kept sp=none.
    // An inherited subdomain's row carries the organizational domain's host:
    // the parent's record published at the subdomain would replace the
    // policy the subdomain inherits.
    if (item.protocol === 'DMARC' && item.record) {
        const host = item.host || `_dmarc.${(lastAuditData && lastAuditData.domain) || ''}`;
        let html = _planRecordBlock(host, 'TXT', item.record);
        if (item.host_note) html += `<div class="plan-record-note">${escapeHtml(item.host_note)}</div>`;
        // A first record has no current policy for "the next edit" to be at.
        if (card && card.record) html += `<div class="plan-record-note">${escapeHtml(END_STATE_NOTE_PLAN)}</div>`;
        if (card && card.ttl_info) html += renderPropagationWarning(card.ttl_info, card.name);
        return { html, hasPropagation: !!(card && card.ttl_info), hasRecord: true };
    }

    // Every other row carries its records too: the exact value where DNS
    // tells us it, or who supplies it.
    if (item.records && item.records.length > 0) {
        let html = item.records.map(r => _changeRecordBlock(r, r.note ? [r.note] : [])).join('');
        if (card && card.ttl_info) html += renderPropagationWarning(card.ttl_info, card.name);
        return { html, hasPropagation: !!(card && card.ttl_info), hasRecord: true };
    }

    if (card && card.fix_records && card.fix_records.length > 0) {
        let html = card.fix_records.map(fr =>
            _planRecordBlock(fr.host, fr.type, fr.value || fr.suggested || '', fr.comment)
        ).join('');
        if (card.ttl_info) html += renderPropagationWarning(card.ttl_info, card.name);
        return { html, hasPropagation: !!card.ttl_info, hasRecord: true };
    }

    if (card && typeof card.fix === 'string' && card.fix.trim()) {
        return { html: `<div class="plan-fix">${sanitizeHtml(card.fix)}</div>`, hasPropagation: false };
    }

    return {
        html: `<button class="plan-card-link" data-scroll-to="${anchor}">See the ${escapeHtml(item.protocol)} card below</button>`,
        hasPropagation: false,
    };
}

function _planConfirm(card, hasPropagation) {
    let text = 'Run this audit again after the change has propagated. '
        + 'This row disappears when the audit no longer finds the problem.';
    if (card && card.ttl_info && !hasPropagation) {
        text += ` The current ${card.name} record has a TTL of ${card.ttl_info.ttl}s `
            + `(${card.ttl_info.human}), so allow that long for resolvers to pick up the change.`;
    }
    return text;
}

// ============================================================
// DKIM Key Analysis
// ============================================================

function renderDkimKeyAnalysis(dk) {
    if (!dk || !dk.keys || dk.keys.length === 0) return '';

    let keysHtml = '';
    dk.keys.forEach(k => {
        const ratingClass = `dk-rating-${safeClass(k.rating)}`;
        const providerBadge = k.provider ? `<span class="spfd-provider">${escapeHtml(k.provider)}</span>` : '';

        let tagsHtml = '';
        if (k.tags && k.tags.length > 0) {
            tagsHtml = k.tags.map(t => {
                const cls = t.revoked ? ' tag-fail' : '';
                return `<span class="tag${cls}"><code>${escapeHtml(t.tag)}=</code> <span class="dk-field-label">${escapeHtml(t.label)}</span></span>`;
            }).join('');
            tagsHtml = `<div class="dk-fields">${tagsHtml}</div>`;
        }

        keysHtml += `
            <div class="dk-key ${ratingClass}">
                <div class="dk-key-header">
                    <code class="dk-selector">${escapeHtml(k.selector)}</code>
                    <span class="dk-key-info">${k.bits > 0 ? k.bits + '-bit ' : ''}${escapeHtml(k.key_type)}</span>
                    ${providerBadge}
                    <span class="${tagClass(COLOR_STATE[k.rating])}">${escapeHtml(k.rating_label.split('.')[0])}</span>
                </div>
                <div class="dk-key-detail">${escapeHtml(k.rating_label)}</div>
                ${tagsHtml}
            </div>`;
    });

    return `
        <div class="dk-block">
            <div class="spfd-header">
                <span class="spfd-title">DKIM Key Analysis</span>
            </div>
            ${keysHtml}
            <div class="dk-rotation">${escapeHtml(dk.rotation_guidance)}</div>
        </div>`;
}

// ============================================================
// SPF Deep Analysis
// ============================================================

function renderSpfDeepAnalysis(spf) {
    if (!spf) return '';

    // RFC 9989 context note
    let noteHtml = `<div class="rb-bis-note rb-bis-note-lead"><span class="rb-bis-note-label">RFC 9989</span> ${escapeHtml(spf.dmarcbis_note)}</div>`;

    // Mechanism table
    let mechHtml = '';
    if (spf.mechanisms && spf.mechanisms.length > 0) {
        let rows = '';
        spf.mechanisms.forEach(m => {
            const costDisplay = m.cost > 0 ? `<span class="spfd-cost">${m.cost}</span>` : '<span class="spfd-cost spfd-cost-zero">0</span>';
            const providerBadge = m.provider ? `<span class="spfd-provider">${escapeHtml(m.provider)}</span>` : '';
            rows += `
                <div class="spfd-mech-row">
                    <code class="spfd-mech-raw">${escapeHtml(m.raw)}</code>
                    ${costDisplay}
                    ${providerBadge}
                </div>`;
        });
        mechHtml = `
            <div class="spfd-mechs">
                <div class="spfd-mechs-header">
                    <span>Mechanism</span><span>Lookups</span><span>Service</span>
                </div>
                ${rows}
            </div>`;
    }

    // All-mechanism
    let allHtml = '';
    if (spf.all_mechanism || spf.all_explanation) {
        const allClass = spf.all_severity === 'critical' ? 'spfd-all-critical'
            : spf.all_severity === 'warning' ? 'spfd-all-warning' : 'spfd-all-info';
        allHtml = `
            <div class="spfd-all ${allClass}">
                <code class="spfd-all-mech">${escapeHtml(spf.all_mechanism || '(none)')}</code>
                <span class="spfd-all-text">${escapeHtml(spf.all_explanation)}</span>
            </div>`;
    }

    // Misconfigurations
    let misconfigHtml = '';
    if (spf.misconfigs && spf.misconfigs.length > 0) {
        let items = spf.misconfigs.map(m => {
            const cls = m.level === 'critical' ? 'rb-cw-critical' : m.level === 'warning' ? 'rb-cw-advisory' : 'rb-cw-info';
            const icon = m.level === 'critical' ? ICON.fail : ICON.warn;
            return `<div class="rb-cw-item ${cls}">
                <div class="rb-cw-header"><span class="rb-cw-icon">${icon}</span><span class="rb-cw-title">${escapeHtml(m.title)}</span></div>
                <div class="rb-cw-text">${escapeHtml(m.text)}</div>
            </div>`;
        }).join('');
        misconfigHtml = `<div class="spfd-misconfigs">${items}</div>`;
    }

    // Optimizations
    let optHtml = '';
    if (spf.optimizations && spf.optimizations.length > 0) {
        optHtml = spf.optimizations.map(o =>
            `<div class="spfd-opt">${escapeHtml(o)}</div>`
        ).join('');
    }

    return `
        <div class="spfd-block">
            <div class="spfd-header">
                <span class="spfd-title">SPF Record Analysis</span>
            </div>
            ${noteHtml}
            ${mechHtml}
            ${allHtml}
            ${misconfigHtml}
            ${optHtml}
        </div>`;
}

// ============================================================
// SPF Execution Trace
// ============================================================

function renderSpfExecution(exec) {
    if (!exec || !exec.flat_steps || exec.flat_steps.length === 0) return '';

    const stepInterval = 0.15;
    const stepCount = exec.flat_steps.length;
    const lastStepLands = 0.05 + (stepCount - 1) * stepInterval + 0.35;
    const metaDelay = (lastStepLands + 0.1).toFixed(2);

    let html = `
        <div class="spf-execution se-animated">
            <div class="se-header-row">
                <div class="se-header">SPF Evaluation Trace</div>
                <a class="tag tag-hit" href="https://datatracker.ietf.org/doc/html/rfc7208"
                   target="_blank" rel="noopener">RFC 7208</a>
            </div>`;

    // Intro
    if (exec.over_limit) {
        html += `<div class="se-intro">This domain's SPF record requires <strong>${exec.truncated ? 'at least ' : ''}${exec.total_lookups} DNS lookups</strong>,
            exceeding the RFC 7208 limit of 10. RFC 7208 requires a receiver to return a permanent error (permerror) when evaluation reaches the eleventh lookup.</div>`;
    }

    // Timeline steps
    html += '<div class="se-steps">';
    exec.flat_steps.forEach((step, i) => {
        const isLast = i === exec.flat_steps.length - 1;
        const statusClass = step.status === 'exceeded' ? 'se-exceeded'
            : step.status === 'unknown' ? 'se-unknown'
            : 'se-ok';
        const connector = isLast ? 'se-last' : '';
        const depthClass = `se-depth-${Math.min(step.depth, 3)}`;
        const stepDelay = (0.05 + i * stepInterval).toFixed(2);
        const lineDelay = (0.05 + i * stepInterval + 0.13).toFixed(2);

        html += `<div class="se-step ${statusClass} ${connector} ${depthClass}" data-anim-delay="${stepDelay}s">`;
        html += `<div class="se-connector" data-line-delay="${lineDelay}s"><div class="se-dot"></div></div>`;
        html += `<div class="se-content">`;

        // Mechanism name
        html += `<span class="se-mechanism">${escapeHtml(step.mechanism)}</span>`;

        // Vendor badge (only for top-level includes with a match)
        if (step.vendor) {
            html += ` <span class="tag">${escapeHtml(step.vendor)}</span>`;
        }

        // Unrecognized term badge
        if (step.status === 'unknown') {
            html += ` <span class="tag">Not recognized</span>`;
        }

        // Lookup counter pill
        if (step.lookup_range) {
            const counterClass = step.status === 'exceeded' ? 'se-counter exceeded' : 'se-counter';
            const safeRange = escapeHtml(step.lookup_range);
            const label = step.lookup_range.includes('-')
                ? `lookups ${safeRange}`
                : `lookup ${safeRange}`;
            html += ` <span class="${counterClass}">${label}</span>`;
        }

        html += `</div></div>`;
    });
    html += '</div>';

    // No lookup total here: the SPF Lookup Budget bar on the same card states
    // it once.

    html += '</div>';
    return html;
}

// ============================================================
// DMARC Evaluation Summary
// ============================================================

function renderDmarcEvaluation(ev) {
    if (!ev) return '';

    // v=spf1 -all is the right record for a domain that sends no mail, so it
    // gets the neutral pill, not a failure.
    const spfNull = ev.spf_result === 'authorizes no servers';
    const spfPillClass = (ev.spf_result === 'pass' || ev.spf_result === 'configured') ? 'tag-pass'
        : (ev.spf_result === 'none' || spfNull) ? ''
            : 'tag-fail';
    const dkimPillClass = (ev.dkim_result === 'pass' || ev.dkim_result === 'configured') ? 'tag-pass'
        : (ev.dkim_result === 'none' || ev.dkim_result === 'not confirmed'
            || ev.dkim_result === 'not applicable') ? ''
            : 'tag-fail';
    const dmarcPillClass = (ev.dmarc_result === 'pass' || ev.dmarc_result === 'configured') ? 'tag-pass'
        : ev.dmarc_result === 'not confirmed' ? '' : 'tag-fail';
    const policyPillClass = ev.policy === 'reject' ? 'tag-pass'
        : ev.policy === 'quarantine' ? 'tag-warn'
            : '';

    const spfAlignIcon = ev.spf_aligned ? `${ICON.pass} alignment possible`
        : spfNull ? 'cannot pass'
            : `${ICON.fail} not configured`;
    const spfAlignClass = ev.spf_aligned ? 'de-aligned' : 'de-not-aligned';
    const dkimAlignIcon = ev.dkim_aligned ? `${ICON.pass} alignment possible`
        : ev.dkim_result === 'not confirmed' ? 'not confirmed by probing'
            : ev.dkim_result === 'not applicable' ? 'does not apply'
                : `${ICON.fail} not configured`;
    const dkimAlignClass = ev.dkim_aligned ? 'de-aligned' : 'de-not-aligned';

    // Beside an enforcing policy, a bare "no action requested" read as the
    // policy's effect. When DMARC can pass, the disposition is what happens to
    // passing mail, so say that.
    const dispLabel = ev.disposition === 'none'
        ? (ev.dmarc_result === 'configured' ? 'passing mail gets no DMARC action' : 'no action requested')
        : ev.disposition === 'quarantine' ? 'quarantined'
            : ev.disposition === 'reject' ? 'rejected'
                : ev.disposition === 'unknown' ? 'depends on DKIM'
                    : escapeHtml(ev.disposition);

    // A domain that sends no mail has nothing going through mailing lists.
    const mailingListNote = ev.policy === 'reject' && !ev.no_mail
        ? `<div class="de-mailing-list-note">RFC 9989 notes that p=reject can cause delivery failures for messages sent through mailing lists or forwarding services. Consider this if your domain participates in mailing lists.</div>`
        : '';

    return `
        <div class="dmarc-eval de-animated">
            <div class="se-header-row">
                <h6 class="se-header">DMARC Evaluation</h6>
                <a class="tag tag-hit" href="https://datatracker.ietf.org/doc/html/rfc9989"
                   target="_blank" rel="noopener">RFC 9989</a>
            </div>
            <div class="de-intro">${escapeHtml(ev.explanation)}</div>
            <div class="de-rows">
                <div class="de-row">
                    <span class="de-protocol">SPF</span>
                    <span class="tag ${spfPillClass}">${escapeHtml(sentenceCase(ev.spf_result))}</span>
                    <span class="de-align-mode">${escapeHtml(ev.spf_alignment_mode)}</span>
                    <span class="de-align-result ${spfAlignClass}">${spfAlignIcon}</span>
                    <span class="de-note">RFC 9989 evaluates SPF alignment against MAIL FROM only (not HELO)</span>
                </div>
                <div class="de-row">
                    <span class="de-protocol">DKIM</span>
                    <span class="tag ${dkimPillClass}">${escapeHtml(sentenceCase(ev.dkim_result))}</span>
                    <span class="de-align-mode">${escapeHtml(ev.dkim_alignment_mode)}</span>
                    <span class="de-align-result ${dkimAlignClass}">${dkimAlignIcon}</span>
                </div>
                <div class="de-row de-final">
                    <span class="de-protocol">DMARC</span>
                    <span class="tag ${dmarcPillClass}">${escapeHtml(sentenceCase(ev.dmarc_result))}</span>
                    <span class="de-policy-group">
                        policy: <span class="tag tag-mono ${policyPillClass}">${escapeHtml(ev.policy)}</span>
                    </span>
                    <span class="de-disposition">${escapeHtml(dispLabel)}</span>
                </div>
            </div>
            ${mailingListNote}
        </div>`;
}

// ============================================================
// DMARC Report Delivery Chain
// ============================================================

function renderReportChain(rc) {
    if (!rc || !rc.report_destinations || rc.report_destinations.length === 0) return '';

    const dests = rc.report_destinations;
    const hasUnauthorized = dests.some(d => d.authorized === false);
    const hasUnconfirmed = dests.some(d => d.authorization_check_failed);
    const introClass = (hasUnauthorized || hasUnconfirmed) ? 'rc-intro rc-intro-warn' : 'rc-intro';
    const introText = hasUnauthorized
        ? 'One or more external report destinations are not authorized. Reports to those addresses will be silently dropped.'
        : hasUnconfirmed
            ? 'The authorization lookup for one or more external report destinations did not finish, so they are not confirmed. Run the audit again.'
            : 'No report destination failed the RFC 9990 authorization check.';

    let html = `
        <div class="report-chain rc-animated">
            <div class="se-header-row">
                <h6 class="se-header">DMARC Report Delivery Chain</h6>
                <a class="tag tag-hit" href="https://datatracker.ietf.org/doc/html/rfc9990#section-4"
                   target="_blank" rel="noopener">RFC 9990 section 4</a>
            </div>
            <div class="${introClass}">${escapeHtml(introText)}</div>
            <div class="rc-dests">`;

    dests.forEach((dest, i) => {
        const delay = (0.05 + i * 0.12).toFixed(2);
        const typeClass = dest.type === 'rua' ? 'rc-type-rua' : 'rc-type-ruf';

        let authHtml = '';
        if (dest.authorized === true) {
            authHtml = `<span class="rc-auth rc-authorized">${ICON.pass} External authorization verified</span>`;
        } else if (dest.authorized === false) {
            authHtml = `<span class="rc-auth rc-unauthorized">${ICON.fail} Not authorized (reports will be dropped)</span>`;
        } else if (dest.authorization_check_failed) {
            authHtml = `<span class="rc-auth rc-same-domain">Authorization not confirmed (lookup failed)</span>`;
        } else {
            authHtml = `<span class="rc-auth rc-same-domain">${ICON.pass} Same organizational domain (no external authorization needed)</span>`;
        }

        let mxHtml = '';
        if (dest.has_mx === true) {
            mxHtml = `<span class="rc-mx-ok">Can receive mail ${ICON.pass}</span>`;
        } else if (dest.has_mx === false && dest.is_external) {
            mxHtml = '<span class="rc-mx-fail">No MX record found</span>';
        }

        let serviceHtml = '';
        if (dest.service) {
            serviceHtml = `<span class="tag">${escapeHtml(dest.service)}</span>`;
        }

        html += `
            <div class="rc-dest" data-anim-delay="${delay}s">
                <span class="rc-type ${typeClass}">${dest.type === 'rua' ? 'Aggregate reports' : 'Failure reports'}</span>
                <span class="rc-address">${escapeHtml(dest.address)}</span>
                ${serviceHtml}
                ${authHtml}
                ${mxHtml}
            </div>`;
    });

    html += '</div>';

    if (rc.ruf_provider_note) {
        html += `<div class="rc-footnote">Note: Most mailbox providers do not send failure reports (ruf) because they can contain PII (message headers, recipient addresses).</div>`;
    }

    html += '</div>';
    return html;
}

// ============================================================
// SPF Include Tree
// ============================================================

function renderSpfTree(tree) {
    if (!tree || !tree.root) return '';

    const used = tree.total_lookups;
    const limit = tree.limit || 10;
    const pct = Math.min((used / limit) * 100, 100);
    // The band comes from spf_recursive.spf_lookup_band, the same rule the
    // card and the plan read. The fallback mirrors it for an older payload.
    const band = tree.band || (used > limit ? 'over' : used >= limit - 1 ? 'near' : 'ok');
    const barClass = band === 'over' ? 'st-bar-over' : band === 'ok' ? 'st-bar-ok' : 'st-bar-warn';
    const statusLabel = band === 'over' ? 'Over limit' : band === 'near' ? 'Near limit' : '';

    let html = `
        <div class="spf-tree st-animated">
            <div class="se-header-row">
                <div class="se-header">SPF Lookup Budget</div>
                <a class="tag tag-hit" href="https://datatracker.ietf.org/doc/html/rfc7208#section-4.6.4"
                   target="_blank" rel="noopener">RFC 7208 &sect;4.6.4</a>
            </div>
            <div class="st-budget">
                <div class="st-budget-label">
                    <span>${tree.truncated ? 'At least ' : ''}<strong>${used}</strong> of <strong>${limit}</strong> DNS lookups used</span>
                    ${statusLabel ? `<span class="st-budget-status ${barClass}">${statusLabel}</span>` : ''}
                </div>
                <div class="st-budget-track">
                    <div class="st-budget-fill ${barClass}" data-fill-width="${pct}%"></div>
                </div>
                <div class="st-budget-note">RFC 7208 caps SPF at 10 terms that cause a DNS query: the include, a, mx, ptr, and exists mechanisms, and the redirect modifier. Past the cap, receivers return PermError.</div>
            </div>
            <div class="st-tree-label">Include hierarchy: each include costs 1 lookup plus any nested lookups</div>`;

    html += renderTreeNode(tree.root, tree.total_lookups, true);

    html += '</div>';
    return html;
}

function renderTreeNode(node, totalLookups, isRoot) {
    if (!node) return '';

    const openAttr = isRoot ? ' open' : '';
    const budgetPct = totalLookups > 0 ? Math.round((node.subtree_lookups / totalLookups) * 100) : 0;
    const costClass = budgetPct > 60 ? 'st-budget-high'
        : budgetPct > 30 ? 'st-budget-mid'
            : 'st-budget-low';

    let vendorHtml = '';
    if (node.vendor) {
        vendorHtml = `<span class="tag">${escapeHtml(node.vendor)}</span>`;
    }

    // Lookup cost -- prominent, before domain name
    let costHtml = '';
    if (isRoot) {
        // Root shows total
        costHtml = `<span class="st-cost st-cost-root">${node.lookups_here} direct</span>`;
    } else if (node.subtree_lookups > 0) {
        costHtml = `<span class="st-cost ${costClass}">${node.subtree_lookups + 1} lookup${node.subtree_lookups > 0 ? 's' : ''}</span>`;
    } else {
        costHtml = '<span class="st-cost st-cost-leaf">1 lookup</span>';
    }

    let html = `<details class="st-node"${openAttr}>`;
    html += `<summary>${costHtml} <span class="st-domain">${escapeHtml(node.domain)}</span> ${vendorHtml}</summary>`;

    // Record
    if (node.record) {
        html += `<div class="st-record">${escapeHtml(node.record)}</div>`;
    }

    // IPs
    if (node.ips && node.ips.length > 0) {
        html += '<div class="st-ips">';
        node.ips.forEach(ip => {
            html += `<span class="st-ip">${escapeHtml(ip)}</span>`;
        });
        html += '</div>';
    }

    // Children
    if (node.children && node.children.length > 0) {
        html += '<div class="st-children">';
        node.children.forEach(child => {
            html += renderTreeNode(child, totalLookups, false);
        });
        html += '</div>';
    }

    // Terminal
    if (node.terminal && isRoot) {
        html += `<div class="st-terminal">${escapeHtml(node.terminal)}</div>`;
    }

    html += '</details>';
    return html;
}

// ============================================================
// PDF Report Download
// ============================================================

// PDF Report is the report a client reads (Part 1, no appendix); Full
// report adds the technical appendix (2026-10-25). The JSON export button
// went at the same time: /api/audit returns the same JSON.
function downloadPdf(btnId, appendix) {
    if (!lastAuditData || !lastAuditData.domain) return;
    const btn = document.getElementById(btnId);
    btn.classList.add('btn-busy');
    btn.disabled = true;
    const domain = encodeURIComponent(lastAuditData.domain);
    const scope = _resultScope(lastAuditData);
    const selectorParam = lastAuditSelector ? `&selector=${encodeURIComponent(lastAuditSelector)}` : '';
    window.open(`/api/audit/${domain}/pdf?scope=${scope}&appendix=${appendix ? 1 : 0}${selectorParam}`, '_blank');
    setTimeout(() => { btn.classList.remove('btn-busy'); btn.disabled = false; }, 2000);
}
document.getElementById('pdf-btn').addEventListener('click', () => downloadPdf('pdf-btn', false));
document.getElementById('pdf-full-btn').addEventListener('click', () => downloadPdf('pdf-full-btn', true));

// ============================================================
// Expand All / Collapse All
// ============================================================

(() => {
    const toggleBtn = document.getElementById('toggle-all-btn');

    toggleBtn.addEventListener('click', () => {
        const cards = document.querySelectorAll('.result-card');
        const expand = !majorityExpanded();
        cards.forEach(card => setCardExpanded(card, expand));
        syncToggleAllLabel();
    });
})();

// A link into a card has to open it. Scrolling to a collapsed row lands the
// reader on a header with the answer still shut inside it. Used by the
// executive summary buttons, the Priorities rows and a #check- URL hash.
function openCard(id) {
    const target = document.getElementById(id);
    if (!target) return;
    const card = target.closest('.result-card');
    if (target.closest('#technical-body')) setTechOpen(true);
    if (card) {
        setCardExpanded(card, true);
        // A panel inside Details is behind one or two collapsed sections,
        // and behind the spec toggle if it is RFC 9989-only content.
        if (target.closest('.spec-dmarcbis.is-hidden')) {
            const seg = card.querySelector('.st-seg[data-mode="dmarcbis"]');
            if (seg) seg.click();
        }
        for (let sec = target.closest('.cd-section'); sec; sec = sec.parentElement.closest('.cd-section')) {
            const hdr = sec.querySelector(':scope > [role="heading"] > .cd-header');
            const body = sec.querySelector(':scope > .cd-body');
            if (body && body.classList.contains('is-hidden')) {
                body.classList.remove('is-hidden');
                if (hdr) hdr.setAttribute('aria-expanded', 'true');
            }
        }
        syncToggleAllLabel();
    }
    target.scrollIntoView({ behavior: scrollBehavior(), block: 'start' });
}

// The technical layer: every check card, the status tiles and Draft
// standards, behind one closed toggle under What to do.
let _techCheckCount = 0;
function setTechOpen(open) {
    const toggle = document.getElementById('tech-toggle');
    const body = document.getElementById('technical-body');
    if (!toggle || !body) return;
    setDisclosure(toggle, body, open);
    const n = _techCheckCount;
    const what = n === 1 ? '1 check' : n ? `all ${n} checks` : 'all checks';
    document.getElementById('tech-toggle-label').textContent = `${open ? 'Hide' : 'Show'} ${what}`;
}
document.getElementById('tech-toggle')?.addEventListener('click', ev => {
    setTechOpen(ev.currentTarget.getAttribute('aria-expanded') !== 'true');
});

function majorityExpanded() {
    const cards = document.querySelectorAll('.result-card');
    if (!cards.length) return false;
    return document.querySelectorAll('.result-card.expanded').length > cards.length / 2;
}

function syncToggleAllLabel() {
    const span = document.querySelector('#toggle-all-btn span');
    if (span) span.textContent = majorityExpanded() ? 'Collapse All' : 'Expand All';
}

// ============================================================
// Copy All Records
// ============================================================

document.getElementById('copy-all-btn').addEventListener('click', () => {
    const records = [];
    // Only the record a card reports as published, which is the .record-block
    // sitting directly in the card body. The same .record-text class is also
    // used for records this tool is suggesting: the migration wizard target,
    // the record builder output and the RFC 9989 readiness suggestion. Those
    // are not in the domain's DNS. Copying them under a button labelled "Copy
    // All Records" hands someone a policy they never published, mixed in with
    // ones they did, with nothing to tell the two apart.
    document.querySelectorAll('.result-body-inner > .record-block .record-text').forEach(el => {
        const text = el.textContent.trim();
        if (text && !records.includes(text)) records.push(text);
    });
    if (records.length === 0) {
        records.push('No DNS records found.');
    }
    const output = records.join('\n\n');
    const btn = document.getElementById('copy-all-btn');
    const span = btn.querySelector('span');
    _copyToClipboard(output, span, 'Copy All Records');
    btn.classList.add('copied');
    setTimeout(() => btn.classList.remove('copied'), 2000);
});

// ============================================================
// Helpers
// ============================================================

function _initShareDropdown() {
    const shareBtn = document.getElementById('share-btn');
    if (!shareBtn) return;

    // Remove old dropdown if present
    const old = document.getElementById('share-dropdown');
    if (old) old.remove();

    shareBtn.setAttribute('aria-expanded', 'false');
    shareBtn.setAttribute('aria-controls', 'share-dropdown');

    shareBtn.onclick = (e) => {
        e.stopPropagation();
        let dropdown = document.getElementById('share-dropdown');
        if (dropdown) {
            dropdown._close();
            return;
        }
        dropdown = document.createElement('div');
        dropdown.id = 'share-dropdown';
        dropdown.className = 'share-dropdown';
        dropdown.setAttribute('role', 'menu');
        dropdown.setAttribute('aria-label', 'Share these results');
        dropdown.innerHTML = _buildShareDropdownItems();
        shareBtn.parentElement.style.position = 'relative';
        shareBtn.parentElement.appendChild(dropdown);
        shareBtn.setAttribute('aria-expanded', 'true');
        // A menu: focus starts on its first item and the arrow keys move
        // through it, as the role tells a screen reader they will.
        const items = [...dropdown.querySelectorAll('.share-option')];
        items[0].focus();
        dropdown.addEventListener('keydown', (ev) => {
            const at = items.indexOf(document.activeElement);
            const to = { ArrowDown: (at + 1) % items.length, ArrowUp: (at - 1 + items.length) % items.length,
                         Home: 0, End: items.length - 1 }[ev.key];
            if (to === undefined) return;
            ev.preventDefault();
            items[to].focus();
        });

        // Position near the share button
        requestAnimationFrame(() => dropdown.classList.add('open'));

        // Bind actions
        dropdown.querySelector('[data-action="copy-link"]').addEventListener('click', () => {
            const url = _getShareUrl();
            _copyToClipboard(url, dropdown.querySelector('[data-action="copy-link"] .share-option-label'), 'Copy Link');
        });

        dropdown.querySelector('[data-action="copy-summary"]').addEventListener('click', () => {
            const summary = _buildShareSummary();
            _copyToClipboard(summary, dropdown.querySelector('[data-action="copy-summary"] .share-option-label'), 'Copy Summary');
        });

        dropdown.querySelector('[data-action="linkedin"]').addEventListener('click', () => {
            const url = _getShareUrl();
            window.open('https://www.linkedin.com/sharing/share-offsite/?url=' + encodeURIComponent(url), '_blank', 'noopener');
            removeDropdown();
        });

        dropdown.querySelector('[data-action="twitter"]').addEventListener('click', () => {
            const text = shareTweetText(lastAuditData);
            const url = _getShareUrl();
            window.open('https://twitter.com/intent/tweet?text=' + encodeURIComponent(text) + '&url=' + encodeURIComponent(url), '_blank', 'noopener');
            removeDropdown();
        });

        // Close on click outside or Escape
        function removeDropdown() {
            // Focus that was in the menu goes back to the button that opened
            // it, not to the top of the page.
            const refocus = dropdown.contains(document.activeElement);
            dropdown.remove();
            shareBtn.setAttribute('aria-expanded', 'false');
            if (refocus) shareBtn.focus();
            document.removeEventListener('click', closeDropdown);
            document.removeEventListener('keydown', closeOnEsc);
        }
        dropdown._close = removeDropdown;
        const closeDropdown = (ev) => {
            if (!dropdown.contains(ev.target) && ev.target !== shareBtn) {
                removeDropdown();
            }
        };
        const closeOnEsc = (ev) => {
            if (ev.key === 'Escape') {
                removeDropdown();
            }
        };
        // Escape works from the moment the menu shows. It used to wait on a
        // timer with the click listener, so a key pressed before the timer
        // ran, on a busy or throttled page, left the menu open.
        document.addEventListener('keydown', closeOnEsc);
        setTimeout(() => document.addEventListener('click', closeDropdown), 0);
    };
}

function _getShareUrl() {
    const d = lastAuditData;
    if (!d) return window.location.href;
    const url = new URL(window.location.origin);
    url.searchParams.set('d', d.domain);
    const scope = _resultScope(d);
    // Always named: a link with no scope opens as a full audit (links from
    // before 2026-10-25), while the home page itself starts on Inbox readiness.
    url.searchParams.set('scope', scope);
    // Without it the link reruns the audit without the DKIM lookup the
    // sharer saw.
    if (lastAuditSelector) url.searchParams.set('sel', lastAuditSelector);
    return url.toString();
}

function _buildShareSummary(d = lastAuditData) {
    if (!d) return '';
    const domain = d.domain || '';
    const checks = d.checks || [];
    const counts = statusCounts(checks);
    const priorities = (d.security_roadmap && d.security_roadmap.items) || [];
    const missing = checks.filter(c => c.status === 'fail').map(c => c.name).join(', ');

    let lines = [];
    lines.push(`DNS Security Audit: ${domain}`);
    lines.push(`${counts.fail} Issue${counts.fail !== 1 ? 's' : ''} | ${counts.warn} Warning${counts.warn !== 1 ? 's' : ''}`);
    lines.push('');

    if (priorities.length > 0) {
        lines.push('Priority: ' + priorities[0].action);
    }
    if (missing) {
        lines.push('Issues: ' + missing);
    }

    lines.push('');
    lines.push('Full report: ' + _getShareUrl());
    return lines.join('\n');
}

function _buildShareDropdownItems() {
    return `
        <button type="button" class="share-option" role="menuitem" data-action="copy-link">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16">
                <path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/>
                <path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>
            </svg>
            <span class="share-option-label">Copy Link</span>
        </button>
        <button type="button" class="share-option" role="menuitem" data-action="copy-summary">
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" width="16" height="16">
                <rect width="14" height="14" x="8" y="8" rx="2" ry="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>
            </svg>
            <span class="share-option-label">Copy Summary</span>
        </button>
        <button type="button" class="share-option" role="menuitem" data-action="linkedin">
            <svg viewBox="0 0 24 24" fill="currentColor" width="16" height="16">
                <path d="M20.447 20.452h-3.554v-5.569c0-1.328-.027-3.037-1.852-3.037-1.853 0-2.136 1.445-2.136 2.939v5.667H9.351V9h3.414v1.561h.046c.477-.9 1.637-1.85 3.37-1.85 3.601 0 4.267 2.37 4.267 5.455v6.286zM5.337 7.433a2.062 2.062 0 01-2.063-2.065 2.064 2.064 0 112.063 2.065zm1.782 13.019H3.555V9h3.564v11.452zM22.225 0H1.771C.792 0 0 .774 0 1.729v20.542C0 23.227.792 24 1.771 24h20.451C23.2 24 24 23.227 24 22.271V1.729C24 .774 23.2 0 22.222 0h.003z"/>
            </svg>
            <span class="share-option-label">LinkedIn</span>
        </button>
        <button type="button" class="share-option" role="menuitem" data-action="twitter">
            <svg viewBox="0 0 24 24" fill="currentColor" width="16" height="16">
                <path d="M18.244 2.25h3.308l-7.227 8.26 8.502 11.24H16.17l-5.214-6.817L4.99 21.75H1.68l7.73-8.835L1.254 2.25H8.08l4.713 6.231zm-1.161 17.52h1.833L7.084 4.126H5.117z"/>
            </svg>
            <span class="share-option-label">X</span>
        </button>
    `;
}

function _copyToClipboard(text, feedbackEl, origLabel) {
    if (navigator.clipboard) {
        navigator.clipboard.writeText(text).then(() => {
            showToast('Copied to clipboard');
            if (feedbackEl) {
                const btnEl = feedbackEl.closest('.copy-btn') || feedbackEl;
                btnEl.classList.add('copied');
                setTimeout(() => btnEl.classList.remove('copied'), 2000);
            }
        }).catch(() => _copyFallback(text));
    } else {
        _copyFallback(text);
    }
}

function _copyFallback(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    try {
        document.execCommand('copy');
        showToast('Copied to clipboard');
    } catch {
        showToast('Copy failed');
    }
    document.body.removeChild(ta);
}

function escapeHtml(text) {
    if (!text) return '';
    const div = document.createElement('div');
    div.textContent = text;
    // innerHTML escapes &, < and > but leaves quotes alone, and this helper
    // also fills attributes (data-domain, title).
    return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

/** Sanitize a server value for use in a CSS class name. Only allows [a-z0-9-]. */
function safeClass(value) {
    if (!value) return 'default';
    return String(value).toLowerCase().replace(/[^a-z0-9-]/g, '') || 'default';
}

/**
 * Sanitize trusted HTML from the backend (fix/explanation fields).
 * Only allows a whitelist of safe tags; strips everything else.
 */
function sanitizeHtml(html) {
    if (!html) return '';
    const ALLOWED_TAGS = ['strong', 'em', 'code', 'br', 'b', 'i', 'a'];
    const ALLOWED_LINK_ATTRS = ['href', 'target', 'rel'];
    // Parse in a detached document, not the live one. A div created from the
    // live document parses actively, so <img src=...> starts fetching before
    // the allowlist pass below strips it, handing an attacker who controls a
    // DNS record a callback from every browser that audits the domain. A
    // document from createHTMLDocument() loads nothing.
    const inert = document.implementation.createHTMLDocument('');
    const tmp = inert.createElement('div');
    tmp.innerHTML = html;

    function clean(node) {
        const children = Array.from(node.childNodes);
        for (const child of children) {
            if (child.nodeType === Node.ELEMENT_NODE) {
                const tag = child.tagName.toLowerCase();
                if (!ALLOWED_TAGS.includes(tag)) {
                    // Replace disallowed element with its text content
                    const text = inert.createTextNode(child.textContent);
                    node.replaceChild(text, child);
                } else {
                    // Strip all attributes; for <a> keep only the safe link attrs
                    const attrsToRemove = Array.from(child.attributes)
                        .map(a => a.name)
                        .filter(name => tag !== 'a' || !ALLOWED_LINK_ATTRS.includes(name));
                    for (const name of attrsToRemove) {
                        child.removeAttribute(name);
                    }
                    // Block non-http(s) protocols on links (XSS prevention).
                    // A same-site path (/articles/..., Doc 86) is allowed;
                    // // is protocol-relative, so it is not.
                    if (tag === 'a') {
                        const href = child.getAttribute('href') || '';
                        if (href && !/^https?:\/\//i.test(href) && !/^\/(?![\/\\])/.test(href)) {
                            child.removeAttribute('href');
                        }
                        // Force safe link behavior
                        child.setAttribute('rel', 'noopener noreferrer');
                        child.setAttribute('target', '_blank');
                    }
                    clean(child);
                }
            }
        }
    }

    clean(tmp);
    return tmp.innerHTML;
}

// ============================================================
// Provider Intelligence (Prompt 19)
// ============================================================

function renderProviderIntelligence(pi) {
    const section = document.getElementById('provider-intelligence-section');
    const content = document.getElementById('provider-intelligence-content');
    if (!section || !content) return false;
    content.innerHTML = '';

    if (!pi || (!pi.primary_providers?.length && !pi.sending_services?.length)) {
        section.style.display = 'none';
        return false;
    }

    section.style.display = 'block';
    let html = '';

    // Gateway + upstream note
    if (pi.gateway_upstream) {
        html += `<div class="pi-gateway-note">
            <span class="pi-gateway-icon">${ICON.swap}</span>
            <span>${escapeHtml(pi.gateway_upstream.note)}</span>
        </div>`;
    }

    // Primary providers
    if (pi.primary_providers && pi.primary_providers.length > 0) {
        for (const p of pi.primary_providers) {
            html += _renderProviderCard(p, true);
        }
    }

    // Sending services
    if (pi.sending_services && pi.sending_services.length > 0) {
        html += `<div class="pi-sending-header">Sending Services</div>`;
        html += `<div class="pi-sending-grid">`;
        for (const p of pi.sending_services) {
            html += _renderProviderCard(p, false);
        }
        html += `</div>`;
    }

    content.innerHTML = html;

    // Wire up collapsible guidance sections
    content.querySelectorAll('.pi-guidance-toggle').forEach(btn => {
        btn.addEventListener('click', () => {
            const body = btn.nextElementSibling;
            const expanded = btn.getAttribute('aria-expanded') === 'true';
            btn.setAttribute('aria-expanded', String(!expanded));
            body.classList.toggle('is-hidden', expanded);
        });
    });
    return true;
}

function _renderProviderCard(provider, showScorecard) {
    const sources = provider.detected_via.map(s => escapeHtml(s)).join(', ');

    let html = `<div class="pi-card ${showScorecard ? 'pi-card-primary' : 'pi-card-compact'}">
        <div class="pi-card-header">
            <div class="pi-provider-info">
                <span class="pi-provider-name">${escapeHtml(provider.name)}</span>
                <span class="tag">${escapeHtml(provider.category_label)}</span>
            </div>
            <div class="pi-detected-via">Detected via ${sources}</div>
        </div>`;

    // Guidance (collapsible)
    if (provider.guidance && provider.guidance.length > 0) {
        const guidanceId = `pi-guidance-${++_piGuidanceSeq}`;
        html += `<button class="pi-guidance-toggle" aria-expanded="false" aria-controls="${guidanceId}">
            <span class="pi-chevron">${ICON.chevron}</span> Platform Guidance
        </button>
        <div class="pi-guidance-body is-hidden" id="${guidanceId}">`;
        for (const g of provider.guidance) {
            html += `<div class="pi-guidance-item">
                <span class="pi-guidance-topic">${escapeHtml(g.topic)}</span>
                <span class="pi-guidance-text">${escapeHtml(g.text)}</span>
            </div>`;
        }
        html += `</div>`;
    }

    // Scorecard (only for primary providers)
    if (showScorecard && provider.scorecard && provider.scorecard.length > 0) {
        html += `<div class="pi-scorecard">
            <table class="pi-scorecard-table">
                <thead>
                    <tr>
                        <th>Feature</th>
                        <th>Provider Supports</th>
                        <th>Domain Enabled</th>
                    </tr>
                </thead>
                <tbody>`;
        for (const row of provider.scorecard) {
            // null is "not known": no vendor page backs a check or a cross.
            const supportsIcon = row.provider_supports === true ? statusIconHtml('pass')
                : row.provider_supports === false ? statusIconHtml('fail')
                : '<span class="pi-sc-unknown">Not known</span>';
            let domainIcon;
            // partial: published but weak (MTA-STS in testing mode). It
            // used to arrive as no and show the same icon as a record that
            // is not there at all.
            if (row.domain_status === 'yes') domainIcon = statusIconHtml('pass');
            else if (row.domain_status === 'partial') domainIcon = statusIconHtml('warn');
            else if (row.domain_status === 'broken') domainIcon = statusIconHtml('fail');
            else if (row.domain_status === 'no') domainIcon = statusIconHtml('absent');
            else if (row.domain_status === 'n/a') domainIcon = 'N/A';
            else domainIcon = statusIconHtml('unavailable');
            html += `<tr>
                <td>${escapeHtml(row.feature)}</td>
                <td class="pi-sc-center">${supportsIcon}</td>
                <td class="pi-sc-center">${domainIcon}</td>
            </tr>`;
        }
        html += `</tbody></table></div>`;
    }

    html += `</div>`;
    return html;
}

// ============================================================
// Toast notification system (Prompt 4)
// ============================================================

const MAX_TOASTS = 3;

function showToast(message) {
    let container = document.querySelector('.toast-container');
    if (!container) {
        container = document.createElement('div');
        container.className = 'toast-container';
        container.setAttribute('role', 'status');
        container.setAttribute('aria-live', 'polite');
        container.setAttribute('aria-atomic', 'false');
        document.body.appendChild(container);
    }

    // Cap visible toasts
    while (container.children.length >= MAX_TOASTS) {
        container.removeChild(container.firstChild);
    }

    const toast = document.createElement('div');
    toast.className = 'toast';
    toast.textContent = message;
    container.appendChild(toast);

    // Trigger reflow for animation
    toast.offsetHeight;
    toast.classList.add('visible');

    setTimeout(() => {
        toast.classList.remove('visible');
        toast.addEventListener('transitionend', () => toast.remove(), { once: true });
        // Fallback removal
        setTimeout(() => { if (toast.parentNode) toast.remove(); }, 400);
    }, 2000);
}

// ============================================================
// Recent Audits (Prompt 2)
// ============================================================

// An earlier implementation stored bare domain strings under the same key, so
// existing browsers can hold a mixed array. Map strings to the object shape on
// read, otherwise r.domain is undefined and the chip renders as "undefined".
function _readRecentAudits() {
    // A value that will not parse has to be cleared, not just stepped over.
    // Both callers wrap their own call in try/catch, so nothing reaches the
    // user, but the bad value survived: _renderRecentAudits hid the container
    // and _recordRecentAudit swallowed the write, which left the feature dead
    // in that browser forever with the Clear button that would have repaired
    // it hidden inside the container. Reachable through a truncated setItem
    // under quota pressure, or an extension writing the key.
    let raw;
    try {
        raw = JSON.parse(localStorage.getItem('recentAudits') || '[]');
    } catch {
        try { localStorage.removeItem('recentAudits'); } catch { /* storage gone */ }
        return [];
    }
    if (!Array.isArray(raw)) return [];
    const seen = new Set();
    return raw
        .map(r => (typeof r === 'string' ? { domain: r, timestamp: 0 } : r))
        .filter(r => {
            if (!r || typeof r.domain !== 'string' || !r.domain) return false;
            // A mixed array holds the same domain twice, once per shape.
            const key = r.domain.toLowerCase();
            if (seen.has(key)) return false;
            seen.add(key);
            return true;
        });
}

function _recordRecentAudit(domain) {
    try {
        let recent = _readRecentAudits();
        // Remove duplicate
        recent = recent.filter(r => r.domain !== domain);
        recent.unshift({ domain, timestamp: Date.now() });
        // Keep only 10
        if (recent.length > 10) recent = recent.slice(0, 10);
        localStorage.setItem('recentAudits', JSON.stringify(recent));
        _renderRecentAudits();
    } catch { /* localStorage unavailable */ }
}

function _renderRecentAudits() {
    let container = document.getElementById('recent-audits');
    if (!container) {
        container = document.createElement('div');
        container.id = 'recent-audits';
        container.className = 'recent-audits';
        // Insert after the domain input form
        const formEl = document.getElementById('audit-form');
        if (formEl && formEl.parentNode) {
            formEl.parentNode.insertBefore(container, formEl.nextSibling);
        } else {
            return;
        }
    }

    try {
        const recent = _readRecentAudits();
        if (recent.length === 0) {
            container.style.display = 'none';
            return;
        }

        container.style.display = 'block';
        container.innerHTML = `
            <div class="recent-audits-header">
                <span class="recent-audits-label">Recent</span>
                <button class="recent-audits-clear" type="button">Clear</button>
            </div>
            <div class="recent-audits-list"></div>
        `;

        const chips = container.querySelector('.recent-audits-list');
        recent.forEach(r => {
            const chip = document.createElement('button');
            chip.type = 'button';
            chip.className = 'tag tag-hit';
            // The label is cut with an ellipsis when the name is wider than
            // the page, so the whole name is kept where it can still be read.
            const label = document.createElement('span');
            label.className = 'recent-chip-label';
            label.textContent = r.domain;
            chip.appendChild(label);
            chip.title = r.domain;
            chip.addEventListener('click', () => {
                domainInput.value = r.domain;
                runAudit(r.domain);
            });
            chips.appendChild(chip);
        });

        container.querySelector('.recent-audits-clear').addEventListener('click', () => {
            localStorage.removeItem('recentAudits');
            localStorage.removeItem(RECHECK_KEY);
            container.style.display = 'none';
        });
    } catch {
        container.style.display = 'none';
    }
}

// Render recent audits on page load
document.addEventListener('DOMContentLoaded', _renderRecentAudits);

// ============================================================
// Contact note (Prompt 26)
// ============================================================

function _renderContactNote(failCount, warnCount, unavailableCount, sendsMail) {
    const note = document.getElementById('results-contact-note');
    if (!note) return;
    // LinkedIn only. Cloudflare obfuscates addresses in HTML responses, not
    // in app.js, so an address here would sit in plain text in the script.
    // The footer on the same page carries the protected email link.
    const linkedinLink = '<a href="https://www.linkedin.com/in/neilanuskiewicz/" target="_blank" rel="noopener">Message me on LinkedIn</a>';
    const linkedin = linkedinLink + '.';
    if (failCount > 0 || warnCount > 0) {
        note.innerHTML = "I'm Neil Anuskiewicz, and I built this audit. I fix findings like these for clients. "
            + linkedinLink
            + " with the domain, and I'll tell you whether it needs me or an hour of your own time.";
        note.classList.remove('is-hidden');
    } else if (sendsMail && !unavailableCount) {
        note.innerHTML = "No problems found in this domain's DNS. If its mail still goes to spam, "
            + 'the cause is outside what this audit checks, such as sender reputation or how the '
            + 'mail is sent. I work on that too. ' + linkedin;
        note.classList.remove('is-hidden');
    } else {
        note.innerHTML = '';
        note.classList.add('is-hidden');
    }
}

// ============================================================
// Run Another Audit helpers (Prompt 9)
// ============================================================

function _resetAndFocusInput() {
    window.scrollTo({ top: 0, behavior: scrollBehavior() });
    setTimeout(() => {
        domainInput.value = '';
        domainInput.focus();
    }, 400);
}

// Keyboard shortcut: press 'R' to reset (Prompt 9)
document.addEventListener('keydown', (e) => {
    // Don't trigger when typing in inputs
    if (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA' || e.target.isContentEditable) return;
    // Ctrl+R, Cmd+R and Alt+R belong to the browser (reload), not to us.
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (e.key === 'r' || e.key === 'R') {
        // resultsSection.style.display is '' before the first audit, which is
        // not 'none', so R on a scope button cleared a typed domain.
        if (lastAuditData) {
            e.preventDefault();
            _resetAndFocusInput();
        }
    }
});
