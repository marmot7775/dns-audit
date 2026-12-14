// Loaded in <head> on every page so a saved choice applies before first paint.
(function () {
    var root = document.documentElement;
    var KEY = 'theme';
    var saved = null;
    try { saved = localStorage.getItem(KEY); } catch (e) { /* storage blocked */ }
    if (saved === 'light' || saved === 'dark') root.setAttribute('data-theme', saved);

    function current() {
        var chosen = root.getAttribute('data-theme');
        if (chosen) return chosen;
        var mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)');
        return mq && mq.matches ? 'light' : 'dark';
    }

    function relabel(btn) {
        var next = current() === 'dark' ? 'light' : 'dark';
        btn.setAttribute('aria-label', 'Switch to ' + next + ' theme');
        btn.title = 'Switch to ' + next + ' theme';
    }

    function init() {
        var btn = document.getElementById('theme-toggle');
        if (!btn) return;
        relabel(btn);
        btn.addEventListener('click', function () {
            var next = current() === 'dark' ? 'light' : 'dark';
            root.setAttribute('data-theme', next);
            try { localStorage.setItem(KEY, next); } catch (e) { /* storage blocked */ }
            relabel(btn);
        });
        var mq = window.matchMedia && window.matchMedia('(prefers-color-scheme: light)');
        if (mq && mq.addEventListener) {
            mq.addEventListener('change', function () {
                if (!root.getAttribute('data-theme')) relabel(btn);
            });
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();

// One visit note per page load, the same note the two sister tools send:
// that a page was opened, which page, and the host that linked here. The
// server keeps the page only when it is one this site serves, and the
// privacy page lists every field. An audit writes its own line.
(function () {
    try {
        var note = { tool: 'dns-audit', visit: true, page: location.pathname };
        if (document.referrer) {
            var host = new URL(document.referrer).hostname;
            if (host && host !== location.hostname) note.ref = host;
        }
        // text/plain, like the sister tools, so the body needs no preflight.
        fetch('/api/usage', { method: 'POST', keepalive: true, body: JSON.stringify(note),
                              headers: { 'Content-Type': 'text/plain' } }).catch(function () {});
    } catch (e) { /* no note: the page works the same */ }
})();
