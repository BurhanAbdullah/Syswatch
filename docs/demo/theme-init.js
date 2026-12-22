// Theme for the dashboard. Follows the Windows or macOS light or dark setting unless the
// user has picked one explicitly (saved as syswatch_theme). External file so the CSP
// can forbid inline scripts. Runs before first paint.
(function () {
  var root = document.documentElement;
  var mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;

  function saved() {
    try {
      var t = localStorage.getItem('syswatch_theme');
      return t === 'light' || t === 'dark' ? t : null;
    } catch (e) { return null; }
  }
  function system() { return mq && mq.matches ? 'light' : 'dark'; }
  function current() { return saved() || system(); }
  function apply() {
    var t = current();
    root.setAttribute('data-theme', t);
    var meta = document.querySelector('meta[name="theme-color"]');
    if (meta) { meta.setAttribute('content', t === 'light' ? '#f3f6fc' : '#050813'); }
    document.dispatchEvent(new CustomEvent('syswatch-theme', { detail: { theme: t, followsSystem: !saved() } }));
  }

  apply();
  if (mq) {
    var onChange = function () { if (!saved()) { apply(); } };
    if (mq.addEventListener) { mq.addEventListener('change', onChange); } else if (mq.addListener) { mq.addListener(onChange); }
  }
  window.syswatchTheme = {
    set: function (t) { try { localStorage.setItem('syswatch_theme', t); } catch (e) {} apply(); },
    follow: function () { try { localStorage.removeItem('syswatch_theme'); } catch (e) {} apply(); }
  };
})();
