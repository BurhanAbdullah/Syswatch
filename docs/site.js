// Motion for the SYSWATCH site. Everything here is cosmetic: no data is
// fetched, stored or sent. Respects the reduced-motion setting.
(function () {
  var reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  var body = document.body;

  // Reveal sections and cards as they scroll into view.
  var targets = document.querySelectorAll('.section, .band, .stats > div, .card, .shot');
  targets.forEach(function (el) { el.classList.add('reveal'); });
  if (reduce || !('IntersectionObserver' in window)) {
    targets.forEach(function (el) { el.classList.add('in'); });
  } else {
    var io = new IntersectionObserver(function (entries) {
      entries.forEach(function (e) {
        if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); }
      });
    }, { threshold: 0.12, rootMargin: '0px 0px -40px 0px' });
    targets.forEach(function (el) { io.observe(el); });
  }

  // Count up the numeric stats once they are visible.
  document.querySelectorAll('.stats b[data-count]').forEach(function (b) {
    var end = parseFloat(b.getAttribute('data-count'));
    if (reduce || isNaN(end)) { return; }
    var started = false;
    var run = function () {
      if (started) { return; } started = true;
      var t0 = null, dur = 900;
      var step = function (ts) {
        if (!t0) { t0 = ts; }
        var p = Math.min((ts - t0) / dur, 1);
        b.textContent = String(Math.round(end * (1 - Math.pow(1 - p, 3))));
        if (p < 1) { requestAnimationFrame(step); }
      };
      requestAnimationFrame(step);
    };
    var io2 = new IntersectionObserver(function (es) {
      if (es[0].isIntersecting) { run(); io2.disconnect(); }
    }, { threshold: 0.6 });
    io2.observe(b);
  });

  if (reduce) { return; }

  // Spotlight that follows the pointer across cards.
  document.querySelectorAll('.card').forEach(function (c) {
    c.addEventListener('pointermove', function (e) {
      var r = c.getBoundingClientRect();
      c.style.setProperty('--mx', (e.clientX - r.left) + 'px');
      c.style.setProperty('--my', (e.clientY - r.top) + 'px');
    });
  });

  // Hero glow drifts toward the pointer.
  var hero = document.querySelector('.hero');
  if (hero) {
    hero.addEventListener('pointermove', function (e) {
      var r = hero.getBoundingClientRect();
      hero.style.setProperty('--gx', ((e.clientX - r.left) / r.width * 100).toFixed(1) + '%');
      hero.style.setProperty('--gy', ((e.clientY - r.top) / r.height * 100).toFixed(1) + '%');
    });
  }
  body.classList.add('motion-on');
})();
