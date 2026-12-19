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

  // Simulated threat feed. Example data only: nothing is read from the visitor's machine.
  var simFeed = document.getElementById('sim-feed');
  if (simFeed) {
    var events = [
      ['12:04:11', 'Process started', 'pid 4120, powershell.exe'],
      ['12:04:12', 'Outbound connection', 'port 4444 opened by pid 4120'],
      ['12:04:13', 'Chain linked', 'stage: command and control, confidence 78%'],
      ['12:04:14', 'Alert raised', 'source IP 203.0.113.42 (example)']
    ];
    var rows = events.map(function (ev) {
      var li = document.createElement('li');
      li.innerHTML = '<time></time><b></b><span></span>';
      li.querySelector('time').textContent = ev[0];
      li.querySelector('b').textContent = ev[1];
      li.querySelector('span').textContent = ev[2];
      simFeed.appendChild(li);
      return li;
    });
    if (reduce) {
      rows.forEach(function (li) { li.classList.add('show'); });
    } else {
      var idx = 0;
      var tick = function () {
        if (idx < rows.length) { rows[idx].classList.add('show'); idx += 1; setTimeout(tick, 900); }
        else { setTimeout(function () { rows.forEach(function (li) { li.classList.remove('show'); }); idx = 0; setTimeout(tick, 1400); }, 2400); }
      };
      var simIo = new IntersectionObserver(function (es) {
        if (es[0].isIntersecting) { simIo.disconnect(); tick(); }
      }, { threshold: 0.4 });
      simIo.observe(simFeed);
    }
  }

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
