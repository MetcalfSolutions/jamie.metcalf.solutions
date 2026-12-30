(function () {
  var cfg = window.JAMIE_SITE_CONFIG || {};

  function trackEvent(name, params) {
    if (typeof window.gtag === 'function') {
      window.gtag('event', name, params || {});
    }
  }

  function getContactEmail() {
    if (Array.isArray(cfg.contactParts) && cfg.contactParts.length === 2) {
      try {
        return atob(cfg.contactParts[0]) + '@' + atob(cfg.contactParts[1]);
      } catch (e) {
        return '';
      }
    }
    return '';
  }

  // 1. Seeded amber fireflies & star glints (deterministic, GPU-friendly)
  var seed = 7;
  function rand() {
    seed = (seed * 16807) % 2147483647;
    return seed / 2147483647;
  }

  document.querySelectorAll('.fx').forEach(function (container) {
    var count = window.innerWidth < 640 ? 18 : 30;
    for (var i = 0; i < count; i++) {
      var dot = document.createElement('i');
      var isGlint = i % 5 === 0;
      dot.className = isGlint ? 'gl' : 'ff';
      dot.setAttribute('aria-hidden', 'true');
      dot.style.left = (rand() * 96 + 2).toFixed(2) + '%';
      dot.style.top = (22 + rand() * 72).toFixed(2) + '%';
      dot.style.setProperty('--d', (4 + rand() * 5).toFixed(2) + 's');
      dot.style.setProperty('--l', (-rand() * 8).toFixed(2) + 's');
      if (i % 3 === 1) {
        dot.style.background = '#E39A55';
        dot.style.boxShadow = '0 0 8px 3px rgba(227,154,85,0.55)';
      } else if (i % 3 === 2) {
        dot.style.background = '#D9A441';
        dot.style.boxShadow = '0 0 8px 3px rgba(217,164,65,0.55)';
      }
      if (isGlint) {
        var size = (9 + rand() * 10).toFixed(1) + 'px';
        dot.style.width = size;
        dot.style.height = size;
      }
      container.appendChild(dot);
    }
  });

  // 2. Accessible mobile navigation toggle
  var menuBtn = document.getElementById('menu-toggle');
  var navLinks = document.getElementById('primary-nav');
  if (menuBtn && navLinks) {
    menuBtn.addEventListener('click', function () {
      var expanded = menuBtn.getAttribute('aria-expanded') === 'true';
      menuBtn.setAttribute('aria-expanded', String(!expanded));
      navLinks.classList.toggle('open', !expanded);
    });
    navLinks.querySelectorAll('a').forEach(function (link) {
      link.addEventListener('click', function () {
        menuBtn.setAttribute('aria-expanded', 'false');
        navLinks.classList.remove('open');
      });
    });
  }

  // 3. Click-to-reveal email obfuscation
  document.querySelectorAll('[data-email-reveal]').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var addr = getContactEmail();
      if (!addr) return;
      var a = document.createElement('a');
      a.href = 'mailto:' + addr;
      a.textContent = addr;
      if (btn.dataset.emailClass) {
        a.className = btn.dataset.emailClass;
      }
      btn.replaceWith(a);
      a.focus();
    });
  });

  // 4. Config-driven social links (hidden until real handles are supplied)
  var socialWrap = document.getElementById('social-column');
  var socialList = document.getElementById('social-list');
  if (socialWrap && socialList) {
    var socials = Array.isArray(cfg.socials) ? cfg.socials.filter(function (s) { return s && s.url; }) : [];
    if (socials.length > 0) {
      socials.forEach(function (s) {
        var li = document.createElement('li');
        var a = document.createElement('a');
        a.className = 'social-pill';
        a.href = s.url;
        a.target = '_blank';
        a.rel = 'noopener noreferrer';
        a.textContent = s.label + (s.handle ? ' · ' + s.handle : '');
        a.addEventListener('click', function () {
          trackEvent('social_click', {
            platform: (s.label || '').toLowerCase(),
            link_url: a.href
          });
        });
        li.appendChild(a);
        socialList.appendChild(li);
      });
      socialWrap.hidden = false;
    }
  }

  // 5. MailerLite waitlist form with real CORS JSON parsing & reCAPTCHA validation
  var form = document.getElementById('waitlist-form');
  if (form) {
    var emailInput = document.getElementById('waitlist-email');
    var nameInput = document.getElementById('waitlist-name');
    var emailErr = document.getElementById('waitlist-email-error');
    var statusEl = document.getElementById('waitlist-status');
    var submitBtn = form.querySelector('button[type="submit"]');

    form.addEventListener('submit', function (e) {
      e.preventDefault();
      emailErr.textContent = '';
      statusEl.textContent = '';

      var email = (emailInput.value || '').trim();
      var name = (nameInput.value || '').trim();
      if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
        emailErr.textContent = 'Please enter a valid email address.';
        emailInput.focus();
        return;
      }

      if (cfg.mailerLiteActionUrl) {
        if (window.grecaptcha && typeof window.grecaptcha.getResponse === 'function') {
          var token = window.grecaptcha.getResponse();
          if (!token) {
            statusEl.textContent = 'Please check the verification box above before joining.';
            return;
          }
        }

        var data = new FormData(form);
        data.append('ml-submit', '1');
        data.append('anticsrf', 'true');
        if (submitBtn) submitBtn.disabled = true;
        statusEl.textContent = 'Sending...';

        fetch(cfg.mailerLiteActionUrl, {
          method: 'POST',
          body: data,
          headers: { 'Accept': 'application/json' }
        })
          .then(function (res) { return res.json(); })
          .then(function (json) {
            if (json && json.success) {
              if (typeof window.gtag === 'function') {
                window.gtag('event', 'waitlist_signup', {
                  form_id: 'waitlist-form',
                  method: 'mailerlite'
                });
              }
              form.reset();
              if (window.grecaptcha && typeof window.grecaptcha.reset === 'function') {
                window.grecaptcha.reset();
              }
              statusEl.textContent = "You're in! Check your inbox for your welcome note from Jamie.";
            } else {
              var msg = (json && json.message) || '';
              if (!msg && json && json.errors && json.errors.fields && json.errors.fields.email) {
                msg = json.errors.fields.email[0];
              }
              if (window.grecaptcha && typeof window.grecaptcha.reset === 'function') {
                window.grecaptcha.reset();
              }
              statusEl.textContent = msg || 'Unable to complete signup right now. Please use the Contact section below.';
            }
          })
          .catch(function () {
            statusEl.textContent = 'Something went wrong. Please use the Contact section below and I will add you.';
          })
          .finally(function () {
            if (submitBtn) submitBtn.disabled = false;
          });
        return;
      }

      var target = getContactEmail();
      if (target) {
        var subject = encodeURIComponent('Hedged Launch & Book 2 Waitlist');
        var body = encodeURIComponent(
          'Hi Jamie,\n\nPlease add me to the Hedged launch-day note and Book 2 waitlist.\n\nName: ' +
          (name || 'Reader') + '\nEmail: ' + email + '\n'
        );
        window.location.href = 'mailto:' + target + '?subject=' + subject + '&body=' + body;
        statusEl.textContent = 'Opening your email app to send your waitlist note.';
      }
    });
  }

  // 6. GA4 Tier 1 & Tier 2 engagement tracking (non-breaking)
  // 6a. Contact email reveal (capture location before section 3 replaces the button)
  document.querySelectorAll('[data-email-reveal]').forEach(function (btn) {
    var loc = btn.closest('footer') ? 'footer' : (btn.closest('#contact') ? 'contact' : 'page');
    btn.addEventListener('click', function () {
      trackEvent('contact_email_reveal', { location: loc });
    });
  });

  // 6b. Cross-site links to hedged.metcalf.solutions
  document.addEventListener('click', function (e) {
    var link = e.target && e.target.closest ? e.target.closest('a[href]') : null;
    if (!link) return;
    var href = link.getAttribute('href') || '';
    if (href.indexOf('hedged.metcalf.solutions') !== -1) {
      var loc = 'page';
      if (link.closest('header, nav')) loc = 'nav';
      else if (link.classList.contains('hero-cover-link')) loc = 'cover';
      else if (link.closest('.hero')) loc = 'hero';
      else if (link.closest('#books')) loc = 'books_shelf';
      else if (link.closest('footer')) loc = 'footer';
      trackEvent('cross_site_click', {
        destination_site: 'hedged.metcalf.solutions',
        location: loc,
        link_url: link.href
      });
    }
  });
})();
