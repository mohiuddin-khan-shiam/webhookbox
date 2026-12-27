(() => {
  'use strict';

  const STORAGE_KEY = 'webhookbox-theme';
  const root = document.documentElement;

  const savedTheme = localStorage.getItem(STORAGE_KEY);
  if (savedTheme === 'light' || savedTheme === 'dark') {
    root.setAttribute('data-theme', savedTheme);
  }

  document.querySelectorAll('[data-theme-toggle]').forEach((button) => {
    button.addEventListener('click', () => {
      const current = root.getAttribute('data-theme');
      const prefersDark = window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
      const effectiveDark = current ? current === 'dark' : prefersDark;
      const next = effectiveDark ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      localStorage.setItem(STORAGE_KEY, next);
    });
  });

  document.querySelectorAll('form[data-confirm]').forEach((form) => {
    form.addEventListener('submit', (event) => {
      const message = form.getAttribute('data-confirm') || 'Are you sure?';
      if (!window.confirm(message)) {
        event.preventDefault();
      }
    });
  });

  document.querySelectorAll('[data-toggle-raw]').forEach((button) => {
    let showingRaw = false;
    button.addEventListener('click', () => {
      const codeEl = document.getElementById('payload-code');
      if (!codeEl) {
        return;
      }
      showingRaw = !showingRaw;
      const nextText = showingRaw ? codeEl.dataset.raw : codeEl.dataset.pretty;
      if (typeof nextText === 'string') {
        codeEl.textContent = nextText;
      }
    });
  });

  document.querySelectorAll('[data-copy-target]').forEach((button) => {
    button.addEventListener('click', async () => {
      const targetId = button.getAttribute('data-copy-target');
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target || !navigator.clipboard) {
        return;
      }

      const original = button.textContent || 'Copy';
      try {
        await navigator.clipboard.writeText(target.textContent || '');
        button.textContent = 'Copied';
        window.setTimeout(() => {
          button.textContent = original;
        }, 1400);
      } catch (_err) {
        button.textContent = 'Copy failed';
        window.setTimeout(() => {
          button.textContent = original;
        }, 1400);
      }
    });
  });
})();
