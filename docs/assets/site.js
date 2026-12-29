const root = document.documentElement;
const theme = document.querySelector('#theme');
const system = matchMedia('(prefers-color-scheme: dark)');

function applyTheme(choice) {
  root.style.colorScheme = choice || 'light dark';
  root.toggleAttribute('data-dark', choice === 'dark');
  root.toggleAttribute('data-light', choice === 'light');
  const dark = choice ? choice === 'dark' : system.matches;
  theme.setAttribute('aria-pressed', dark);
  theme.querySelector('path').setAttribute('d', dark
    ? 'M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1'
    : 'M21 14a9 9 0 0 1-11-11A9.2 9.2 0 1 0 21 14Z');
}

function restoreTheme() {
  try {
    applyTheme(localStorage.getItem('sandyard-theme'));
  } catch {
    applyTheme();
  }
}

restoreTheme();
system.addEventListener('change', restoreTheme);
theme.hidden = false;
theme.onclick = () => {
  const choice = theme.getAttribute('aria-pressed') === 'true' ? 'light' : 'dark';
  applyTheme(choice);
  try {
    localStorage.setItem('sandyard-theme', choice);
  } catch {
    // A storage preference should never prevent a theme change.
  }
};

const current = document.querySelector('aside nav');
if (current) {
  for (const link of current.querySelectorAll('a')) {
    if (link.pathname === location.pathname) link.setAttribute('aria-current', 'page');
  }
  if (matchMedia('(max-width: 800px)').matches) current.parentElement.open = false;
  const contents = document.querySelector('.contents');
  if (contents && matchMedia('(max-width: 1120px)').matches) contents.open = false;
}

function offerCopy(pre) {
  const box = document.createElement('div');
  box.className = 'command';
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'copy';
  button.textContent = 'Copy';
  button.setAttribute('aria-live', 'polite');
  let reset;
  button.onclick = async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent.trimEnd());
      button.textContent = 'Copied';
    } catch {
      button.textContent = 'Copy failed';
    }
    clearTimeout(reset);
    reset = setTimeout(() => { button.textContent = 'Copy'; }, 2500);
  };
  pre.before(box);
  box.append(pre, button);
}

// Limit copying to installation sections. The same page also explains how to remove everything.
if (navigator.clipboard?.writeText) {
  const sections = new Set([
    'install-or-update-in-one-command', 'check-the-file-first',
    'install-from-an-archive', 'build-the-archive-yourself', '1-install-sandyard-nono-and-pixi'
  ]);
  let installing = false;
  for (const part of document.querySelectorAll('main h2, main pre')) {
    if (part.tagName === 'H2') {
      installing = sections.has(part.id);
    } else if (installing || part.closest('#install')) {
      offerCopy(part);
    }
  }
}
