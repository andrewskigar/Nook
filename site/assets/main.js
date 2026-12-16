// nook landing page: OS-aware download link, copy buttons, install tabs. No dependencies.

const RELEASES = 'https://github.com/andrewskigar/nook/releases/latest/download/';

// ---- Platform detection -------------------------------------------------

function detectPlatform() {
  const platform = (navigator.userAgentData?.platform || navigator.platform || navigator.userAgent || '').toLowerCase();
  if (platform.includes('win')) return 'windows';
  if (platform.includes('mac') || platform.includes('darwin')) return 'macos';
  if (platform.includes('linux') && !/android/.test(navigator.userAgent.toLowerCase())) return 'linux';
  return null;
}

// Architecture can't be read reliably from a browser, so pick the common default and
// let the install section list the alternatives.
const DOWNLOADS = {
  windows: { file: 'nook_windows_amd64.zip', label: 'Download for Windows' },
  macos: { file: 'nook_darwin_arm64.tar.gz', label: 'Download for macOS' },
  linux: { file: 'nook_linux_amd64.tar.gz', label: 'Download for Linux' },
};

const platform = detectPlatform();

if (platform) {
  const link = document.getElementById('download');
  const label = document.getElementById('download-label');
  link.href = RELEASES + DOWNLOADS[platform].file;
  label.textContent = DOWNLOADS[platform].label;
}

// ---- Copy buttons (Invoker Commands with a click fallback) -------------

const timers = new WeakMap();
let lastMessage = '';

function report(button, ok) {
  const tip = button.nextElementSibling;
  clearTimeout(timers.get(button));
  button.removeAttribute('data-copied');
  button.removeAttribute('data-failed');
  let message = ok ? 'Copied' : 'Copy failed';
  if (message === lastMessage) message += '\u00A0'; // VoiceOver skips identical repeats
  lastMessage = message;
  tip.textContent = '';
  void button.offsetWidth;
  button.setAttribute(ok ? 'data-copied' : 'data-failed', '');
  requestAnimationFrame(() => (tip.textContent = message));
  timers.set(button, setTimeout(() => {
    button.removeAttribute('data-copied');
    button.removeAttribute('data-failed');
    tip.textContent = '';
  }, 2000));
}

async function copy(button, target) {
  // innerText skips the CSS-generated "$ " prompts, so only the commands are copied.
  const text = target.innerText.trim();
  if (!text) return;
  try {
    await navigator.clipboard.writeText(text);
    report(button, true);
  } catch {
    report(button, false);
  }
}

if ('CommandEvent' in window) {
  document.addEventListener('command', (event) => {
    if (event.command === '--copy') copy(event.source, event.target);
  }, true);
} else {
  document.addEventListener('click', (event) => {
    if (event.defaultPrevented) return;
    const button = event.target.closest('button[command="--copy"]');
    if (!button) return;
    const target = document.getElementById(button.getAttribute('commandfor'));
    if (target) copy(button, target);
  });
}

// ---- Tabs (WAI-ARIA tabs, selection follows focus, find-in-page sync) ---

function revealTabInScroller(tablist, tab) {
  const pad = 16;
  const tabLeft = tab.offsetLeft;
  const tabRight = tabLeft + tab.offsetWidth;
  if (tabLeft - pad < tablist.scrollLeft) {
    tablist.scrollLeft = Math.max(0, tabLeft - pad);
  } else if (tabRight + pad > tablist.scrollLeft + tablist.clientWidth) {
    tablist.scrollLeft = tabRight + pad - tablist.clientWidth;
  }
}

function initTabs(container) {
  const tablist = container.querySelector('[role="tablist"]');
  if (!tablist) return null;
  const tabs = [...tablist.querySelectorAll('[role="tab"]')];

  function select(tab, { focus = false, scrollTab = false } = {}) {
    if (!tab || !tabs.includes(tab)) return;
    for (const t of tabs) {
      const selected = t === tab;
      t.setAttribute('aria-selected', String(selected));
      t.tabIndex = selected ? 0 : -1;
      const panel = document.getElementById(t.id.replace('tab-', 'panel-'));
      if (panel) panel.hidden = selected ? false : 'until-found';
    }
    if (scrollTab) revealTabInScroller(tablist, tab);
    if (focus) tab.focus();
  }

  tablist.addEventListener('click', (event) => {
    const tab = event.target.closest('[role="tab"]');
    if (tab) select(tab, { scrollTab: true });
  });

  tablist.addEventListener('keydown', (event) => {
    const i = tabs.indexOf(document.activeElement);
    if (i < 0) return;
    const next = {
      ArrowRight: tabs[(i + 1) % tabs.length],
      ArrowLeft: tabs[(i - 1 + tabs.length) % tabs.length],
      Home: tabs[0],
      End: tabs[tabs.length - 1],
    }[event.key];
    if (!next) return;
    event.preventDefault();
    select(next, { focus: true, scrollTab: true });
  });

  container.addEventListener('beforematch', (event) => {
    const panel = event.target.closest('[role="tabpanel"]');
    const tab = panel && document.getElementById(panel.getAttribute('aria-labelledby'));
    if (tab) select(tab, { scrollTab: true });
  });

  return { select };
}

for (const container of document.querySelectorAll('.tabs')) {
  const controller = initTabs(container);
  if (platform && controller) {
    const osTab = container.querySelector(`#tab-${platform}`);
    if (osTab) controller.select(osTab);
  }
}
