// Entry point. Reads the URL fragment once, removes it from the address bar
// right away, and shows the page that matches the path.

import { initAgent } from './agent.ts';
import { initCreate } from './create.ts';
import { el, show, showProblem } from './dom.ts';
import { initMOTD } from './motd.ts';
import { initDelete } from './remove.ts';
import { initNav } from './nav.ts';
import { initRoom, initRoomCreate } from './room.ts';
import { initTheme } from './theme.ts';
import { initView } from './view.ts';
import { initWordmark } from './wordmark.ts';

let fragment = window.location.hash;
if (fragment) {
  // The key stays in memory only; the address bar and this history entry
  // no longer contain it.
  history.replaceState(null, '', window.location.pathname + window.location.search);
}
// A new link pasted into this tab that differs only in its fragment does
// not load a new page; reload so it is handled from scratch. The "Skip to
// content" link changes the fragment too, but must never reload: that would
// throw away a delete link shown only once, or an opened paste.
window.addEventListener('hashchange', () => {
  if (window.location.hash === '#main') {
    history.replaceState(null, '', window.location.pathname + window.location.search);
    el('main').focus();
    return;
  }
  window.location.reload();
});

initWordmark();
initTheme();
show(el('loading'), false);

// Some protections exist only as response headers, which a static host can
// drop without anyone noticing: framing rules (frame-ancestors,
// X-Frame-Options) and process isolation (COOP and COEP, which make the page
// cross-origin isolated). Without them, refuse to handle any key.
const misconfigured = window.top !== window.self || window.crossOriginIsolated !== true;
const path = window.location.pathname;
const view = /^\/p\/([0-9a-f]{32})$/.exec(path);
const del = /^\/d\/([0-9a-f]{32})$/.exec(path);
const room = /^\/r\/([0-9a-f]{32})$/.exec(path);
// A room's page starts in its narrower column, so nothing jumps once it opens.
if (room) document.body.classList.add('nb-room-mode');

const home = !misconfigured && (path === '/' || path === '/chat');
// Every page has the menu; on the home page it also switches forms in place.
if (!home) initNav();

// The operator's message, on every page of a correctly set-up site.
if (!misconfigured) void initMOTD();

if (misconfigured) {
  showProblem('This copy of Nullbin is set up wrongly', 'The website is missing security headers it needs, or is shown inside another page, so it will not open or create anything. If you run this site, serve it with the headers from its build (see the README).');
} else if (home) {
  initCreate();
  initNav(initRoomCreate(path === '/chat' ? 'chat' : 'paste'));
} else if (path === '/agent') {
  initAgent();
} else if (room?.[1]) {
  initRoom(room[1], fragment).catch(() => showProblem('This Null Chat can’t be opened', 'Something went wrong while opening it. Try the link again.'));
} else if (view?.[1]) {
  initView(view[1], fragment).catch(() => showProblem('This paste can’t be opened', 'Something went wrong while opening it. Try the link again.'));
} else if (del?.[1]) {
  initDelete(del[1], fragment);
} else {
  showProblem('Page not found', 'This address doesn’t match any page. Check the link, or create a new paste.');
}
// Only the active handler needs this value; do not retain a module-level copy.
fragment = '';
