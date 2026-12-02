// The operator's message of the day: one line of plain text that the
// server's administrator set (NULLBIN_MOTD), shown in a banner on every
// page. It is only ever set with textContent, never parsed as HTML, so
// markup in it stays literal and nothing in it can run or link anywhere.

import { fetchMOTD } from './api.ts';
import { el, show } from './dom.ts';

/** The server refuses longer messages; the page holds it to the same bound. */
export const MAX_MOTD_CHARS = 500;

// Characters that hide text or make it look different from what it holds:
// controls, format characters (direction overrides, zero-width characters),
// private use, line and paragraph separators, invisible fillers and
// variation selectors. The server refuses them too; the page checks again
// rather than trust a separately hosted API.
const UNSAFE = /[\p{Cc}\p{Cf}\p{Co}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\p{Variation_Selector}\u115F\u1160\u2800\u3164\uFFA0]/u;

/** The message if `v` is a response the server would send, else ''. */
export function parseMOTD(v: unknown): string {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) return '';
  const motd = (v as Record<string, unknown>)['motd'];
  if (typeof motd !== 'string' || motd === '') return '';
  if ([...motd].length > MAX_MOTD_CHARS || motd.trim() !== motd || UNSAFE.test(motd)) return '';
  return motd;
}

/**
 * Fetches the message and shows it. Best effort: any failure (no server
 * support, a timeout, a malformed or oversized reply) shows nothing.
 */
export async function initMOTD(): Promise<void> {
  let text = '';
  try {
    text = parseMOTD(await fetchMOTD());
  } catch {
    return;
  }
  if (!text) return;
  el('motd-text').textContent = text;
  show(el('motd'), true);
}
