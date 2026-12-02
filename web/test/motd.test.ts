import { test } from 'node:test';
import assert from 'node:assert/strict';
import { MAX_MOTD_CHARS, parseMOTD } from '../src/motd.ts';

const c = (cp: number) => String.fromCodePoint(cp);

test('a well-formed message of the day is shown as given', () => {
  assert.equal(parseMOTD({ motd: 'Maintenance on Friday, 10:00 UTC.' }), 'Maintenance on Friday, 10:00 UTC.');
  // Markup is just text: the page sets it with textContent.
  assert.equal(parseMOTD({ motd: '<img src=x onerror=alert(1)>' }), '<img src=x onerror=alert(1)>');
  assert.equal(parseMOTD({ motd: 'a'.repeat(MAX_MOTD_CHARS) }), 'a'.repeat(MAX_MOTD_CHARS));
});

test('anything the server would not send shows nothing', () => {
  for (const v of [null, undefined, 'text', 42, [], ['x'], {}, { motd: '' }, { motd: 7 }, { motd: null }, { motd: ['x'] }]) {
    assert.equal(parseMOTD(v), '', JSON.stringify(v));
  }
  assert.equal(parseMOTD({ motd: 'a'.repeat(MAX_MOTD_CHARS + 1) }), '');
  assert.equal(parseMOTD({ motd: ' padded' }), '');
  assert.equal(parseMOTD({ motd: 'padded ' }), '');
});

test('characters that hide or disguise text are refused', () => {
  for (const cp of [0x0a, 0x09, 0x07, 0x7f, 0xad, 0x200b, 0x200d, 0x202e, 0x2066, 0x2028, 0x2029, 0xfeff, 0xfe0f, 0x115f, 0x2800, 0x3164, 0xffa0, 0xe000, 0xe0041]) {
    assert.equal(parseMOTD({ motd: `safe${c(cp)}text` }), '', cp.toString(16));
  }
});
