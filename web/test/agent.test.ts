import { test } from 'node:test';
import assert from 'node:assert/strict';
import { CLI_REPO, agentPrompt } from '../src/agent.ts';

test('the agent prompt points at the CLI README and names the instance it came from', () => {
  const p = agentPrompt('https://paste.example');
  assert.ok(p.includes(CLI_REPO));
  assert.ok(p.includes('instance this prompt was copied from: https://paste.example'));
  assert.ok(!p.includes('API server'));
});

test('a separately hosted API is named next to the website', () => {
  const p = agentPrompt('https://paste.example', 'https://api.paste.example');
  assert.ok(p.includes('Website (where share links open): https://paste.example'));
  assert.ok(p.includes('API server: https://api.paste.example'));
});

test('an API on the site origin is treated as a single instance', () => {
  assert.equal(agentPrompt('https://paste.example', 'https://paste.example'), agentPrompt('https://paste.example'));
});

test('the prompt keeps install steps to the README and the agent careful with what it runs', () => {
  const p = agentPrompt('https://paste.example');
  assert.ok(p.includes('Take install steps only from that README'));
  assert.ok(p.includes('verify checksums or signatures'));
  assert.ok(p.includes('ask me before running anything that needs admin rights'));
  assert.ok(p.includes('do not write them to logs or files'));
  assert.ok(p.includes('full Nullbin links, # fragments, decryption keys, passwords and plaintext on my device'));
  assert.ok(p.includes('or send them to the Nullbin server'));
  assert.ok(p.includes('running remotely, stop after setup'));
});
