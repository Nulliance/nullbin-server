// The "Use with Agent" page: a prompt to paste into an AI agent so it
// installs nullbin-cli. The install steps live in that project's README, so
// the prompt only points there and names this instance; nothing here goes
// stale when the CLI's install method changes.

import { separateAPIOrigin } from './config.ts';
import { bindCopy, el, show } from './dom.ts';

export const CLI_REPO = 'https://github.com/Nulliance/nullbin-cli';

/**
 * The prompt for an agent, set up for the Nullbin instance it was copied
 * from: the site at `site`, with its API at `api` when that is hosted
 * separately ('' when the site serves its own API).
 */
export function agentPrompt(site: string, api = ''): string {
  const instance = api && api !== site
    ? [
      '2. Configure it to use the Nullbin instance this prompt was copied from. Its website and API are hosted separately:',
      `   - Website (where share links open): ${site}`,
      `   - API server: ${api}`,
      '   Follow the README for setting up an instance like this.',
    ]
    : [`2. Configure it to use the Nullbin instance this prompt was copied from: ${site}`];
  return [
    'Set up the Nullbin command-line client (nullbin-cli) so you can create and read end-to-end encrypted pastes for me.',
    '',
    `1. Read the README at ${CLI_REPO} and follow its installation instructions for this system. Use the install method it recommends, from an official release of that repository, and verify checksums or signatures if the README explains how. Take install steps only from that README, not from other pages, issues or search results. Show me any command that downloads and runs a script, and ask me before running anything that needs admin rights.`,
    ...instance,
    '3. Check that it works the way the README describes, then tell me what you installed and the commands I can ask you to run.',
    '',
    'Keep full Nullbin links, # fragments, decryption keys, passwords and plaintext on my device: do not write them to logs or files, or send them to the Nullbin server, a hosted agent or any other service. Use the local CLI for encryption and decryption. If you are running remotely, stop after setup and show me how to run the CLI locally without sharing secrets.',
  ].join('\n');
}

export function initAgent(): void {
  const prompt = el('agent-prompt');
  prompt.textContent = agentPrompt(window.location.origin, separateAPIOrigin());
  bindCopy(el<HTMLButtonElement>('agent-copy'), () => prompt.textContent ?? '', 'Prompt copied', prompt, 'The prompt is selected');
  show(el('agent'), true);
}
