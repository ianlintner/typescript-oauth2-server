/**
 * Print the mock IdP origin declared in a runner --sut-config file, or nothing
 * when none is declared. Used by scripts/conformance-run.sh so the SUT's
 * provider endpoints and the runner's mock listener agree on one origin.
 * Deliberately dependency-free (the script also runs in copied test harnesses).
 * usage: node scripts/mock-idp-origin.mjs [SUT_CONFIG_FILE]
 */
import { existsSync, readFileSync } from 'node:fs';

const file = process.argv[2];
if (file && existsSync(file)) {
  const lines = readFileSync(file, 'utf8').split('\n');
  let inMockIdp = false;
  for (const line of lines) {
    if (/^\S/.test(line)) inMockIdp = /^mockIdp:\s*(#.*)?$/.test(line.trimEnd());
    if (!inMockIdp) continue;
    const match = /^\s+origin:\s*(\S+)\s*$/.exec(line);
    if (match) {
      const origin = match[1];
      if (origin) {
        process.stdout.write(origin.replace(/^['"]|['"]$/g, ''));
        break;
      }
    }
  }
}
