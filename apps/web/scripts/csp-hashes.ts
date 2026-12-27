// Prints the hashes of the inline scripts of a built page as an nginx map for the policy in
// infra/nginx/web.conf (SPEC B-4, ADR 0011): node csp-hashes.ts build/200.html > csp-scripts.conf
// Anything else the policy would block stops the build, so it is not found out in the browser.
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';

function fail(problem: string): never {
  process.stderr.write(`csp-hashes: ${problem}\n`);
  process.exit(1);
}

const [page] = process.argv.slice(2);
if (page === undefined) fail('usage: csp-hashes.ts <page.html>');
const html = readFileSync(page, 'utf8');

const hashes = new Set<string>();
// What is left of the page without the code of its scripts.
const markup = html.replace(
  /(<script\b([^>]*)>)([\s\S]*?)<\/script\s*>/gi,
  (_all, tag: string, attributes: string, code: string) => {
    const source = /\ssrc\s*=\s*["']?([^"'\s>]*)/i.exec(attributes)?.[1];
    if (source === undefined) {
      hashes.add(`'sha256-${createHash('sha256').update(code).digest('base64')}'`);
    } else if (!/^\/(?!\/)/.test(source)) {
      fail(`a script from another address: ${source}`);
    }
    return tag;
  },
);
if (/<style\b/i.test(markup)) fail('a <style> element');
const attribute = /<[^>]*\s(style|on\w+)\s*=/i.exec(markup)?.[1];
if (attribute !== undefined) fail(`an inline ${attribute} attribute`);
if (hashes.size === 0) fail('no inline script: SvelteKit starts the application differently now');

process.stdout.write(`map "" $csp_script_hashes {\n    default "${[...hashes].join(' ')}";\n}\n`);
