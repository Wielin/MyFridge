// Static single-page application (SPEC D2): web (nginx) serves the build, no Node in production.
import adapter from '@sveltejs/adapter-static';
import { sveltekit } from '@sveltejs/kit/vite';
import { defineConfig } from 'vite';

/**
 * SvelteKit hides the element that reads page titles to a screen reader with a style attribute,
 * which the policy of B-4 blocks. The same rules are in src/app.css instead (ADR 0011). If SvelteKit
 * changes that element, the E2E tests report the violation.
 */
const announcerWithoutInlineStyle = {
  name: 'announcer-without-inline-style',
  markup: ({ content, filename }: { content: string; filename?: string }) =>
    filename?.endsWith('/kit/src/runtime/components/root.svelte') === true
      ? { code: content.replace(/(id="svelte-announcer"[^>]*?)\s+style="[^"]*"/, '$1') }
      : undefined,
};

export default defineConfig({
  plugins: [
    sveltekit({
      // One page for every address: infra/nginx/web.conf answers with it.
      adapter: adapter({ fallback: '200.html' }),
      preprocess: [announcerWithoutInlineStyle],
    }),
  ],
});
