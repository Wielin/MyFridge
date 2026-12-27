// @ts-check
import js from '@eslint/js';
import { defineConfig } from 'eslint/config';
import svelte from 'eslint-plugin-svelte';
import tseslint from 'typescript-eslint';

// Database drivers and Drizzle driver bindings (SPEC B-2, see the block below).
const DB_DRIVERS = [
  'module',
  'node:module',
  'postgres',
  'postgres/*',
  'pg',
  'pg/*',
  'pg-promise',
  'kysely',
  'slonik',
  '@electric-sql/pglite',
  '@neondatabase/serverless',
  '@vercel/postgres',
  'drizzle-orm/postgres-js',
  'drizzle-orm/postgres-js/*',
  'drizzle-orm/node-postgres',
  'drizzle-orm/node-postgres/*',
  'drizzle-orm/pglite',
  'drizzle-orm/pglite/*',
];
const DB_DRIVER_REGEX =
  '/^(postgres|pg|pg-promise|kysely|slonik|@electric-sql\\/pglite|@neondatabase\\/serverless|@vercel\\/postgres|drizzle-orm\\/(postgres-js|node-postgres|pglite))(\\/|$)/';
/** set_config and the RLS context settings of apps/api/src/db/context.ts (SQL ignores case). */
const DB_CONTEXT_REGEX =
  '/set_config|app\\.(household_id|household_role|user_id|login_username|session_token_hash|founder_code_hash|invitation_token_hash|reset_code_hash|admin_reset_user_id)/i';
const DB_ONLY_THROUGH_CONTEXT =
  'Database access only through apps/api/src/db (withHousehold and the other context helpers, SPEC B-2, ADR 0006).';

export default defineConfig(
  {
    ignores: [
      '**/node_modules/',
      '**/dist/',
      '**/build/',
      '**/.svelte-kit/',
      '**/coverage/',
      'dokumenty/',
      // Intentionally broken samples, linted only by tests/tooling/lint-rules.test.ts.
      'tests/tooling/fixtures/',
    ],
  },

  js.configs.recommended,

  // TypeScript and JS: strict, type-aware rules (no-unsafe-*, no-floating-promises, ...).
  {
    files: ['**/*.{ts,mts,cts,js,mjs,cjs}'],
    extends: [tseslint.configs.strictTypeChecked],
    languageOptions: {
      parserOptions: {
        projectService: true,
        tsconfigRootDir: import.meta.dirname,
      },
    },
    rules: {
      // Explicit, so a preset change cannot silently drop the `any` ban.
      '@typescript-eslint/no-explicit-any': 'error',
    },
  },

  // SPEC B-2, PLAN F1.2, ADR 0006: the database is reached only through apps/api/src/db
  // (withHousehold and the other context helpers). Application and package code cannot import
  // a driver (statically, dynamically or as a re-export), build raw SQL or name the RLS context
  // settings, so it cannot open a connection, run a query outside a context transaction or
  // forge a context. tests/tooling/fixtures mirrors the layout for tests/tooling/lint-rules.test.ts.
  {
    files: [
      'apps/**/*.{ts,mts,cts,js,mjs,cjs,svelte}',
      'packages/**/*.{ts,mts,cts,js,mjs,cjs,svelte}',
      'tests/tooling/fixtures/apps/**/*.ts',
      'tests/tooling/fixtures/packages/**/*.ts',
    ],
    ignores: ['apps/api/src/db/**', 'tests/tooling/fixtures/apps/api/src/db/**'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              group: DB_DRIVERS,
              message: DB_ONLY_THROUGH_CONTEXT,
            },
          ],
        },
      ],
      'no-restricted-syntax': [
        'error',
        {
          selector: `ImportExpression[source.value=${DB_DRIVER_REGEX}]`,
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // import(`postgres`), import(name): the module cannot be checked.
          selector: "ImportExpression[source.type!='Literal']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        // `sql` keeps its name, so the selectors below can recognise it.
        {
          selector: "ImportSpecifier[imported.name='sql'][local.name!='sql']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          selector: "ExportSpecifier[local.name='sql'][exported.name!='sql']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          selector: 'ImportDeclaration[source.value=/^drizzle-orm/] > ImportNamespaceSpecifier',
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // Any object: orm.sql.raw(...) too. String.raw is a template tag, not a call.
          selector: "CallExpression[callee.property.name='raw']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // sql['raw'], sql[name]
          selector: "MemberExpression[object.name='sql'][computed=true]",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // const { raw } = sql, const copy = sql
          selector: "VariableDeclarator[init.name='sql']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // tx.execute runs arbitrary SQL in the context transaction, e.g. set_config.
          selector: "MemberExpression[property.name='execute']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // tx['execute']
          selector: "MemberExpression[property.value='execute']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // const { execute } = tx
          selector: "ObjectPattern > Property[key.name='execute']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          // tx._ holds Drizzle internals, including the raw session.
          selector: "MemberExpression[property.name='_']",
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          selector: 'CallExpression[callee.name=/^(require|createRequire)$/]',
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          selector: `Literal[value=${DB_CONTEXT_REGEX}]`,
          message: DB_ONLY_THROUGH_CONTEXT,
        },
        {
          selector: `TemplateElement[value.raw=${DB_CONTEXT_REGEX}]`,
          message: DB_ONLY_THROUGH_CONTEXT,
        },
      ],
    },
  },

  // Svelte components. Not type-aware: their types are checked by svelte-check
  // (`pnpm typecheck`).
  {
    files: ['**/*.svelte'],
    // strict (not type-checked) registers the @typescript-eslint plugin for <script lang="ts">;
    // svelte comes last so its parser wins for .svelte files.
    extends: [tseslint.configs.strict, svelte.configs.recommended],
    languageOptions: {
      parserOptions: {
        parser: tseslint.parser,
        extraFileExtensions: ['.svelte'],
      },
    },
    rules: {
      // XSS: {@html} is banned project-wide (SPEC, CLAUDE.md "Frontend").
      'svelte/no-at-html-tags': 'error',
      '@typescript-eslint/no-explicit-any': 'error',
      // TypeScript knows the globals of the browser and reports unknown names (svelte-check).
      'no-undef': 'off',
    },
  },
);
