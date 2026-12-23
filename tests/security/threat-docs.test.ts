// Starting security documentation (PLAN F0.5, DoD item 3): threat model, threat -> requirement
// -> test matrix, ADR 0001 (stack, SPEC D1-D3) and the dependency policy (SPEC B-7).
// SPEC and MVP are not in the repository, so the threat list they define is pinned here.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import {
  checkThreatDocs,
  modelSections,
  parseMatrix,
  testTitles,
  type MatrixInputs,
  type TestFile,
} from './helpers/threat-docs.ts';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const repoPath = (path: string): string => join(repoRoot, path);
const read = (path: string): string => readFileSync(repoPath(path), 'utf8');

const MODEL = 'docs/bezpieczenstwo/model-zagrozen.md';
const MATRIX = 'docs/bezpieczenstwo/macierz.md';
const ADR_STACK = 'docs/adr/0001-stos.md';
const DEPENDENCY_POLICY = 'docs/bezpieczenstwo/polityka-zaleznosci.md';

/**
 * SPEC §5 risks K1-K18 and the threats of MVP §11, which have no IDs there:
 * ZM1 IDOR between households · ZM2 stolen or guessed invitation · ZM3 account takeover ·
 * ZM4 User -> Admin escalation (mass assignment) · ZM5 stored XSS from OCR text ·
 * ZM6 crafted receipt draft (incl. fake OCR confidence) · ZM7 alias or statistics poisoning ·
 * ZM8 OCR engine supply chain (WASM, model) · ZM9 Share Target and e-receipt file input ·
 * ZM10 logic manipulation (duplicate receipt, negative quantities, over-consumption) ·
 * ZM11 resource exhaustion · ZM12 leaks through notifications and logs.
 */
const EXPECTED_IDS = [
  ...Array.from({ length: 18 }, (_, i) => `K${String(i + 1)}`),
  ...Array.from({ length: 12 }, (_, i) => `ZM${String(i + 1)}`),
];

const range = (prefix: string, count: number): string[] =>
  Array.from({ length: count }, (_, i) => `${prefix}${String(i + 1)}`);

/** PLAN phases: the only valid targets of `TODO F<x.y>` (PLAN is not in the repository). */
const KNOWN_PHASES = new Set([
  ...range('F0.', 5),
  ...range('F1.', 3),
  ...range('F2.', 6),
  ...range('F3.', 5),
  ...range('F4.', 3),
  ...range('F5.', 1),
  ...range('F6.', 2),
  ...range('F7.', 6),
  ...range('F8.', 4),
  ...range('F10.', 3),
]);

/** SPEC requirement and decision IDs (SPEC §3, §4). */
const KNOWN_REQUIREMENTS = new Set([
  ...range('A-', 11),
  ...range('Z-', 8),
  ...range('T-', 4),
  ...range('R-', 12),
  ...range('L-', 4),
  ...range('S-', 4),
  ...range('D-', 4),
  ...range('B-', 10),
  ...range('N-', 5),
  ...range('D', 24),
]);

/** Test files under tests/ with the titles of the tests that run. */
function testFiles(): TestFile[] {
  const files: TestFile[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (/\.test\.ts$/.test(entry.name)) {
        files.push({
          path: relative(repoRoot, path),
          titles: testTitles(readFileSync(path, 'utf8')),
        });
      }
    }
  };
  walk(repoPath('tests'));
  // This file pins the rules; evidence must come from a test that checks behaviour.
  return files.filter((file) => file.path !== 'tests/security/threat-docs.test.ts');
}

const realInputs = (): MatrixInputs => {
  const adrs = readdirSync(repoPath('docs/adr'));
  return {
    model: read(MODEL),
    matrix: read(MATRIX),
    expectedIds: EXPECTED_IDS,
    tests: testFiles(),
    adrExists: (number) => adrs.some((name) => name.startsWith(`${number}-`)),
    knownPhases: KNOWN_PHASES,
    knownRequirements: KNOWN_REQUIREMENTS,
  };
};

/** Body of a `## <name>` section of a markdown document, up to the next `## `. */
const section = (doc: string, name: string): string =>
  doc
    .split(/^(?=## )/m)
    .find((part) => part.startsWith(`## ${name}`))
    ?.slice(name.length + 3)
    .trim() ?? '';

describe('threat docs checker (guard against a matrix that only looks complete)', () => {
  const describeThreat = (what: string): string =>
    `${what} **Wpływ:** utrata danych gospodarstwa. **Zabezpieczenia:** opisane w wymaganiach.`;
  const model = [
    '# Model',
    '### K1: Supply chain',
    describeThreat('A hijacked npm package runs code in the API container during the build.'),
    '### ZM1: IDOR',
    describeThreat('One household reads or changes the stock of another household.'),
  ].join('\n');
  const matrix = [
    '| Zagrożenie | Wymagania | Testy / status |',
    '|---|---|---|',
    '| K1 Supply chain | B-7; B-8; ADR 0002 | [F0.3][B-8]; tests/tooling/ci-config.test.ts |',
    '| ZM1 IDOR | B-1; B-2 | TODO F1.2 |',
  ].join('\n');
  const tests: TestFile[] = [
    { path: 'tests/infra/runtime.docker.test.ts', titles: ['[F0.3][B-8] api has no egress'] },
    { path: 'tests/tooling/ci-config.test.ts', titles: ['[F0.2][B-7] CI workflow'] },
    { path: 'tests/infra/check-tls.test.ts', titles: ['[F0.4][B-6] expired certificate'] },
    { path: 'tests/empty.test.ts', titles: [] },
  ];
  const base: MatrixInputs = {
    model,
    matrix,
    expectedIds: ['K1', 'ZM1'],
    tests,
    adrExists: (number) => number === '0002',
    knownPhases: new Set(['F1.2', 'F2.1']),
    knownRequirements: new Set(['B-1', 'B-2', 'B-6', 'B-7', 'B-8']),
  };
  const problems = (overrides: Partial<MatrixInputs>): string[] =>
    checkThreatDocs({ ...base, ...overrides });
  const withK1Evidence = (evidence: string): string =>
    matrix.replace('[F0.3][B-8]; tests/tooling/ci-config.test.ts', evidence);

  it('[F0.5] accepts a consistent model and matrix (positive control)', () => {
    expect(problems({})).toEqual([]);
  });

  it('[F0.5] reports an expected threat missing from the model', () => {
    expect(problems({ expectedIds: ['K1', 'ZM1', 'K2'] })).toEqual([
      'K2: missing in the threat model',
    ]);
  });

  it('[F0.5] reports a threat without a matrix row, and a row without a threat', () => {
    const noZm1 = matrix.replace(/^\| ZM1.*$/m, '');
    expect(problems({ matrix: noZm1 })).toContain('ZM1: no row in the matrix');
    const extra = `${matrix}\n| ZN1 Extra | B-1 | TODO F2.1 |`;
    expect(problems({ matrix: extra })).toContain('ZN1: in the matrix but not in the threat model');
  });

  it('[F0.5] reports duplicate rows and duplicate threats', () => {
    expect(problems({ matrix: `${matrix}\n| ZM1 again | B-1 | TODO F1.2 |` })).toContain(
      'ZM1: more than one row in the matrix',
    );
    expect(
      problems({ model: `${model}\n### ZM1: again\n${describeThreat('A second IDOR entry.')}` }),
    ).toContain('ZM1: defined more than once in the threat model');
  });

  it('[F0.5] rejects TODO without a target phase or with a phase PLAN does not have', () => {
    for (const todo of ['TODO', 'TODO later', 'TODO F1', 'todo F1.2 maybe']) {
      const bad = matrix.replace('TODO F1.2', todo);
      expect(problems({ matrix: bad }).join('\n'), todo).toMatch(
        /ZM1: TODO without a target phase/,
      );
    }
    expect(problems({ matrix: matrix.replace('TODO F1.2', 'TODO F99.9') })).toContain(
      'ZM1: TODO names an unknown phase: F99.9',
    );
  });

  it('[F0.5] rejects a tag that no running test carries', () => {
    expect(problems({ matrix: withK1Evidence('[F0.3][B-7]') })).toContain(
      'K1: no test is tagged [F0.3][B-7]',
    );
  });

  it('[F0.5] does not count a tag left in a comment or on a skipped test', () => {
    const source = [
      "// it('[F0.4][B-6] removed test', () => {});",
      '/* describe("[F0.4][B-9] old block", () => {}); */',
      "it.skip('[F0.4][B-10] skipped', () => {});",
      "it.todo('[F0.4][K6] later');",
      "xit('[F0.4][B-2] disabled', () => {});",
      "it('[F0.4][B-8] real test', () => {});",
      'describe(`[F0.4][ADR 0004] template title`, () => {});',
    ].join('\n');
    expect(testTitles(source)).toEqual([
      '[F0.4][B-8] real test',
      '[F0.4][ADR 0004] template title',
    ]);
  });

  it('[F0.5] rejects evidence that does not concern the threat', () => {
    // A real, tagged test about TLS is no evidence for supply chain.
    expect(problems({ matrix: withK1Evidence('[F0.4][B-6]') })).toContain(
      'K1: tag [F0.4][B-6] names neither K1 nor its requirements',
    );
    expect(problems({ matrix: withK1Evidence('tests/infra/check-tls.test.ts') })).toContain(
      'K1: no test in tests/infra/check-tls.test.ts names K1 or its requirements',
    );
  });

  it('[F0.5] rejects a path that is not a test file or runs no test', () => {
    expect(problems({ matrix: withK1Evidence('tests/missing.test.ts') })).toContain(
      'K1: not a test file: tests/missing.test.ts',
    );
    expect(problems({ matrix: withK1Evidence('tests/empty.test.ts') })).toContain(
      'K1: no test runs in tests/empty.test.ts',
    );
  });

  it('[F0.5] rejects a row without requirements, without evidence or with free text', () => {
    expect(problems({ matrix: matrix.replace('| B-1; B-2 |', '|  |') })).toContain(
      'ZM1: no requirement',
    );
    expect(problems({ matrix: matrix.replace('| TODO F1.2 |', '|  |') })).toContain(
      'ZM1: no test or status',
    );
    expect(
      problems({ matrix: matrix.replace('TODO F1.2', 'covered somewhere') }).join('\n'),
    ).toMatch(/ZM1: unrecognised evidence/);
  });

  it('[F0.5] rejects requirements SPEC does not define and ADRs that do not exist', () => {
    expect(problems({ matrix: matrix.replace('B-1; B-2', 'B-1; security') })).toContain(
      'ZM1: unknown requirement "security"',
    );
    expect(problems({ matrix: matrix.replace('B-1; B-2', 'B-1; B-99') })).toContain(
      'ZM1: unknown requirement "B-99"',
    );
    expect(problems({ adrExists: () => false })).toContain('K1: ADR 0002 does not exist');
  });

  it('[F0.5] accepts "poza zakresem" and "akceptacja" only with a reason of 10+ characters', () => {
    const ok = matrix.replace('TODO F1.2', 'poza zakresem: SPEC §2 wycina Web Share Target');
    expect(problems({ matrix: ok })).toEqual([]);
    const accepted = matrix.replace('TODO F1.2', 'akceptacja: świadomy kompromis (K7)');
    expect(problems({ matrix: accepted })).toEqual([]);
    for (const reason of ['akceptacja:', 'akceptacja: 123456789', 'poza zakresem: za mało']) {
      const bad = matrix.replace('TODO F1.2', reason);
      expect(problems({ matrix: bad }).join('\n'), reason).toMatch(/needs a reason/);
    }
  });

  it('[F0.5] rejects a threat description that is too short or lacks impact and safeguards', () => {
    const k1 = /^A hijacked.*$/m;
    expect(problems({ model: model.replace(k1, 'x'.repeat(40)) })).toContain(
      'K1: description shorter than 15 words',
    );
    const noImpact = describeThreat('A hijacked npm package runs code in the build.').replace(
      'Wpływ:',
      'Skutek:',
    );
    expect(problems({ model: model.replace(k1, noImpact) })).toContain(
      'K1: description has no "Wpływ:"',
    );
    const noSafeguards = describeThreat('A hijacked npm package runs code in the build.').replace(
      'Zabezpieczenia:',
      'Ochrona:',
    );
    expect(problems({ model: model.replace(k1, noSafeguards) })).toContain(
      'K1: description has no "Zabezpieczenia"',
    );
  });
});

describe('threat model and matrix (DoD item 3)', () => {
  it('[F0.5] the threat model and the matrix exist', () => {
    expect(existsSync(repoPath(MODEL)), MODEL).toBe(true);
    expect(existsSync(repoPath(MATRIX)), MATRIX).toBe(true);
  });

  it('[F0.5] every threat of SPEC §5 (K1-K18) and MVP §11 (ZM1-ZM12) has exactly one valid matrix row', () => {
    expect(checkThreatDocs(realInputs())).toEqual([]);
  });

  it('[F0.5][ADR 0004] ZN1 covers the external TLS reverse proxy as a trusted element', () => {
    // ADR 0004 moves TLS out of the stack; the proxy sees session cookies (residual risk).
    const zn1 = modelSections(read(MODEL)).get('ZN1') ?? '';
    expect(zn1).toMatch(/reverse proxy/i);
    expect(zn1).toMatch(/ADR 0004/);
    expect(zn1).toMatch(/ciasteczk/i);
    expect(read(MATRIX)).toMatch(/^\|\s*ZN1\b/m);
  });

  it('[F2.1][D20] ZN10 covers a stolen founder code and a lost or leaked TOTP encryption key', () => {
    const zn10 = modelSections(read(MODEL)).get('ZN10') ?? '';
    expect(zn10).toMatch(/kod\w* założyciela/i);
    expect(zn10).toMatch(/24 h/);
    expect(zn10).toMatch(/klucz\w*[^.]*TOTP/i);
    // Two different accidents with different effects: nobody logs in, or someone else does.
    expect(zn10).toMatch(/utrat/i);
    expect(zn10).toMatch(/wyciek/i);
    const row = parseMatrix(read(MATRIX)).find(({ id }) => id === 'ZN10');
    expect(row?.requirements).toEqual(expect.arrayContaining(['A-1', 'A-3', 'B-9', 'D20']));
  });
});

describe('ADR 0001: stack (SPEC D1-D3)', () => {
  it('[F0.5][D1][D2][D3] has a status and non-empty context, decision and consequences', () => {
    const adr = read(ADR_STACK);
    expect(adr).toMatch(/^# ADR 0001:/m);
    expect(adr).toMatch(/^- Status: \S+/m);
    for (const name of ['Kontekst', 'Decyzja', 'Konsekwencje']) {
      expect(section(adr, name).split(/\s+/).length, name).toBeGreaterThanOrEqual(30);
    }
  });

  it('[F0.5][D1][D2][D3] the decision names D1-D3 and the chosen stack', () => {
    const decision = section(read(ADR_STACK), 'Decyzja');
    for (const id of ['D1', 'D2', 'D3']) expect(decision, id).toMatch(new RegExp(`\\b${id}\\b`));
    for (const tech of ['Fastify', 'Zod', 'Drizzle', 'PostgreSQL 16', 'SvelteKit', 'pnpm']) {
      expect(decision, tech).toContain(tech);
    }
  });
});

describe('dependency policy (SPEC B-7)', () => {
  const workspace = (): Record<string, unknown> =>
    parse(read('pnpm-workspace.yaml')) as Record<string, unknown>;

  it('[F0.5][B-7] describes every setting of pnpm-workspace.yaml', () => {
    const policy = read(DEPENDENCY_POLICY);
    const settings = Object.keys(workspace()).filter((key) => key !== 'packages');
    expect(settings.length).toBeGreaterThan(0);
    for (const key of settings) expect(policy, key).toContain(`\`${key}\``);
  });

  it('[F0.5][B-7] the settings it promises are switched on in pnpm-workspace.yaml', () => {
    const settings = workspace();
    expect(settings.saveExact).toBe(true);
    expect(settings.strictDepBuilds).toBe(true);
    expect(settings.blockExoticSubdeps).toBe(true);
    expect(settings.trustPolicy).toBe('no-downgrade');
  });

  it('[F0.5][B-7] names the lockfile, CI and update controls', () => {
    const policy = read(DEPENDENCY_POLICY);
    for (const control of [
      '--frozen-lockfile',
      'Renovate',
      'OSV-Scanner',
      'npm audit signatures',
      'SBOM',
      'digest',
    ]) {
      expect(policy, control).toContain(control);
    }
  });

  it('[F0.5][B-7] requires a written justification for every new dependency', () => {
    expect(read(DEPENDENCY_POLICY)).toMatch(/uzasadni\w*[^\n]*\bPR\b|\bPR\b[^\n]*uzasadni\w*/i);
  });

  it('[F0.5][B-7] states the release delay of pnpm-workspace.yaml where minimumReleaseAge is described', () => {
    const minutes = workspace().minimumReleaseAge;
    expect(typeof minutes).toBe('number');
    const days = String(Number(minutes) / 1440);
    const line = read(DEPENDENCY_POLICY)
      .split('\n')
      .find((text) => text.includes('`minimumReleaseAge`'));
    expect(line).toMatch(new RegExp(`\\b${days} dni\\b`));
    expect(line).toContain(String(minutes));
  });
});
