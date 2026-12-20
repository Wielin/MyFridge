// Starting security documentation (PLAN F0.5, DoD item 3): threat model, threat -> requirement
// -> test matrix, ADR 0001 (stack, SPEC D1-D3) and the dependency policy (SPEC B-7).
// SPEC and MVP are not in the repository, so the threat list they define is pinned here.
import { existsSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';
import { checkThreatDocs, type MatrixInputs } from './helpers/threat-docs.ts';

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

/** All test sources under tests/, for checking that a tag in the matrix is real. */
function testCorpus(): string {
  const files: string[] = [];
  const walk = (dir: string): void => {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) walk(path);
      else if (/\.test\.ts$/.test(entry.name)) files.push(path);
    }
  };
  walk(repoPath('tests'));
  // This file pins the rules; a tag must come from a test that checks behaviour.
  return files
    .filter((path) => relative(repoRoot, path) !== 'tests/security/threat-docs.test.ts')
    .map((path) => readFileSync(path, 'utf8'))
    .join('\n');
}

const realInputs = (): MatrixInputs => {
  const corpus = testCorpus();
  const adrs = readdirSync(repoPath('docs/adr'));
  return {
    model: read(MODEL),
    matrix: read(MATRIX),
    expectedIds: EXPECTED_IDS,
    fileExists: (path) => existsSync(repoPath(path)),
    inTests: (text) => corpus.includes(text),
    adrExists: (number) => adrs.some((name) => name.startsWith(`${number}-`)),
  };
};

describe('threat docs checker (guard against a matrix that only looks complete)', () => {
  const model = [
    '# Model',
    '### K1: Supply chain',
    'A hijacked npm package runs code in the API container.',
    '### ZM1: IDOR',
    'One household reads or changes the stock of another household.',
  ].join('\n');
  const matrix = [
    '| Zagrożenie | Wymagania | Testy / status |',
    '|---|---|---|',
    '| K1 Supply chain | B-7; B-8; ADR 0002 | [F0.3][B-8]; tests/infra/compose-config.test.ts |',
    '| ZM1 IDOR | B-1; B-2 | TODO F1.2 |',
  ].join('\n');
  const base: MatrixInputs = {
    model,
    matrix,
    expectedIds: ['K1', 'ZM1'],
    fileExists: (path) => path === 'tests/infra/compose-config.test.ts',
    inTests: (text) => text === '[F0.3][B-8]',
    adrExists: (number) => number === '0002',
  };
  const problems = (overrides: Partial<MatrixInputs>): string[] =>
    checkThreatDocs({ ...base, ...overrides });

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
      problems({ model: `${model}\n### ZM1: again\nA second definition of IDOR here.` }),
    ).toContain('ZM1: defined more than once in the threat model');
  });

  it('[F0.5] rejects TODO without a target phase', () => {
    for (const todo of ['TODO', 'TODO later', 'TODO F1', 'todo F1.2 maybe']) {
      const bad = matrix.replace('TODO F1.2', todo);
      expect(problems({ matrix: bad }).join('\n'), todo).toMatch(
        /ZM1: TODO without a target phase/,
      );
    }
  });

  it('[F0.5] rejects a test tag no test carries and a test file that does not exist', () => {
    expect(problems({ inTests: () => false })).toContain('K1: no test is tagged [F0.3][B-8]');
    expect(problems({ fileExists: () => false })).toContain(
      'K1: test file does not exist: tests/infra/compose-config.test.ts',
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
    expect(problems({ matrix: matrix.replace('B-1; B-2', 'B-1; security') })).toContain(
      'ZM1: unrecognised requirement "security"',
    );
  });

  it('[F0.5] rejects a reference to an ADR that does not exist', () => {
    expect(problems({ adrExists: () => false })).toContain('K1: ADR 0002 does not exist');
  });

  it('[F0.5] accepts "poza zakresem" and "akceptacja" only with a reason', () => {
    const ok = matrix.replace('TODO F1.2', 'poza zakresem: SPEC §2 wycina Web Share Target');
    expect(problems({ matrix: ok })).toEqual([]);
    const accepted = matrix.replace('TODO F1.2', 'akceptacja: świadomy kompromis (K7)');
    expect(problems({ matrix: accepted })).toEqual([]);
    const bare = matrix.replace('TODO F1.2', 'akceptacja:');
    expect(problems({ matrix: bare }).join('\n')).toMatch(/needs a reason/);
  });

  it('[F0.5] reports a threat with an empty description', () => {
    expect(problems({ model: model.replace(/^A hijacked.*$/m, '') })).toContain(
      'K1: empty description in the threat model',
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

  it('[F0.5][ADR 0004] the model covers the external TLS reverse proxy as a trusted element', () => {
    // ADR 0004 moves TLS out of the stack; the proxy sees session cookies (residual risk).
    expect(read(MODEL)).toMatch(/reverse proxy/i);
    expect(read(MODEL)).toMatch(/ADR 0004/);
  });
});

describe('ADR 0001: stack (SPEC D1-D3)', () => {
  it('[F0.5][D1][D2][D3] exists with status, context, decision and consequences', () => {
    const adr = read(ADR_STACK);
    expect(adr).toMatch(/^# ADR 0001:/m);
    expect(adr).toMatch(/^- Status: \S+/m);
    for (const section of ['Kontekst', 'Decyzja', 'Konsekwencje']) {
      expect(adr, section).toMatch(new RegExp(`^## ${section}`, 'm'));
    }
  });

  it('[F0.5][D1][D2][D3] names the decisions and the chosen stack', () => {
    const adr = read(ADR_STACK);
    for (const id of ['D1', 'D2', 'D3']) expect(adr, id).toMatch(new RegExp(`\\b${id}\\b`));
    for (const tech of ['Fastify', 'Zod', 'Drizzle', 'PostgreSQL 16', 'SvelteKit', 'pnpm']) {
      expect(adr, tech).toContain(tech);
    }
  });
});

describe('dependency policy (SPEC B-7)', () => {
  const workspace = (): { minimumReleaseAge?: number } =>
    parse(read('pnpm-workspace.yaml')) as { minimumReleaseAge?: number };

  it('[F0.5][B-7] exists and names every supply-chain control the repository enforces', () => {
    const policy = read(DEPENDENCY_POLICY);
    for (const control of [
      'minimumReleaseAge',
      'allowBuilds',
      'saveExact',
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

  it('[F0.5][B-7] states the same release delay as pnpm-workspace.yaml', () => {
    const minutes = workspace().minimumReleaseAge;
    expect(minutes).toBeGreaterThan(0);
    const days = String((minutes ?? 0) / 1440);
    expect(read(DEPENDENCY_POLICY)).toMatch(new RegExp(`\\b${days} dni\\b`));
  });
});
