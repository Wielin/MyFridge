// Results of the security reviews (PLAN security gate 1, F10.1): every requirement and scenario in
// scope has a result with evidence that exists. PLAN is not in the repository, so the scope is
// pinned here; the next gate and F10.1 add theirs.
import { readdirSync, readFileSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  checkFindings,
  checkReview,
  parseFindings,
  type ReviewInputs,
} from './helpers/review-docs.ts';
import { testTitles, type TestFile } from './helpers/threat-docs.ts';

const repoRoot = fileURLToPath(new URL('../../', import.meta.url));
const read = (path: string): string => readFileSync(join(repoRoot, path), 'utf8');

const range = (prefix: string, count: number, digits = 1): string[] =>
  Array.from({ length: count }, (_, i) => `${prefix}${String(i + 1).padStart(digits, '0')}`);

/** ASVS 5.0.0, V6-V8: all of L1 and the L2 requirements of D-F10-1. */
const ASVS = [
  ...['6.1.1', ...range('6.2.', 10), ...range('6.3.', 4), ...range('6.4.', 4), ...range('6.5.', 5)],
  ...['7.1.1', ...range('7.2.', 4), ...range('7.3.', 2), ...range('7.4.', 4), '7.5.1'],
  ...['8.1.1', '8.1.2', ...range('8.2.', 3), '8.3.1', '8.4.1'],
];
/** WSTG 4.2: identity, authentication, authorization and sessions. */
const WSTG = [
  ...range('WSTG-IDNT-', 5, 2),
  ...range('WSTG-ATHN-', 10, 2),
  ...range('WSTG-ATHZ-', 4, 2),
  ...range('WSTG-SESS-', 9, 2),
];

function testFiles(): TestFile[] {
  return (
    readdirSync(join(repoRoot, 'tests'), { recursive: true, withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith('.test.ts'))
      .map((entry) => join(entry.parentPath, entry.name))
      .map((path) => ({
        path: relative(repoRoot, path),
        titles: testTitles(readFileSync(path, 'utf8')),
      }))
      // The tests of the checkers hold sample titles that no test carries.
      .filter(({ path }) => !/^tests\/security\/(review|threat)-docs\.test\.ts$/.test(path))
  );
}

describe('[F10.1][K3] review checker (guard against a review that only looks complete)', () => {
  const findings = [
    '## Ustalenia',
    '| ID | Waga | Status | Opis | Dowód |',
    '| --- | --- | --- | --- | --- |',
    '| U1 | średnia | naprawione | Old sessions stay | [F10.1][A-1] |',
    '| U2 | niska | otwarte | A longer window | ADR 0008 |',
  ].join('\n');
  const document = [
    '## Rules',
    '| ID | Zakres | Wynik | Dowód | Uwagi |',
    '| --- | --- | --- | --- | --- |',
    '| 6.1.1 | Limits | zaliczony | ADR 0007; [F2.1][A-1]; tests/a.test.ts; sekcja „Rules” | |',
    '| 6.1.2 | Words | niezaliczony | U2 | |',
    '| 6.1.3 | Questions | nie dotyczy | | The application has no such questions |',
    '| 6.1.4 | Copies | zaliczony | ręcznie 2026-12-30: a copied cookie gives 401 | |',
  ].join('\n');
  const tests: TestFile[] = [
    {
      path: 'tests/a.test.ts',
      titles: ['[F2.1][A-1] a session ends', '[F10.1][A-1] old ones too'],
    },
    { path: 'tests/empty.test.ts', titles: [] },
  ];
  const base: ReviewInputs = {
    document,
    expectedIds: range('6.1.', 4),
    findings,
    tests,
    adrExists: (number) => number === '0007',
  };
  const problems = (from: string, to: string): string[] => {
    expect(document).toContain(from);
    return checkReview({ ...base, document: document.replace(from, to) });
  };

  it('[F10.1][K3] accepts a complete review (positive control)', () => {
    expect(checkReview(base)).toEqual([]);
    expect(checkFindings(findings, tests)).toEqual([]);
  });

  it('[F10.1][K3] reports a missing, a repeated and an unknown row', () => {
    expect(problems('| 6.1.2 |', '| 6.9.9 |')).toEqual([
      '6.1.2: no row',
      '6.9.9: not in the scope',
    ]);
    expect(problems('| 6.1.2 |', '| 6.1.1 |')).toContain('6.1.1: more than one row');
  });

  it('[F10.1][K3] rejects an unknown result and one without evidence', () => {
    expect(problems('niezaliczony', 'częściowo')).toEqual(['6.1.2: unknown result "częściowo"']);
    expect(problems('| U2 |', '| |')).toContain('6.1.2: no evidence');
    expect(problems('The application has no such questions', 'brak')).toEqual([
      '6.1.3: "nie dotyczy" needs a reason',
    ]);
  });

  it('[F10.1][K3] rejects evidence that does not exist or says nothing', () => {
    for (const [from, to, problem] of [
      ['[F2.1][A-1]', '[F2.1][A-9]', '6.1.1: no test is tagged [F2.1][A-9]'],
      ['tests/a.test.ts', 'tests/empty.test.ts', '6.1.1: no test runs in tests/empty.test.ts'],
      ['ADR 0007', 'ADR 0099', '6.1.1: ADR 0099 does not exist'],
      ['ADR 0007', 'w kodzie', '6.1.1: unrecognised evidence "w kodzie"'],
      ['a copied cookie gives 401', 'ok', '6.1.4: says too little: "ręcznie 2026-12-30: ok"'],
      ['| U2 |', '| U7 |', '6.1.2: U7 is not in the table of findings'],
      ['| U2 |', '| ADR 0007 |', '6.1.2: "niezaliczony" must name a finding that is not fixed'],
      ['| U2 |', '| U1 |', '6.1.2: "niezaliczony" must name a finding that is not fixed'],
      [
        'ręcznie 2026-12-30: a copied cookie gives 401',
        'U2',
        '6.1.4: a finding alone does not prove "zaliczony"',
      ],
      ['ręcznie 2026-12-30', 'ręcznie 2026-19-99', '6.1.4: no such date: 2026-19-99'],
      ['sekcja „Rules”', 'sekcja „Fields”', '6.1.1: no section „Fields”'],
    ] as const) {
      expect(problems(from, to), to).toEqual([problem]);
    }
  });

  it('[F10.1][K3] rejects an open serious finding, and a fix or an acceptance without proof', () => {
    const check = (from: string, to: string): string[] => {
      expect(findings).toContain(from);
      return checkFindings(findings.replace(from, to), tests);
    };
    expect(check('niska', 'wysoka')).toEqual(['U2: open with severity wysoka']);
    expect(check('niska', 'krytyczna')).toEqual(['U2: open with severity krytyczna']);
    expect(check('niska', 'mała')).toEqual(['U2: unknown severity "mała"']);
    // An older test was never red for this finding.
    for (const other of ['ADR 0007', '[F2.1][A-1]'])
      expect(check('[F10.1][A-1]', other)).toEqual(['U1: fixed without a regression test']);
    expect(check('[F10.1][A-1]', '[F10.1][A-9]')).toEqual(['U1: no test is tagged [F10.1][A-9]']);
    expect(check('otwarte', 'zaakceptowane')).toEqual([
      'U2: accepted without the owner and a date',
    ]);
    expect(check('otwarte', 'później')).toEqual(['U2: unknown status "później"']);
    expect(check('| U2 |', '| U1 |')).toContain('U1: repeated');
  });

  it('[F10.1][K3] a serious finding cannot hide behind a misspelt identifier or in a comment', () => {
    const open = '| krytyczna | otwarte | Anybody gets in | ADR 0008 |';
    for (const id of ['**U3**', 'U-3', 'u3', 'U3a', 'ZN3', '']) {
      expect(checkFindings(`${findings}\n| ${id} ${open}`, tests), id).toEqual([
        `malformed identifier of a finding: "${id}"`,
        `${id}: open with severity krytyczna`,
      ]);
    }
    const hidden = document.replace(/^(\| 6\.1\.4 .*)$/m, '<!--\n$1\n-->');
    expect(checkReview({ ...base, document: hidden })).toEqual(['6.1.4: no row']);
  });
});

describe('[F10.1][K3] results of the reviews', () => {
  const ASVS_DOC = 'docs/bezpieczenstwo/asvs.md';
  const WSTG_DOC = 'docs/bezpieczenstwo/wstg.md';
  const adrs = readdirSync(join(repoRoot, 'docs/adr'));
  const check = (path: string, expectedIds: readonly string[]): string[] =>
    checkReview({
      document: read(path),
      expectedIds,
      findings: read(WSTG_DOC),
      tests: testFiles(),
      adrExists: (number) => adrs.some((name) => name.startsWith(`${number}-`)),
    });

  it('[F10.1][K3] every ASVS requirement in scope has a result with evidence', () => {
    expect(ASVS).toHaveLength(43);
    expect(check(ASVS_DOC, ASVS)).toEqual([]);
  });

  it('[F10.1][K3] every WSTG scenario in scope has a result with evidence', () => {
    expect(WSTG).toHaveLength(28);
    expect(check(WSTG_DOC, WSTG)).toEqual([]);
  });

  it('[F10.1][K3] the table of findings is found, with every finding of the gate', () => {
    const ids = parseFindings(read('docs/bezpieczenstwo/wstg.md')).map(({ id }) => id);
    expect(ids).toEqual(expect.arrayContaining(range('U', 11)));
  });

  it('[F10.1][K3] no critical or high finding is open, and every fix has a regression test', () => {
    expect(read(WSTG_DOC)).toMatch(/^\| U1 /m);
    expect(checkFindings(read(WSTG_DOC), testFiles())).toEqual([]);
  });
});
