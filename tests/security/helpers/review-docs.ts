// Checks for the results of the security reviews (PLAN F10.1, security gate 1): asvs.md and
// wstg.md. Pure functions, so the same checks run on the real documents and on small fixtures.
// They see whether evidence exists; whether it proves the requirement is for the reviewer to say.
import type { TestFile } from './threat-docs.ts';

export interface ReviewInputs {
  /** Contents of asvs.md or wstg.md. */
  document: string;
  /** Requirements or scenarios that must have a row, and the only ones that may. */
  expectedIds: readonly string[];
  /** The document with the table of findings (wstg.md). */
  findings: string;
  tests: readonly TestFile[];
  adrExists: (number: string) => boolean;
}

interface Finding {
  id: string;
  severity: string;
  status: string;
  evidence: string[];
}

/** A fix counts only with a test written for it (PLAN F10.1). */
const REGRESSION_TAG = /^\[F10\.1\](\[[^\]]+\])+$/;
const RESULTS = ['zaliczony', 'niezaliczony', 'nie dotyczy'];
const SEVERITIES = ['krytyczna', 'wysoka', 'średnia', 'niska'];
const MIN_REASON = 20;

const rowsOf = (document: string, id: RegExp): string[][] =>
  document
    .replace(/<!--[\s\S]*?-->/g, '')
    .split('\n')
    .filter((line) => line.trim().startsWith('|'))
    .map((line) =>
      line
        .trim()
        .replace(/^\||\|$/g, '')
        .split('|')
        .map((cell) => cell.trim()),
    )
    .filter(([first = '']) => id.test(first));

const listOf = (cell = ''): string[] =>
  cell
    .split(';')
    .map((entry) => entry.trim())
    .filter((entry) => entry !== '');

/**
 * Rows `| U1 | średnia | naprawione | what | evidence |` of the section „Ustalenia”: every row of
 * the table, so that one with a misspelt identifier is noticed and not left out.
 */
export function parseFindings(document: string): Finding[] {
  const section = document.split(/^(?=## )/m).find((part) => part.startsWith('## Ustalenia')) ?? '';
  return rowsOf(section, /^(?!ID$|:?-+:?$)/).map(
    ([id = '', severity = '', status = '', , evidence]) => ({
      id,
      severity,
      status,
      evidence: listOf(evidence),
    }),
  );
}

const isTag = (entry: string): boolean => /^(\[[^\]]+\])+$/.test(entry);
const isTagged = (entry: string, tests: readonly TestFile[]): boolean =>
  tests.some((test) => test.titles.some((title) => title.includes(entry)));

/** Why an evidence entry is invalid, or undefined when it is fine. */
function evidenceProblem(entry: string, inputs: ReviewInputs): string | undefined {
  if (isTag(entry)) return isTagged(entry, inputs.tests) ? undefined : `no test is tagged ${entry}`;
  if (entry.startsWith('tests/')) {
    const runs = inputs.tests.some(({ path, titles }) => path === entry && titles.length > 0);
    return runs ? undefined : `no test runs in ${entry}`;
  }
  const adr = /^ADR (\d{4})$/.exec(entry)?.[1];
  if (adr !== undefined) return inputs.adrExists(adr) ? undefined : `${entry} does not exist`;
  const heading = /^sekcja „(.+)”$/.exec(entry)?.[1];
  if (heading !== undefined) {
    const exists = inputs.document.split('\n').includes(`## ${heading}`);
    return exists ? undefined : `no section „${heading}”`;
  }
  if (/^U\d+$/.test(entry)) {
    const known = parseFindings(inputs.findings).some(({ id }) => id === entry);
    return known ? undefined : `${entry} is not in the table of findings`;
  }
  const [, date = '', manual] = /^ręcznie (\d{4}-\d{2}-\d{2}): (.*)$/.exec(entry) ?? [];
  if (manual !== undefined) {
    if (Number.isNaN(Date.parse(date))) return `no such date: ${date}`;
    return manual.length >= MIN_REASON ? undefined : `says too little: "${entry}"`;
  }
  return `unrecognised evidence "${entry}"`;
}

/** Rows `| ID | what | result | evidence | notes |`; an empty list means the review is complete. */
export function checkReview(inputs: ReviewInputs): string[] {
  const problems: string[] = [];
  const rows = rowsOf(inputs.document, /^(\d+\.\d+\.\d+|WSTG-[A-Z]+-\d+)$/);
  const ids = rows.map(([id = '']) => id);
  for (const id of inputs.expectedIds) if (!ids.includes(id)) problems.push(`${id}: no row`);
  for (const id of new Set(ids)) {
    if (!inputs.expectedIds.includes(id)) problems.push(`${id}: not in the scope`);
    if (ids.filter((other) => other === id).length > 1) problems.push(`${id}: more than one row`);
  }
  for (const [id = '', , result = '', evidenceCell, notes = ''] of rows) {
    if (!RESULTS.includes(result)) problems.push(`${id}: unknown result "${result}"`);
    if (result === 'nie dotyczy') {
      if (notes.length < MIN_REASON) problems.push(`${id}: "nie dotyczy" needs a reason`);
      continue;
    }
    const evidence = listOf(evidenceCell);
    if (evidence.length === 0) problems.push(`${id}: no evidence`);
    for (const entry of evidence) {
      const problem = evidenceProblem(entry, inputs);
      if (problem !== undefined) problems.push(`${id}: ${problem}`);
    }
    const named = evidence.filter((entry) => /^U\d+$/.test(entry));
    if (result === 'zaliczony' && evidence.length > 0 && named.length === evidence.length) {
      problems.push(`${id}: a finding alone does not prove "zaliczony"`);
    }
    // One that is fixed no longer explains a failure.
    const isFixed = (u: string): boolean =>
      parseFindings(inputs.findings).some((f) => f.id === u && f.status === 'naprawione');
    if (result === 'niezaliczony' && !named.some((u) => !isFixed(u))) {
      problems.push(`${id}: "niezaliczony" must name a finding that is not fixed`);
    }
  }
  return problems;
}

/** The rules of the gate: nothing critical or high is open, every fix has a regression test. */
export function checkFindings(document: string, tests: readonly TestFile[]): string[] {
  const problems: string[] = [];
  const findings = parseFindings(document);
  for (const { id, severity, status, evidence } of findings) {
    if (!/^U\d+$/.test(id)) problems.push(`malformed identifier of a finding: "${id}"`);
    if (findings.filter((other) => other.id === id).length > 1) problems.push(`${id}: repeated`);
    if (!SEVERITIES.includes(severity)) problems.push(`${id}: unknown severity "${severity}"`);
    if (status === 'naprawione') {
      const tags = evidence.filter((entry) => REGRESSION_TAG.test(entry));
      if (tags.length === 0) problems.push(`${id}: fixed without a regression test`);
      for (const tag of tags) {
        if (!isTagged(tag, tests)) problems.push(`${id}: no test is tagged ${tag}`);
      }
    } else if (status === 'zaakceptowane') {
      if (!evidence.some((entry) => /^właściciel \d{4}-\d{2}-\d{2}$/.test(entry))) {
        problems.push(`${id}: accepted without the owner and a date`);
      }
    } else if (status !== 'otwarte') problems.push(`${id}: unknown status "${status}"`);
    else if (severity === 'krytyczna' || severity === 'wysoka') {
      problems.push(`${id}: open with severity ${severity}`);
    }
  }
  return problems;
}
