// Parsing and consistency checks for the threat model and the threat -> requirement -> test
// matrix (PLAN F0.5, DoD item 3). Pure functions: inputs are file contents and lookups, so the
// same checks run on the real docs and on small inline fixtures (negative cases).

/** Threat IDs: K* = SPEC §5 risks, ZM* = MVP §11 threats, ZN* = threats added later. */
export const THREAT_ID = /^(K|ZM|ZN)\d+$/;

export interface MatrixRow {
  id: string;
  requirements: string[];
  evidence: string[];
}

export interface TestFile {
  /** Repository-relative path, e.g. tests/infra/compose-config.test.ts. */
  path: string;
  /** Titles of the `it` / `test` / `describe` calls that run (see testTitles). */
  titles: string[];
}

export interface MatrixInputs {
  /** Contents of docs/bezpieczenstwo/model-zagrozen.md. */
  model: string;
  /** Contents of docs/bezpieczenstwo/macierz.md. */
  matrix: string;
  /** IDs that must be in the model (from SPEC §5 and MVP §11). */
  expectedIds: readonly string[];
  /** Test files under tests/ that can serve as evidence. */
  tests: readonly TestFile[];
  /** True when docs/adr/ has an ADR with this four-digit number. */
  adrExists: (number: string) => boolean;
  /** Phase IDs of PLAN (F1.2 …), the only valid targets of TODO. */
  knownPhases: ReadonlySet<string>;
  /** Requirement and decision IDs of SPEC (A-1, B-7, D10 …). */
  knownRequirements: ReadonlySet<string>;
}

const strip = (cell: string): string => cell.trim().replace(/^`|`$/g, '').trim();

/**
 * Titles of the test calls that would run: `it(`, `test(`, `describe(` with a string literal
 * as the first argument. Comments are removed first, and `it.skip(` / `it.todo(` / `xit(`
 * do not match, so a tag left in a comment or on a disabled test is not evidence.
 */
export function testTitles(source: string): string[] {
  const code = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/^\s*\/\/.*$/gm, '');
  return [
    ...code.matchAll(/(?<![.\w])(?:it|test|describe)\(\s*(['"`])((?:\\.|(?!\1)[^\\])*)\1/g),
  ].map((m) => m[2] ?? '');
}

/** Threat IDs defined in the model: headings like `### K6: Token API DNS`. */
export function modelThreatIds(model: string): string[] {
  return [...model.matchAll(/^#{2,4}\s+((?:K|ZM|ZN)\d+)\b/gm)].map((m) => m[1] ?? '');
}

/** Threat sections of the model with their body text (up to the next heading). */
export function modelSections(model: string): Map<string, string> {
  const sections = new Map<string, string>();
  const parts = model.split(/^(?=#{1,4}\s)/m);
  for (const part of parts) {
    const id = /^#{2,4}\s+((?:K|ZM|ZN)\d+)\b/.exec(part)?.[1];
    if (id === undefined) continue;
    sections.set(id, part.split('\n').slice(1).join('\n').trim());
  }
  return sections;
}

/** Matrix rows: `| K6 … | B-9; ADR 0004 | [F0.4][K6]; TODO F2.1 |`. */
export function parseMatrix(matrix: string): MatrixRow[] {
  const rows: MatrixRow[] = [];
  for (const line of matrix.split('\n')) {
    const cells = line
      .trim()
      .replace(/^\||\|$/g, '')
      .split('|');
    if (!line.trim().startsWith('|') || cells.length < 3) continue;
    const id = /^\s*\**((?:K|ZM|ZN)\d+)\b/.exec(cells[0] ?? '')?.[1];
    if (id === undefined) continue;
    const list = (cell: string | undefined): string[] =>
      (cell ?? '')
        .split(';')
        .map(strip)
        .filter((entry) => entry !== '');
    rows.push({ id, requirements: list(cells[1]), evidence: list(cells[2]) });
  }
  return rows;
}

const escape = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

/** True when a title names the threat or one of its requirements as a whole token. */
function titleIsRelevant(title: string, row: MatrixRow): boolean {
  return [row.id, ...row.requirements].some((id) =>
    new RegExp(`(?<![\\w-])${escape(id)}(?![\\w-])`).test(title),
  );
}

/** Why an evidence entry is invalid, or undefined when it is fine. */
function evidenceProblem(entry: string, row: MatrixRow, inputs: MatrixInputs): string | undefined {
  if (/^TODO\b/i.test(entry)) {
    const phase = /^TODO (F\d+\.\d+)$/.exec(entry)?.[1];
    if (phase === undefined) return `TODO without a target phase: "${entry}"`;
    return inputs.knownPhases.has(phase) ? undefined : `TODO names an unknown phase: ${phase}`;
  }
  const reason = /^(poza zakresem|akceptacja):\s*(.*)$/i.exec(entry);
  if (reason !== null) {
    return (reason[2] ?? '').trim().length >= 10
      ? undefined
      : `"${reason[1] ?? ''}" needs a reason of at least 10 characters`;
  }
  if (/^tests\//.test(entry)) {
    const file = inputs.tests.find((test) => test.path === entry);
    if (file === undefined) return `not a test file: ${entry}`;
    if (file.titles.length === 0) return `no test runs in ${entry}`;
    return file.titles.some((title) => titleIsRelevant(title, row))
      ? undefined
      : `no test in ${entry} names ${row.id} or its requirements`;
  }
  if (/^(\[[^\]]+\])+$/.test(entry)) {
    const parts = [...entry.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1] ?? '');
    if (!parts.some((part) => part === row.id || row.requirements.includes(part))) {
      return `tag ${entry} names neither ${row.id} nor its requirements`;
    }
    const tagged = inputs.tests.some((test) => test.titles.some((title) => title.includes(entry)));
    return tagged ? undefined : `no test is tagged ${entry}`;
  }
  return `unrecognised evidence "${entry}" (test tag, tests/ path, TODO F<x.y>, poza zakresem: …, akceptacja: …)`;
}

/** Why a threat description is too thin, or undefined when it is fine. */
function descriptionProblem(body: string): string | undefined {
  const words = body.split(/\s+/).filter((word) => /\p{L}/u.test(word)).length;
  if (words < 15) return 'description shorter than 15 words';
  if (!/Wpływ:/.test(body)) return 'description has no "Wpływ:"';
  if (!/Zabezpieczenia\b/.test(body)) return 'description has no "Zabezpieczenia"';
  return undefined;
}

/** Every problem found; an empty list means the model and the matrix agree. */
export function checkThreatDocs(inputs: MatrixInputs): string[] {
  const problems: string[] = [];
  const modelIds = modelThreatIds(inputs.model);
  const sections = modelSections(inputs.model);
  const rows = parseMatrix(inputs.matrix);
  const rowIds = rows.map((row) => row.id);

  for (const id of inputs.expectedIds) {
    if (!modelIds.includes(id)) problems.push(`${id}: missing in the threat model`);
  }
  for (const [id, body] of sections) {
    const problem = descriptionProblem(body);
    if (problem !== undefined) problems.push(`${id}: ${problem}`);
  }
  for (const id of new Set(modelIds)) {
    if (modelIds.filter((other) => other === id).length > 1) {
      problems.push(`${id}: defined more than once in the threat model`);
    }
    if (!rowIds.includes(id)) problems.push(`${id}: no row in the matrix`);
  }
  for (const id of new Set(rowIds)) {
    if (rowIds.filter((other) => other === id).length > 1) {
      problems.push(`${id}: more than one row in the matrix`);
    }
    if (!modelIds.includes(id)) problems.push(`${id}: in the matrix but not in the threat model`);
  }
  for (const row of rows) {
    if (row.requirements.length === 0) problems.push(`${row.id}: no requirement`);
    for (const req of row.requirements) {
      const adr = /^ADR (\d{4})$/.exec(req)?.[1];
      if (adr !== undefined) {
        if (!inputs.adrExists(adr)) problems.push(`${row.id}: ${req} does not exist`);
      } else if (!inputs.knownRequirements.has(req)) {
        problems.push(`${row.id}: unknown requirement "${req}"`);
      }
    }
    if (row.evidence.length === 0) problems.push(`${row.id}: no test or status`);
    for (const entry of row.evidence) {
      const problem = evidenceProblem(entry, row, inputs);
      if (problem !== undefined) problems.push(`${row.id}: ${problem}`);
    }
  }
  return problems;
}
