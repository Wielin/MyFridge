// Parsing and consistency checks for the threat model and the threat -> requirement -> test
// matrix (PLAN F0.5, DoD item 3). Pure functions: inputs are file contents and two lookups,
// so the same checks run on the real docs and on small inline fixtures (negative cases).

/** Threat IDs: K* = SPEC §5 risks, ZM* = MVP §11 threats, ZN* = threats added later. */
export const THREAT_ID = /^(K|ZM|ZN)\d+$/;

/** Requirement references: SPEC IDs (A-1, B-7, D-3, N-3, Z-1 …), decisions (D10), ADRs. */
const REQUIREMENT = /^(?:[A-Z]-\d+|D\d+|ADR \d{4})$/;

export interface MatrixRow {
  id: string;
  requirements: string[];
  evidence: string[];
}

export interface MatrixInputs {
  /** Contents of docs/bezpieczenstwo/model-zagrozen.md. */
  model: string;
  /** Contents of docs/bezpieczenstwo/macierz.md. */
  matrix: string;
  /** IDs that must be in the model (from SPEC §5 and MVP §11). */
  expectedIds: readonly string[];
  /** True when a repository-relative path exists. */
  fileExists: (path: string) => boolean;
  /** True when the literal text occurs in some test file under tests/. */
  inTests: (text: string) => boolean;
  /** True when docs/adr/ has an ADR with this four-digit number. */
  adrExists: (number: string) => boolean;
}

const strip = (cell: string): string => cell.trim().replace(/^`|`$/g, '').trim();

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

/** Why an evidence entry is invalid, or undefined when it is fine. */
function evidenceProblem(entry: string, inputs: MatrixInputs): string | undefined {
  if (/^TODO\b/i.test(entry)) {
    return /^TODO F\d+\.\d+$/.test(entry) ? undefined : `TODO without a target phase: "${entry}"`;
  }
  const reason = /^(poza zakresem|akceptacja):\s*(.*)$/i.exec(entry);
  if (reason !== null) {
    return (reason[2] ?? '').trim().length >= 10
      ? undefined
      : `"${reason[1] ?? ''}" needs a reason of at least 10 characters`;
  }
  if (/^tests\//.test(entry)) {
    return inputs.fileExists(entry) ? undefined : `test file does not exist: ${entry}`;
  }
  if (/^(\[[^\]]+\])+$/.test(entry)) {
    return inputs.inTests(entry) ? undefined : `no test is tagged ${entry}`;
  }
  return `unrecognised evidence "${entry}" (test tag, tests/ path, TODO F<x.y>, poza zakresem: …, akceptacja: …)`;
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
    if (body.length < 20) problems.push(`${id}: empty description in the threat model`);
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
      if (!REQUIREMENT.test(req)) {
        problems.push(`${row.id}: unrecognised requirement "${req}"`);
      } else if (req.startsWith('ADR ')) {
        if (!inputs.adrExists(req.slice(4))) {
          problems.push(`${row.id}: ${req} does not exist`);
        }
      }
    }
    if (row.evidence.length === 0) problems.push(`${row.id}: no test or status`);
    for (const entry of row.evidence) {
      const problem = evidenceProblem(entry, inputs);
      if (problem !== undefined) problems.push(`${row.id}: ${problem}`);
    }
  }
  return problems;
}
