// Guards the CI pipeline and Renovate policy from PLAN F0.2 (SPEC B-7).
// If someone weakens .github/workflows/ci.yml or renovate.json, these tests fail.
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { parse } from 'yaml';
import { describe, expect, it } from 'vitest';

const repoFile = (path: string): string =>
  readFileSync(fileURLToPath(new URL(`../../${path}`, import.meta.url)), 'utf8');

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  with?: Record<string, unknown>;
  env?: Record<string, unknown>;
  'continue-on-error'?: unknown;
}

interface Job {
  name?: string;
  permissions?: unknown;
  'continue-on-error'?: unknown;
  steps: Step[];
}

interface Workflow {
  on: Record<string, unknown>;
  permissions: unknown;
  jobs: Record<string, Job>;
}

interface PackageRule {
  groupName?: string;
  matchManagers?: string[];
  pinDigests?: boolean;
  automerge?: boolean;
}

interface RenovateConfig {
  extends: string[];
  minimumReleaseAge: string;
  rangeStrategy: string;
  lockFileMaintenance?: { enabled?: boolean; automerge?: boolean };
  packageRules: PackageRule[];
  automerge?: boolean;
}

const workflowText = repoFile('.github/workflows/ci.yml');
const workflow = parse(workflowText) as Workflow;
const renovate = JSON.parse(repoFile('renovate.json')) as RenovateConfig;
const pnpmWorkspace = parse(repoFile('pnpm-workspace.yaml')) as { minimumReleaseAge: number };

const jobs = Object.values(workflow.jobs);
const steps = jobs.flatMap((job) => job.steps);

const ciJob = jobs.find((job) => job.name === 'CI');

/** Index of the first step matching the predicate; -1 when absent. */
function stepIndex(predicate: (step: Step) => boolean): number {
  return (ciJob?.steps ?? []).findIndex(predicate);
}

const runs = (command: string) => (step: Step) => step.run?.includes(command) === true;
const usesAction = (action: string) => (step: Step) => step.uses?.startsWith(`${action}@`) === true;
const osvScanner = (step: Step) =>
  step.uses?.startsWith('docker://ghcr.io/google/osv-scanner:') === true;

describe('[F0.2][B-7] CI workflow (.github/workflows/ci.yml)', () => {
  it('runs on pull requests and on pushes to main', () => {
    expect(workflow.on).toHaveProperty('pull_request');
    expect(workflow.on).toMatchObject({ push: { branches: ['main'] } });
  });

  it('has a job named CI (the required status check in the main ruleset)', () => {
    expect(ciJob).toBeDefined();
  });

  it('grants the token read-only repository access and nothing more', () => {
    expect(workflow.permissions).toEqual({ contents: 'read' });
    for (const job of jobs) {
      expect(JSON.stringify(job.permissions ?? {})).not.toContain('write');
    }
  });

  it('pins every action to a full commit SHA and every image to a digest', () => {
    const actions = steps.flatMap((step) => (step.uses === undefined ? [] : [step.uses]));
    expect(actions.length).toBeGreaterThan(0);
    for (const action of actions) {
      expect(action).toMatch(
        /^(?:[\w.-]+\/[\w./-]+@[0-9a-f]{40}|docker:\/\/[\w./-]+:[\w.-]+@sha256:[0-9a-f]{64})$/,
      );
    }
  });

  it('keeps secrets and the token away from the build', () => {
    expect(workflowText).not.toMatch(/secrets\./);
    expect(workflowText).not.toMatch(/github\.token/);
    const checkout = steps.find(usesAction('actions/checkout'));
    expect(checkout?.with?.['persist-credentials']).toBe(false);
  });

  it('installs from the lockfile without extra environment', () => {
    const install = ciJob?.steps[stepIndex(runs('pnpm install'))];
    expect(install?.run?.trim()).toBe('pnpm install --frozen-lockfile');
    expect(install?.env).toBeUndefined();
  });

  it('runs every gate in the order from PLAN F0.2 and F0.3', () => {
    const order = [
      stepIndex(runs('pnpm install --frozen-lockfile')),
      stepIndex(runs('pnpm lint')),
      stepIndex(runs('pnpm typecheck')),
      stepIndex((step) => step.run?.trim() === 'pnpm test'),
      stepIndex(runs('pnpm test:infra')),
      stepIndex(osvScanner),
      stepIndex(runs('npm audit signatures')),
      stepIndex(runs('pnpm sbom --sbom-format cyclonedx')),
      stepIndex(usesAction('actions/upload-artifact')),
    ];
    expect(order).not.toContain(-1);
    expect(order).toEqual([...order].sort((a, b) => a - b));
  });

  it('[F1.1][B-2] runs the integration tests on a real PostgreSQL after the unit tests', () => {
    const unit = stepIndex((step) => step.run?.trim() === 'pnpm test');
    const integration = stepIndex((step) => step.run?.trim() === 'pnpm test:integration');
    expect(integration).toBeGreaterThan(unit);
    expect(integration).toBeLessThan(stepIndex(osvScanner));
  });

  it('[F2.6][B-4] runs the browser tests on the images, after the checks of the stack', () => {
    const e2e = stepIndex((step) => step.run?.trim() === 'pnpm test:e2e');
    expect(e2e).toBeGreaterThan(stepIndex(runs('pnpm test:infra')));
    expect(e2e).toBeLessThan(stepIndex(osvScanner));
  });

  it('scans the pnpm lockfile with OSV-Scanner', () => {
    const osv = ciJob?.steps[stepIndex(osvScanner)];
    expect(osv?.with?.args).toBe('scan source --lockfile=pnpm-lock.yaml');
  });

  it('never lets a failing step pass', () => {
    for (const job of jobs) {
      expect(job['continue-on-error']).toBeUndefined();
    }
    for (const step of steps) {
      expect(step['continue-on-error']).toBeUndefined();
      expect(step.run ?? '').not.toMatch(/\|\|\s*(true|:|exit 0)/);
    }
  });

  it('fails when the SBOM was not produced', () => {
    const upload = ciJob?.steps[stepIndex(usesAction('actions/upload-artifact'))];
    expect(upload?.with?.['if-no-files-found']).toBe('error');
  });
});

describe('[F0.2][B-7] Renovate policy (renovate.json)', () => {
  it('waits at least as long as pnpm minimumReleaseAge (7 days)', () => {
    const minutes = pnpmWorkspace.minimumReleaseAge;
    expect(minutes).toBeGreaterThanOrEqual(7 * 24 * 60);
    expect(renovate.minimumReleaseAge).toBe(`${String(minutes / (24 * 60))} days`);
  });

  it('pins exact versions and action digests', () => {
    expect(renovate.rangeStrategy).toBe('pin');
    expect(renovate.extends).toContain('helpers:pinGitHubActionDigests');
  });

  it('keeps container base images pinned by digest (F0.3)', () => {
    const images = renovate.packageRules.find(
      (rule) =>
        rule.matchManagers?.includes('dockerfile') === true &&
        rule.matchManagers.includes('docker-compose'),
    );
    expect(images?.pinDigests).toBe(true);
  });

  it('groups updates and refreshes the lockfile', () => {
    expect(renovate.packageRules.some((rule) => rule.groupName !== undefined)).toBe(true);
    expect(renovate.lockFileMaintenance?.enabled).toBe(true);
  });

  it('never merges on its own', () => {
    expect(renovate.automerge).not.toBe(true);
    expect(renovate.lockFileMaintenance?.automerge).not.toBe(true);
    for (const rule of renovate.packageRules) {
      expect(rule.automerge).not.toBe(true);
    }
  });
});
