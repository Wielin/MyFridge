// Compares the routes of the API with the authorization cases of tests/security/api/routes.test.ts
// (PLAN F2.2): a route nobody thought about must fail the tests.
import type { RouteInfo } from '../../../apps/api/src/route-registry.ts';

export interface RouteCaseShape {
  kind: 'public' | 'account' | 'household';
  role?: 'admin' | 'member';
  /** Identifiers of a foreign resource, by the names used in `RouteAccess.ids`. */
  ids?: Record<string, unknown>;
}

export const routeKey = (route: { method: string; url: string }): string =>
  `${route.method} ${route.url}`;

export function coverageProblems(
  routes: RouteInfo[],
  cases: Record<string, RouteCaseShape>,
): string[] {
  const problems: string[] = [];
  const keys = routes.map(routeKey);
  if (keys.length === 0) problems.push('the registry is empty');
  for (const key of new Set(keys.filter((key, i) => keys.indexOf(key) !== i))) {
    problems.push(`${key}: listed twice`);
  }
  for (const key of Object.keys(cases)) {
    if (!keys.includes(key)) problems.push(`${key}: a case without a route`);
  }
  for (const route of routes) {
    const key = routeKey(route);
    const { access } = route;
    const testCase = cases[key];
    if (access === undefined) {
      problems.push(`${key}: does not say who may call it`);
      continue;
    }
    if (testCase === undefined) {
      problems.push(`${key}: no authorization case`);
      continue;
    }
    if (testCase.kind !== access.kind) {
      problems.push(`${key}: ${access.kind} in the registry, ${testCase.kind} in the case`);
    }
    const params = [...route.url.matchAll(/:(\w+)/g)].map((match) => `params.${match[1] ?? ''}`);
    if (access.kind === 'household') {
      if (testCase.role !== access.role) problems.push(`${key}: the case expects another role`);
      for (const id of params) {
        if (!access.ids.includes(id)) problems.push(`${key}: ${id} missing in ids`);
      }
      const covered = Object.keys(testCase.ids ?? {}).sort();
      if (covered.join() !== [...access.ids].sort().join()) {
        problems.push(`${key}: the case does not cover exactly its ids`);
      }
    } else {
      if (access.reason.trim().length < 10) problems.push(`${key}: no reason for ${access.kind}`);
      if (params.length > 0) problems.push(`${key}: takes an id but is not a household route`);
    }
  }
  return problems;
}
