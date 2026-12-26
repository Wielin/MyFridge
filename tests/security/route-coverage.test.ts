// The guard of tests/security/api/routes.test.ts must itself notice a forgotten route
// (PLAN F2.2, negative versions).
import { describe, expect, it } from 'vitest';
import type { RouteInfo } from '../../apps/api/src/route-registry.ts';
import { coverageProblems, type RouteCaseShape } from './helpers/route-coverage.ts';

const login: RouteInfo = {
  method: 'POST',
  url: '/login',
  access: { kind: 'public', reason: 'there is no session before the login' },
};
const item: RouteInfo = {
  method: 'PATCH',
  url: '/items/:itemId',
  access: { kind: 'household', role: 'member', ids: ['params.itemId', 'body.productId'] },
};
const cases: Record<string, RouteCaseShape> = {
  'POST /login': { kind: 'public' },
  'PATCH /items/:itemId': {
    kind: 'household',
    role: 'member',
    ids: { 'params.itemId': 'x', 'body.productId': 'y' },
  },
};

describe('[F2.2][B-1] route coverage guard', () => {
  it('[F2.2][B-1] accepts routes that match their cases', () => {
    expect(coverageProblems([login, item], cases)).toEqual([]);
  });

  it('[F2.2][B-1] reports an empty registry, a route without a case and a case without a route', () => {
    expect(coverageProblems([], {})).toEqual(['the registry is empty']);
    expect(coverageProblems([login, item], { 'POST /login': { kind: 'public' } })).toEqual([
      'PATCH /items/:itemId: no authorization case',
    ]);
    expect(coverageProblems([login], cases)).toEqual([
      'PATCH /items/:itemId: a case without a route',
    ]);
    expect(coverageProblems([login, login, item], cases)).toEqual(['POST /login: listed twice']);
  });

  it('[F2.2][B-1] reports a route that does not say who may call it, or gives no reason', () => {
    expect(coverageProblems([{ ...login, access: undefined }, item], cases)).toEqual([
      'POST /login: does not say who may call it',
    ]);
    const silent: RouteInfo = { ...login, access: { kind: 'public', reason: ' ' } };
    expect(coverageProblems([silent, item], cases)).toEqual(['POST /login: no reason for public']);
  });

  it('[F2.3][A-4] reports a route whose step-up or access before the code differs from its case', () => {
    for (const flag of ['stepUp', 'pendingTotp'] as const) {
      const access = { kind: 'public' as const, reason: 'as in the route above', [flag]: true };
      const flagged: RouteInfo = { ...login, access };
      const expected = { ...cases, 'POST /login': { kind: 'public', [flag]: true } as const };
      const problem = [`POST /login: the case and the registry differ in ${flag}`];
      expect(coverageProblems([flagged, item], expected), flag).toEqual([]);
      // Marked in the registry only: nobody tests it. In the case only: nothing enforces it.
      expect(coverageProblems([flagged, item], cases), flag).toEqual(problem);
      expect(coverageProblems([login, item], expected), flag).toEqual(problem);
    }
  });

  it('[F2.2][B-1] reports a kind, a role or identifiers that differ', () => {
    const problems = (access: RouteInfo['access']): string[] =>
      coverageProblems([login, { ...item, access }], cases);
    const reason = 'needs no household at all';
    expect(problems({ kind: 'account', reason })).toEqual([
      'PATCH /items/:itemId: account in the registry, household in the case',
      'PATCH /items/:itemId: takes an id but is not a household route',
    ]);
    const ids = ['params.itemId', 'body.productId'];
    expect(problems({ kind: 'household', role: 'admin', ids })).toEqual([
      'PATCH /items/:itemId: the case expects another role',
    ]);
    expect(problems({ kind: 'household', role: 'member', ids: [...ids, 'body.shopId'] })).toEqual([
      'PATCH /items/:itemId: the case does not cover exactly its ids',
    ]);
    expect(problems({ kind: 'household', role: 'member', ids: ['body.productId'] })).toEqual([
      'PATCH /items/:itemId: params.itemId missing in ids',
      'PATCH /items/:itemId: the case does not cover exactly its ids',
    ]);
  });
});
