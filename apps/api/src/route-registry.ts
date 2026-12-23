// Registry of the API routes and who may call them (SPEC B-1, PLAN F2.2). Every route states it in
// its `config.access`; app.ts enforces the session from it and refuses a route without it.
// tests/security/api compares the registry with the IDOR cases.
import type { FastifyInstance } from 'fastify';

export type RouteAccess =
  /** No session needed. */
  | { kind: 'public'; reason: string }
  /** Any signed-in account, also without a household; touches no household resource by id. */
  | { kind: 'account'; reason: string }
  /**
   * Only members of the household; `role: 'admin'` narrows it further. `ids` names every
   * identifier the client sends, e.g. `params.householdId` or `body.productId`.
   */
  | { kind: 'household'; role: 'admin' | 'member'; ids: readonly string[] };

declare module 'fastify' {
  interface FastifyContextConfig {
    access?: RouteAccess;
  }
}

export interface RouteInfo {
  method: string;
  /** The route pattern, e.g. `/households/:householdId`. */
  url: string;
  /** Undefined: the route was added without saying who may call it. */
  access: RouteAccess | undefined;
}

const registries = new WeakMap<FastifyInstance, RouteInfo[]>();

/** Starts recording; must run before the first route is added. */
export function recordRoutes(app: FastifyInstance): void {
  const routes: RouteInfo[] = [];
  registries.set(app, routes);
  app.addHook('onRoute', ({ method, url, config }) => {
    for (const one of Array.isArray(method) ? method : [method]) {
      routes.push({ method: one, url, access: config?.access });
    }
  });
}

/** Every route of the router, marked or not. */
export function listRoutes(app: FastifyInstance): RouteInfo[] {
  const routes = registries.get(app);
  if (routes === undefined) throw new Error('the routes of this application are not recorded');
  return [...routes];
}
