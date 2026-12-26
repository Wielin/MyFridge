// A fresh database per test file in the shared container, with the production role bootstrap
// (apps/api/src/db/roles.ts) and one connection pool per role.
import { randomBytes } from 'node:crypto';
import postgres, { type Sql, type TransactionSql } from 'postgres';
import { afterAll, beforeAll, inject } from 'vitest';
import { bootstrapRoles } from '../../../apps/api/src/db/roles.ts';

export interface TestDatabase {
  name: string;
  /** Superuser, connected to this database. */
  admin: Sql;
  /** myfridge_owner: migrations. */
  owner: Sql;
  /** myfridge_app: what the API uses. */
  app: Sql;
  /** Connection URLs per role, for tests that need their own pool (e.g. max: 1). */
  urls: { admin: string; owner: string; app: string };
  end: () => Promise<void>;
}

const connect = (url: URL): Sql => postgres(url.href, { max: 2, onnotice: () => undefined });

function urlFor(database: string, user?: string, password?: string): URL {
  const url = new URL(inject('pgAdminUrl'));
  url.pathname = `/${database}`;
  if (user !== undefined && password !== undefined) {
    url.username = user;
    url.password = password;
  }
  return url;
}

export async function createTestDatabase(): Promise<TestDatabase> {
  const name = `t_${randomBytes(6).toString('hex')}`;
  const root = connect(urlFor('postgres'));
  await root`create database ${root(name)}`;

  const passwords = {
    owner: randomBytes(18).toString('base64url'),
    app: randomBytes(18).toString('base64url'),
  };
  const admin = connect(urlFor(name));
  await bootstrapRoles(admin, name, passwords);
  const owner = connect(urlFor(name, 'myfridge_owner', passwords.owner));
  const app = connect(urlFor(name, 'myfridge_app', passwords.app));

  return {
    name,
    admin,
    owner,
    app,
    urls: {
      admin: urlFor(name).href,
      owner: urlFor(name, 'myfridge_owner', passwords.owner).href,
      app: urlFor(name, 'myfridge_app', passwords.app).href,
    },
    end: async () => {
      await Promise.all([admin.end(), owner.end(), app.end()]);
      await root`drop database ${root(name)} with (force)`;
      await root.end();
    },
  };
}

/**
 * Messages of the error a query rejects with, including its causes ('' when it succeeds).
 * Drizzle wraps the driver error ("Failed query: …") and keeps the database message in `cause`.
 */
export async function errorOf(query: PromiseLike<unknown>): Promise<string> {
  try {
    await query;
    return '';
  } catch (error) {
    const messages: string[] = [];
    for (let current: unknown = error; current !== undefined;) {
      messages.push(current instanceof Error ? current.message : JSON.stringify(current));
      current = current instanceof Error ? current.cause : undefined;
    }
    return messages.join(' <- ');
  }
}

/**
 * Runs `during` in a transaction of the superuser. Whatever it locks stays locked until it
 * returns, so requests started inside meet in a known order. `waiting` resolves once that many
 * connections to this database wait for a lock.
 */
export async function holdingLocks(
  admin: Sql,
  during: (tx: TransactionSql, waiting: (connections: number) => Promise<void>) => Promise<void>,
): Promise<void> {
  await admin.begin(async (tx) => {
    const waiting = async (connections: number): Promise<void> => {
      const deadline = Date.now() + 10_000;
      for (;;) {
        // Waiting for a row shows a transaction, not a database, hence the second condition.
        const [row] = await tx<{ n: number }[]>`
          select count(distinct pid)::int as n from pg_locks where not granted and pid in (
            select l.pid from pg_locks l join pg_database d on d.oid = l.database
            where d.datname = current_database())`;
        if (row?.n === connections) return;
        if (Date.now() > deadline) {
          throw new Error(`${String(row?.n)} connections wait, expected ${String(connections)}`);
        }
        await new Promise((resolve) => setTimeout(resolve, 10));
      }
    };
    await during(tx, waiting);
  });
}

/**
 * One database for a describe block: created in beforeAll (then `prepare` runs, e.g.
 * migrations), dropped in afterAll. The getter throws if setup failed.
 */
export function useTestDatabase(
  prepare?: (db: TestDatabase) => Promise<unknown>,
): () => TestDatabase {
  let db: TestDatabase | undefined;
  beforeAll(async () => {
    db = await createTestDatabase();
    await prepare?.(db);
  });
  afterAll(async () => {
    await db?.end();
  });
  return () => {
    if (db === undefined) throw new Error('test database was not created');
    return db;
  };
}
