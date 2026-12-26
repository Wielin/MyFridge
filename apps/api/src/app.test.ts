import { afterAll, describe, expect, it } from 'vitest';
import { BODY_LIMIT_BYTES, buildApp } from './app.js';
import type { Database } from './db/context.js';

const APP_ORIGIN = 'https://fridge.example';
const options = {
  // Nothing here reaches the database: any use of it would throw. The routes that do are
  // tested on a real one in tests/integration/api and tests/security/api.
  database: {} as Database,
  appOrigin: APP_ORIGIN,
  trustedProxy: '192.0.2.10',
  totpKey: Buffer.alloc(32, 1),
};
const app = buildApp(options);
afterAll(() => app.close());

describe('API skeleton', () => {
  it('GET /health returns 200 and status ok', async () => {
    const res = await app.inject({ method: 'GET', url: '/health' });
    expect(res.statusCode).toBe(200);
    expect(res.json()).toEqual({ status: 'ok' });
  });

  it('unknown route returns 404', async () => {
    const res = await app.inject({ method: 'GET', url: '/nope' });
    expect(res.statusCode).toBe(404);
  });

  it('rejects a body above the limit with 413 (B-10)', async () => {
    const limited = buildApp(options);
    const access = { kind: 'public', reason: 'a probe of this test' } as const;
    limited.post('/body-limit-probe', { config: { access } }, () => ({ ok: true }));
    const res = await limited.inject({
      method: 'POST',
      url: '/body-limit-probe',
      headers: { 'content-type': 'application/json', origin: APP_ORIGIN },
      payload: JSON.stringify({ x: 'a'.repeat(BODY_LIMIT_BYTES) }),
    });
    await limited.close();
    expect(res.statusCode).toBe(413);
  });
});
