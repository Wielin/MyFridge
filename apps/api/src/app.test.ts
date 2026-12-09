import { afterAll, describe, expect, it } from 'vitest';
import { BODY_LIMIT_BYTES, buildApp } from './app.js';

const app = buildApp();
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
    const limited = buildApp();
    limited.post('/body-limit-probe', () => ({ ok: true }));
    const res = await limited.inject({
      method: 'POST',
      url: '/body-limit-probe',
      headers: { 'content-type': 'application/json' },
      payload: JSON.stringify({ x: 'a'.repeat(BODY_LIMIT_BYTES) }),
    });
    await limited.close();
    expect(res.statusCode).toBe(413);
  });
});
