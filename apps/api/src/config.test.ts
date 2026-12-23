import { describe, expect, it } from 'vitest';
import { readConfig } from './config.js';

const env = { APP_ORIGIN: 'https://fridge.example', TRUSTED_PROXY: '192.0.2.10' };

describe('[F2.1][B-5] settings of the API', () => {
  it('[F2.1][B-5] accepts an origin and an address', () => {
    expect(readConfig(env)).toEqual({
      port: 3000,
      appOrigin: 'https://fridge.example',
      trustedProxy: '192.0.2.10',
    });
  });

  it('[F2.1][B-5] refuses an origin no browser would send, which would refuse everybody', () => {
    for (const value of [
      'fridge.example',
      'https://fridge.example/',
      'https://fridge.example/app',
      'https://Fridge.example',
      'null',
    ]) {
      expect(() => readConfig({ ...env, APP_ORIGIN: value }), value).toThrow(/APP_ORIGIN/);
    }
  });

  it('[F2.1][A-2] refuses a proxy given by name or as a network', () => {
    for (const value of ['proxy.local', '192.0.2.0/24', '192.0.2.10,192.0.2.11']) {
      expect(() => readConfig({ ...env, TRUSTED_PROXY: value }), value).toThrow(/TRUSTED_PROXY/);
    }
  });
});
