import { randomBytes } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { readConfig } from './config.js';

const totpKey = randomBytes(32);
const env = {
  APP_ORIGIN: 'https://fridge.example',
  TRUSTED_PROXY: '192.0.2.10',
  TOTP_ENCRYPTION_KEY: totpKey.toString('base64'),
};

describe('[F2.1][B-5] settings of the API', () => {
  it('[F2.1][B-5] accepts an origin and an address', () => {
    expect(readConfig(env)).toEqual({
      port: 3000,
      appOrigin: 'https://fridge.example',
      trustedProxy: '192.0.2.10',
      totpKey,
    });
  });

  it('[F2.3][B-9] refuses a TOTP key that is missing or not 32 bytes in base64, without showing it', () => {
    const { TOTP_ENCRYPTION_KEY: valid, ...without } = env;
    expect(() => readConfig(without)).toThrow('TOTP_ENCRYPTION_KEY is not set');
    for (const value of [
      randomBytes(16).toString('base64'),
      randomBytes(31).toString('base64'),
      randomBytes(33).toString('base64'),
      // Decoders skip characters they do not know, so a damaged key would become another key.
      `${valid.slice(0, 10)}!${valid.slice(10)}`,
      `${valid} ${valid}`,
      'correct horse battery staple, 32',
    ]) {
      let message = '';
      try {
        readConfig({ ...env, TOTP_ENCRYPTION_KEY: value });
      } catch (error) {
        message = String(error);
      }
      expect(message, `${String(value.length)} characters`).toMatch(/TOTP_ENCRYPTION_KEY/);
      expect(message.includes(value), 'the key in the message').toBe(false);
    }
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
