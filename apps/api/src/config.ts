// Settings of the API from the environment (infra/compose.yaml, .env.example). No defaults for
// what security depends on: a guess would switch off the Origin check or the limit per address.
import { isIP } from 'node:net';

export interface Config {
  port: number;
  appOrigin: string;
  trustedProxy: string;
  /** AES-256 key of the TOTP secrets (A-3, B-9). */
  totpKey: Buffer;
}

export function readConfig(env: NodeJS.ProcessEnv): Config {
  const required = (name: string): string => {
    const value = env[name];
    if (value === undefined || value === '') throw new Error(`${name} is not set`);
    return value;
  };
  const appOrigin = required('APP_ORIGIN');
  if (!URL.canParse(appOrigin) || new URL(appOrigin).origin !== appOrigin) {
    throw new Error('APP_ORIGIN must be an origin like https://fridge.example, without a path');
  }
  const trustedProxy = required('TRUSTED_PROXY');
  if (isIP(trustedProxy) === 0) throw new Error('TRUSTED_PROXY must be an IP address');
  // Encoded again and compared: the decoder skips what it does not know, so a damaged key would
  // silently become another one.
  const encodedKey = required('TOTP_ENCRYPTION_KEY');
  const totpKey = Buffer.from(encodedKey, 'base64');
  if (totpKey.length !== 32 || totpKey.toString('base64') !== encodedKey) {
    throw new Error('TOTP_ENCRYPTION_KEY must be 32 bytes in base64 (openssl rand -base64 32)');
  }
  return { port: Number(env.PORT ?? 3000), appOrigin, trustedProxy, totpKey };
}
