// Settings of the API from the environment (infra/compose.yaml, .env.example). No defaults for
// what security depends on: a guess would switch off the Origin check or the limit per address.
import { isIP } from 'node:net';

export interface Config {
  port: number;
  appOrigin: string;
  trustedProxy: string;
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
  return { port: Number(env.PORT ?? 3000), appOrigin, trustedProxy };
}
