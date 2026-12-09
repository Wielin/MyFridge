// Process entry point: listens on all interfaces inside the container network.
import { buildApp } from './app.js';

const port = Number(process.env.PORT ?? 3000);
const app = buildApp({ logger: true });

async function shutdown(signal: string): Promise<void> {
  app.log.info({ signal }, 'shutting down');
  await app.close();
  process.exit(0);
}

for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.once(signal, (sig) => {
    void shutdown(sig);
  });
}

await app.listen({ host: '0.0.0.0', port });
