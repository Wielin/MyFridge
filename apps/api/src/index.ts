// Process entry point: connects to the database as myfridge_app (PLAN F2.1), then listens on all
// interfaces inside the container network.
import { buildApp } from './app.ts';
import { openDatabase } from './db/connection.ts';

const port = Number(process.env.PORT ?? 3000);
const app = buildApp({ logger: true });
const db = await openDatabase().catch((error: unknown) => {
  // The message only: driver errors carry connection details.
  app.log.fatal(`database: ${error instanceof Error ? error.message : 'unknown error'}`);
  process.exit(1);
});

async function shutdown(signal: string): Promise<void> {
  app.log.info({ signal }, 'shutting down');
  await app.close();
  await db.close();
  process.exit(0);
}

for (const signal of ['SIGTERM', 'SIGINT'] as const) {
  process.once(signal, (sig) => {
    void shutdown(sig);
  });
}

await app.listen({ host: '0.0.0.0', port });
