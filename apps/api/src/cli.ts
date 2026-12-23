// Administration commands for the server owner (PLAN F2.1), run from the API image as
// myfridge_app: docker compose run --rm api dist/cli.js founder-code
// stdout carries only the result, everything else goes to stderr.
import { openDatabase } from './db/connection.ts';
import { createFounderCode } from './founder-code.ts';

const USAGE = `usage: cli <command>

  founder-code   create a one-time code (24 h) for the founder of a household`;

async function founderCode(): Promise<void> {
  const { database, close } = await openDatabase();
  try {
    const code = await createFounderCode(database);
    process.stdout.write(`${code}\n`);
    process.stderr.write('Valid for 24 hours, works once. It cannot be shown again.\n');
  } finally {
    await close();
  }
}

const [command, ...rest] = process.argv.slice(2);
if (command === 'founder-code' && rest.length === 0) {
  try {
    await founderCode();
  } catch (error) {
    // The database's own message: Drizzle's wrapper repeats the query and its parameters.
    const reason = error instanceof Error && error.cause instanceof Error ? error.cause : error;
    process.stderr.write(`failed: ${reason instanceof Error ? reason.message : 'unknown error'}\n`);
    process.exitCode = 1;
  }
} else {
  process.stderr.write(`${USAGE}\n`);
  process.exitCode = 2;
}
