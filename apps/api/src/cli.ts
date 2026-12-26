// Administration commands for the server owner (PLAN F2.1, F2.5), run from the API image as
// myfridge_app: docker compose run --rm api dist/cli.js founder-code
// stdout carries only the result, everything else goes to stderr.
import { openDatabase } from './db/connection.ts';
import type { Database } from './db/context.ts';
import { createFounderCode } from './founder-code.ts';
import { createAdminResetCode } from './reset-codes.ts';

const USAGE = `usage: cli <command>

  founder-code             create a one-time code (24 h) for the founder of a household
  reset-admin <username>   create a one-time code (15 min) that gives an admin of a household a
                           new password and turns TOTP off`;

interface Command {
  create: (database: Database) => Promise<string>;
  note: string;
}

function parse([name, ...args]: string[]): Command | undefined {
  const [username] = args;
  if (name === 'founder-code' && args.length === 0) {
    return { create: createFounderCode, note: 'Valid for 24 hours, works once.' };
  }
  if (name === 'reset-admin' && args.length === 1 && username !== undefined) {
    return {
      create: (database) => createAdminResetCode(database, username.toLowerCase()),
      note: 'Valid for 15 minutes, works once. Using it ends all sessions and turns TOTP off.',
    };
  }
  return undefined;
}

async function run({ create, note }: Command): Promise<void> {
  const { database, close } = await openDatabase();
  try {
    const code = await create(database);
    process.stdout.write(`${code}\n`);
    process.stderr.write(`${note} It cannot be shown again.\n`);
  } finally {
    await close();
  }
}

const command = parse(process.argv.slice(2));
if (command !== undefined) {
  try {
    await run(command);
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
