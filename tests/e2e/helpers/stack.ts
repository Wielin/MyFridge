// Fixed names of the stack that `pnpm test:e2e` starts (tests/e2e/global-setup.ts). Other ports and
// another project than a development stack or `pnpm test:infra`, so all three can run at once.
export const project = 'myfridge-e2e';
/** Address of the application as the browsers see it. */
export const appOrigin = 'https://fridge.example';
/** `web` on the host, for preparing data; the browsers never use it. */
export const webPort = 18081;
export const browsersPort = 18082;
