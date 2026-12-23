# API image (PLAN F0.3, SPEC B-7, B-8). Build context: repository root.
# Stage 1 has the toolchain; the runtime stage has only Node, the compiled code and
# production dependencies. Base images are pinned by digest (Renovate updates them).

FROM node:24.16.0-bookworm-slim@sha256:2c87ef9bd3c6a3bd4b472b4bec2ce9d16354b0c574f736c476489d09f560a203 AS build
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0 \
    CI=true
WORKDIR /repo
# pnpm version and SHA-512 come from "packageManager" in package.json.
COPY package.json ./
RUN corepack enable && corepack install

# Dependencies first (cached layer). pnpm-workspace.yaml carries the supply-chain
# policy: blocked install scripts, minimumReleaseAge, exact versions.
COPY pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm fetch --frozen-lockfile

COPY . .
# The workspace runs @myfridge/schemas from its TypeScript source. Node does not strip types
# inside node_modules, where `deploy` puts it, so in the image its entry point is the build.
RUN pnpm install --frozen-lockfile --offline \
 && pnpm --filter @myfridge/schemas build \
 && pnpm --filter @myfridge/api build \
 && (cd packages/schemas && npm pkg set exports=./dist/index.js) \
 && pnpm --filter @myfridge/api deploy --prod /out

FROM gcr.io/distroless/nodejs24-debian13:nonroot@sha256:205ca5a5517c7c6177471aa27774daa918e87e291796688877eded3b01e3f8b6 AS runtime
ENV NODE_ENV=production
WORKDIR /app
# Files stay owned by root: the app user can read but never modify its own code.
COPY --from=build --chown=0:0 /out/ ./
USER 65532:65532
EXPOSE 3000
# The distroless entrypoint is node itself.
CMD ["dist/index.js"]
