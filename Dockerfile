FROM oven/bun:1.4.5-alpine

# Pull in Alpine security fixes the base image predates; the Trivy scan
# fails on fixable HIGH/CRITICAL OS packages.
RUN apk upgrade --no-cache

WORKDIR /app

# --ignore-scripts skips the "prepare" script (husky), a dev-only git hook setup.
COPY package.json bun.lock ./
RUN bun install --frozen-lockfile --production --ignore-scripts

COPY tsconfig.json openapi.yaml ./
COPY src ./src
# For `docker compose exec auth bun run reset-mfa <email>`.
COPY scripts/reset-mfa.ts ./scripts/

# The SQLite database lives in /data, mounted as a volume by compose.yaml.
RUN mkdir /data && chown bun:bun /data

USER bun
# Makes MAIL_TRANSPORT required, so a deploy can't fall back to writing
# verification links to the log. compose.yaml sets it to log for local use.
ENV NODE_ENV=production
EXPOSE 4000
CMD ["bun", "src/app.ts"]
