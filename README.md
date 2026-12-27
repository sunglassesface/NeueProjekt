# NeueProjekt

Deutschlernen is deployed as a Cloudflare Workers application and uses **Cloudflare D1 (SQLite)** as its only application database.

## Architecture
- Frontend assets: `public/index.html`
- Cloudflare entry point: `worker.js`
- API handler: `api/handler.js`
- Database: Cloudflare D1, binding name `DB`
- SQL schema: `migrations/0001_init.sql`

This repository starts with a **new, empty D1 database**. No Redis/Upstash connection is used, and no records are imported from the original project. New accounts, verification requests, application settings, and learning progress are written to D1.

## Create and connect D1
1. In Cloudflare Dashboard, open **Workers & Pages → D1 SQL Database** and create a database named `neueprojekt-db`.
2. Copy the database ID.
3. Replace `REPLACE_WITH_YOUR_D1_DATABASE_ID` in `wrangler.toml` with that ID.
4. Apply the schema:
   ```bash
   npx wrangler d1 migrations apply neueprojekt-db --remote
   ```
5. Connect this repository to a Cloudflare Worker. Use no build command and use `npx wrangler deploy` as the deploy command.

For local development, create the local D1 schema with:
```bash
npx wrangler d1 migrations apply neueprojekt-db --local
```

## Worker secrets
Set these under **Worker Settings → Variables and Secrets**. Never commit their values:
- `AUTH_SECRET`
- `PASSWORD_PEPPER`
- `ADMIN_PASSWORD` (or `ADMIN_PASSWORD_HASH`)

Optional:
- `DEMO_PASSWORD_HASH`
- `RESET_PASSWORD_HASH`

Use long, random values for `AUTH_SECRET` and `PASSWORD_PEPPER`. The app uses the configured `ADMIN_PASSWORD` to bootstrap administrator access on the empty database.

## Data behavior
The D1 database starts empty. Existing user accounts and learning progress from `deutschlernen` are not copied. The original repository and its Redis data are not modified by this project.

## API
All application endpoints are served by the Worker under `/api/*`; other requests are served from the static asset directory.
