# NeueProjekt

Deutschlernen is deployed as a Cloudflare Workers application.

## Architecture
- Frontend assets: `public/index.html`
- Cloudflare entry point: `worker.js`
- API handler: `api/handler.js`
- Persistent application data: the existing Redis REST database

The learning content, exercises, account flows, saved words, answers, scores, and user progress are retained from the source project. The API continues to use the existing Redis key namespace (`izin:`) so existing records remain available when the same Redis credentials are configured.

## Local development
```bash
npm install
npm run dev
```

## Cloudflare deployment
1. Create a Cloudflare Worker and connect this GitHub repository.
2. Use no build command.
3. Set the deploy command to `npx wrangler deploy`.
4. Add the required Worker secrets in Cloudflare Dashboard → Workers & Pages → Settings → Variables and Secrets.

Required secrets:
- `KV_REST_API_URL`
- `KV_REST_API_TOKEN`
- `AUTH_SECRET`
- `PASSWORD_PEPPER`
- `ADMIN_PASSWORD` or `ADMIN_PASSWORD_HASH`

Optional secrets:
- `DEMO_PASSWORD_HASH`
- `RESET_PASSWORD_HASH`

The API also accepts the legacy Redis variable names `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` as fallbacks.

Never commit secret values. Do not clear, reset, or replace the Redis database: the application uses the existing `izin:` keyspace and does not require a data migration.

## API
All application endpoints are served by the Worker under `/api/*`. The Worker routes API requests to `api/handler.js` and serves all other requests from the static asset directory.
