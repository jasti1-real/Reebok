# Reebok

Mobile-first Reebok account interface and Cloudflare API.

## Project files

- `index.html` — responsive front end.
- `worker.js` — Cloudflare Worker API.
- `wrangler.toml` — Worker and D1 configuration.

## Cloudflare resources

- Worker: `reebok-api`
- D1 database: `reebok-production`
- Worker URL: `https://reebok-api.investmentreal95.workers.dev`

## MarzPay configuration

Do not place credentials in GitHub, frontend JavaScript, or chat messages. In Cloudflare Dashboard, open **Workers & Pages → reebok-api → Settings → Variables and Secrets**, then add these as encrypted secrets:

- `MARZPAY_API_KEY`
- `MARZPAY_API_SECRET`
- `MARZPAY_WEBHOOK_SECRET`

Start with MarzPay Sandbox credentials and sandbox mode. In MarzPay Dashboard, configure the HTTPS webhook URL:

`https://reebok-api.investmentreal95.workers.dev/api/webhooks/marzpay`

Enable collection completion, failure and cancellation events and signing. Keep the webhook signing secret private.

MarzPay documentation: https://wallet.wearemarz.com/documentation/

**Network prerequisite:** MarzPay documentation is inconsistent about whether collection requests require IP allowlisting. Confirm with MarzPay support whether Cloudflare Workers requests are accepted without a fixed outbound IP before attempting live collections. Cloudflare Workers do not provide a fixed outbound IP by default. Payouts remain disabled until an approved payout path and any required stable egress IP are available.

## Current safety limits

- The API uses hashed passwords and expiring bearer sessions.
- Wallet credits are added only after a verified, signed MarzPay collection-completed webhook.
- The front end does not store user passwords.
- Product purchase and claimed earnings are paused. The supplied returns have not been independently verified and must not be represented as guaranteed.
- Withdrawals and referral commissions are disabled pending legal/business review and payment-provider approval.
- The website is not yet a complete production financial service. Complete security testing, abuse controls, legal review, terms, privacy notice and end-to-end sandbox testing before public launch.

## API routes

- `GET /health`
- `GET /api/products`
- `POST /api/register`
- `POST /api/login`
- `GET /api/me` (Bearer token)
- `POST /api/deposits` (Bearer token; requires MarzPay secrets)
- `POST /api/webhooks/marzpay` (signed provider callback)
- `POST /api/withdrawals` intentionally disabled

## Frontend hosting

- Cloudflare Pages project: `reebok`
- Production branch: `main`
- Frontend API base: `https://reebok-api.investmentreal95.workers.dev`
