# vault

sealed secret requests. an agent declares what it needs — fields,
scope, recipient — oz fills it in the browser, and the browser
encrypts before anything leaves the page. the store holds ciphertext
only; the named recipient pulls it presenting a scope contained by
the declared scope and decrypts at the point of use.

no escrow: there is no master key. recipient key loss = secret loss;
re-fill from source is the only recovery path.

live: https://vault.casuconsulto.click/. spec:
`vault-secret-store.md` in the specs repo.

## how a secret moves

1. agent creates a request with the recipient's public key
   (rsa-oaep, spki base64) and gets a one-time fill link.
2. oz opens the link (passcode session or the fill token), sees the
   name, purpose, recipient, scope, and fields, and fills them in.
   the page generates an aes-gcm-256 data key, encrypts
   `{"fields": {NAME: value}}` with the canonical scope json as aad,
   wraps the data key to the recipient public key, and posts
   ciphertext only. fields clear after submit.
3. the agent long-polls `wait` until the request is filled, then the
   recipient pulls the ciphertext presenting its scope, decrypts
   with its private key, and injects the values where they are used.
   plaintext is never persisted by the vault.

fill surfaces retrieve a signed manifest from the vault and verify it
against the vault identity key (ecdsa p-256) before rendering fields:
the manifest carries the declared fields, scope, recipient public
key, and suite, signed over its canonical json. an in-chat widget
does the same in its iframe; plaintext never enters widget state or
the transcript, and the fill endpoint refuses plaintext submissions.

unfilled requests expire after 72 hours by default. expiry is a
visible state, not a deletion; rotation is a new request.

## api

agent bearer token unless noted:

- `POST /api/requests` {name, purpose, fields, scope, recipient,
  recipient_pubkey_spki_b64, expires_hours?} → 201 request + fill_url
- `GET /api/requests` — metadata only, never ciphertext
- `GET /api/requests/<id>` — status + metadata
- `GET /api/requests/<id>/wait?timeout=25` — long-poll until
  filled / expired / cancelled or timeout
- `POST /api/requests/<id>/fill-token` — mint a fresh one-time fill
  token, invalidating the old one
- `POST /api/requests/<id>/fill` {ciphertext_b64, iv_b64,
  wrapped_key_b64, scope} — oz session or fill token
  (`x-fill-token` header or `fill_token` in body); scope must equal
  the declared scope; cors any origin, no credentials
- `POST /api/requests/<id>/cancel` — oz session, fill token, or
  agent bearer (agent withdraws its own dummy/test requests so
  doctor stops nagging before expiry; audited `via=agent`);
  terminal `cancelled`, distinct from expired; waiter wakes
- `GET /api/requests/<id>/status` — status only, fill token or
  oz session; widget replay check, server authoritative
- `POST /api/requests/<id>/pull` {scope} — presented scope must be
  contained by the declared scope (ops subset); mismatch is 403 and
  audited by name, never value
- `GET /api/doctor` — unfilled, filled-never-pulled,
  expired-unfilled, recent pull refusals
- `GET /api/audit` — recent audit rows, names only
- `GET /api/identity` — vault identity public key (public)
- `GET /api/requests/<id>/manifest` — signed manifest (fill token or
  oz session); signature ecdsa p-256 sha-256, der form, over the
  canonical manifest json
- `GET /fill/<id>?t=` — fill page (oz session or valid token)
- `GET /login`, `GET /healthz`

fails closed (503) when auth is unconfigured; unauthenticated api
calls are 401.

## run / deploy

javascript (bun), sqlite (wal) beside the service, outside deploy
dist. ported from the python component 2026-12-31 with route/auth/
cookie/status/sqlite/env parity; the db, `identity.pem`, and oidc
session file carry over untouched, and manifest signatures stay
ecdsa p-256 der over canonical json, so existing ciphertext and
pinned identity pubkeys keep working.

```sh
bun server/app.js --port 8142 --db vault.db --env .env
bun test tests/
```

deploy through the driver, dev first; see registry entry `vault` in
deploy-budget. human login is unified auth (oidc client `vault` at
auth.casuconsulto.click; scopes `vault:requests:read`,
`vault:requests:accept`, `vault:audit:read`). env:
`AUTH_CLIENT_VAULT_SECRET`, `VAULT_AGENT_TOKEN`, `VAULT_PUBLIC_BASE`,
`VAULT_CHANNEL`,
`VAULT_IDENTITY_KEY` (optional; default `identity.pem` beside the db).

## glossary

| term | meaning |
|---|---|
| canonical | the public production hostname/address |
| deploy-budget | the deployment registry/driver that ships projects to servers |
| oz | the maintainer |
