# AGENTS.md: Scalekit and WorkOS SSO migration with Express (sso-migrations-express-example)

Node.js Express app (EJS, ESM) that signs users in with Scalekit SSO, and sends two domains to WorkOS instead: the developer enters a work email on `/sso-login`, and an `@example.org` address reaches Scalekit. Entry point: `server.js`.

## How to run this example
1. Install Scalekit's setup skill: `npx skills add scalekit-inc/authstack --skill setup-saaskit`, then read `.agents/skills/setup-saaskit/SKILL.md`. This example's code is complete, so the skill's part is the dashboard: where the API credentials live, and how to set up the redirect URI below. Step 2 is how the credentials reach `.env`.
   Done when: `.agents/skills/setup-saaskit/SKILL.md` exists.
2. Run `cp .env.example .env`. The developer pastes the three `SCALEKIT_` values into `.env` themselves. Ask them for the other values in the env table, and write those in.
   Done when: `diff <(grep '^SCALEKIT_' .env.example) <(grep '^SCALEKIT_' .env) | grep -c '^>'` prints 3 (all three changed from the samples) and every required variable has a value. These commands print counts only; values stay in `.env`.
3. The developer adds the Redirect URI below under Authentication → Redirect URLs in the Scalekit dashboard.
   Done when: they confirm it is saved.
4. Run the "Setup and run" commands, then open the login page.
   Done when: the output matches "Expected output". Give the developer the test login below.

When a run fails, give the developer the printed message and its next step. Fixes belong in their dashboard or `.env`; the code stays as cloned.

## Scalekit setup
| Setting | Value |
|---|---|
| Redirect URI | `http://localhost:3000/from-scalekit/callback` |
| Login request | `POST http://localhost:3000/sso-login email=user@example.org` |
| Scopes | `openid profile email` |
| Test login | In a development environment, sign in with any `@example.org` email address. Scalekit's Test Organization sends it to the SSO simulator; fill in the form and submit. `@example.com` goes to WorkOS in this example |

`@example.com` and `@megasoft.com` are sent to WorkOS (`server.js`). Every other domain, including `@example.org`, is sent to Scalekit with the email as `loginHint`. The code sets no scopes, so the SDK sends its default, `openid profile email`. The safe first run is the simulator login above, in a development environment. It does not need a WorkOS account.

The WorkOS side needs a WorkOS account and the three `WORKOS_` values. Setup for that product is in [WorkOS SSO](https://workos.com/docs/sso). The WorkOS redirect is hard-coded to `http://localhost:3000/from-workos/callback`.

## Env vars (`cp .env.example .env`)
| Name | Where to get it | Required |
|---|---|---|
| `SCALEKIT_ENVIRONMENT_URL`, `SCALEKIT_CLIENT_ID`, `SCALEKIT_CLIENT_SECRET` | app.scalekit.com → Developers → Settings → API Credentials. The developer pastes these | yes |
| `PORT` | Listen port. Keep the sample `3000`: the redirect URIs are hard-coded to port 3000, and an empty value makes `listen` throw `ERR_SOCKET_BAD_PORT` | yes |
| `NODE_ENV` | `development` or `production`. Sample `development` | no |
| `SESSION_SECRET` | Any long random string. Signs the session cookie | yes |
| `DEMO_USER_EMAIL` | Email of the local demo user (the email and password form). Sample `demo@example.com` | yes |
| `DEMO_USER_PASSWORD` | Sample `demo123` for the README's demo login. `server.js` does not read it | no |
| `WORKOS_API_KEY`, `WORKOS_CLIENT_ID`, `WORKOS_ORG_ID` | The WorkOS dashboard. Only needed for the WorkOS side of the migration demo | only for WorkOS |

## Setup and run (from this folder)
```bash
npm install
npx tailwindcss -i ./public/css/input.css -o ./public/css/output.css
npm start
```

## Expected output
`Scalekit initialized successfully`, then `Server is running in development mode on port 3000`. Submitting an `@example.org` email on http://localhost:3000/sso-login redirects to `https://<your-env>/oauth/authorize?…`. After the simulator login, the app redirects to `/profile` and shows the name, email and decoded ID token. An `@example.com` email redirects to WorkOS instead.

## Scalekit calls
`new Scalekit(envUrl, clientId, clientSecret)` from `@scalekit-sdk/node`. `getAuthorizationUrl(redirectUri, { loginHint, domain })` on `POST /sso-login` for domains that are not routed to WorkOS. `authenticateWithCode(code, redirectUri)` on `GET /from-scalekit/callback`. WorkOS uses `@workos-inc/node` `sso.getAuthorizationUrl` for `@example.com` and `@megasoft.com`.

## How to adapt
- Add a scope: set `options.scopes` (an array) in the Scalekit branch of `POST /sso-login`. Unset, the SDK sends `openid profile email`.
- Send `@example.com` to Scalekit anyway: the route checks the header `x-force-sk-route: yes` before the WorkOS domain list.
- Force an organization or connection: set `options.organizationId` or `options.connectionId`. The SDK option for a domain is `domainHint`, not `domain`. See Gotchas.
- Change the Scalekit redirect: edit the hard-coded `redirectUri` and register the same value in the dashboard. `PORT` does not change it.

## Gotchas
- `redirect_uri` mismatch: the dashboard entry must be exactly the Redirect URI above, including the port and path.
- The Scalekit redirect is hard-coded to `http://localhost:3000/from-scalekit/callback`. Changing `PORT` does not change it, so keep `PORT=3000`. An empty `PORT=` is not the same as unset: `??` keeps the empty string, and on Node v26.14.0 `listen` throws `ERR_SOCKET_BAD_PORT`.
- `POST /sso-login` sets `options.domain`. In `@scalekit-sdk/node` 2.24.0, `AuthorizationUrlOptions` (`lib/types/scalekit.d.ts`) names that field `domainHint`. The SDK reads `domainHint` and sends both `domain_hint` and `domain`. It does not read `domain`, so this example's Scalekit authorize URL has no domain parameter. Left as the example wrote it.
- An `@example.com` login never reaches Scalekit. Use `@example.org` for the simulator.
- `npm run build:css` runs Tailwind with `--watch` and keeps running. The setup line above builds the CSS once instead.
- `public/css/output.css` is gitignored. The page has no styles until the one-shot Tailwind line has run.
- `DEMO_USER_PASSWORD` is unread. The email-and-password form checks the password against a hash in `server.js`.
- Sessions live in memory: restarting the server signs everyone out.
- Do not add a lockfile. `package-lock.json` is gitignored. `bun.lockb` and `pnpm-lock.yaml` stay.
