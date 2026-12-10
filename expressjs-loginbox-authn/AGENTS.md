# AGENTS.md: Scalekit login box with Express (expressjs-loginbox-authn)

Node.js Express app (EJS, ESM) that signs users in with Scalekit SSO: the home page has one button, "Preview Scalekit-managed loginbox", and after login the profile page shows the name, email and decoded ID token. Entry point: `server.js`.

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
| Redirect URI | `http://localhost:3000/api/callback` |
| Login request | `GET http://localhost:3000/scalekit-login` |
| Scopes | `openid profile email offline_access` |
| Test login | In a development environment, sign in with any `@example.com` email address. Scalekit's Test Organization sends it to the SSO simulator; fill in the form and submit |

No extra organization or SSO connection. `GET /scalekit-login` sends `prompt=create` and the scopes above. The safe first run is that simulator login in a development environment. `utils/utilities.js` builds the Scalekit client at startup and exits unless the environment URL starts with `https://`, the client id with `skc_`, and the secret with `test_` or `live_`.

## Env vars (`cp .env.example .env`)
| Name | Where to get it | Required |
|---|---|---|
| `SCALEKIT_ENVIRONMENT_URL`, `SCALEKIT_CLIENT_ID`, `SCALEKIT_CLIENT_SECRET` | app.scalekit.com → Developers → Settings → API Credentials. The developer pastes these | yes |
| `PORT` | Listen port. Keep the sample `3000`: the Redirect URI is hard-coded to port 3000 | yes |
| `NODE_ENV` | `development` or `production`. Sample `development` | no |
| `SESSION_SECRET` | Any long random string. Signs the session cookie | yes |
| `JWT_SECRET` | Any long random string. The code falls back to a built-in string when this is unset | no |
| `DEMO_USER_EMAIL` | Email copied onto the in-memory demo user. Sample `demo@example.com` | yes |
| `DEMO_USER_PASSWORD` | Sample `demo123` for the README's demo login. `server.js` does not read it | no |

## Setup and run (from this folder)
```bash
npm install
npm run build:css
npm start
```

## Expected output
`✅ Environment variables validated successfully`, then `Server is running in development mode on port 3000`. Opening http://localhost:3000 and following "Preview Scalekit-managed loginbox" (or `GET /scalekit-login`) redirects to `https://<your-env>/oauth/authorize?…`. After the simulator login, the app redirects to `/profile` and shows the name, email and decoded ID token.

## Scalekit calls
`new Scalekit(envUrl, clientId, clientSecret)` from `@scalekit-sdk/node`, built in `utils/utilities.js`. `getAuthorizationUrl(redirectUri, { scopes, prompt: 'create' })` on `GET /scalekit-login`. `authenticateWithCode(code, redirectUri)` on `GET /api/callback`. `validateAccessToken` on the protected API routes.

## How to adapt
- Add a scope: add it to the `scopes` array in `GET /scalekit-login` (`server.js`). The request already sends `openid profile email offline_access`.
- Change the redirect: edit the hard-coded `redirectUri` and register the same value in the dashboard. `PORT` does not change it.
- Force an organization or connection: set `organizationId`, `connectionId` or `loginHint` on the options object. The route already sets `prompt` to `create`.

## Gotchas
- `redirect_uri` mismatch: the Redirect URI in `.env` must match the dashboard entry exactly, including the port and path.
- The Redirect URI is hard-coded to `http://localhost:3000/api/callback` in `server.js`. Changing `PORT` does not change it, so keep `PORT=3000`.
- `utils/utilities.js` exits at startup when the three `SCALEKIT_` values miss the prefixes above. The samples in `.env.example` keep those prefixes.
- `public/css/output.css` is gitignored. `npm run build:css` writes it once and exits. The page has no styles until that line has run.
- The home page has no password form. `GET /login` redirects to `/`. `DEMO_USER_PASSWORD` is unread.
- Sessions live in memory: restarting the server signs everyone out.
- Do not add a lockfile. `package-lock.json` is gitignored. `bun.lockb` and `pnpm-lock.yaml` stay.
