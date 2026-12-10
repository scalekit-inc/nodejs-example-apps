# AGENTS.md: Scalekit SSO with Express (sso-express-example)

Node.js Express app (EJS, ESM) that signs users in with Scalekit SSO: the developer enters a work email on `/sso-login`, signs in at their identity provider, and lands on a profile page with the name, email and decoded ID token. Entry point: `server.js`.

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
| Redirect URI | `http://localhost:3000/callback` |
| Login request | `POST http://localhost:3000/sso-login email=user@example.com` |
| Scopes | `openid profile email` |
| Test login | In a development environment, sign in with any `@example.com` email address. Scalekit's Test Organization sends it to the SSO simulator; fill in the form and submit |

No extra organization or SSO connection. `POST /sso-login` sends the email as `loginHint`, and Scalekit picks the connection from its domain. The code sets no scopes, so the SDK sends its default, `openid profile email`. The safe first run is that simulator login in a development environment.

## Env vars (`cp .env.example .env`)
| Name | Where to get it | Required |
|---|---|---|
| `SCALEKIT_ENVIRONMENT_URL`, `SCALEKIT_CLIENT_ID`, `SCALEKIT_CLIENT_SECRET` | app.scalekit.com → Developers → Settings → API Credentials. The developer pastes these | yes |
| `PORT` | Listen port. Keep the sample `3000`: the Redirect URI is hard-coded to port 3000 | yes |
| `NODE_ENV` | `development` or `production`. Sample `development` | no |
| `SESSION_SECRET` | Any long random string. Signs the session cookie | yes |
| `DEMO_USER_EMAIL` | Email of the local demo user (the email and password form). Sample `demo@example.com` | yes |
| `DEMO_USER_PASSWORD` | Sample `demo123` for the README's demo login. `server.js` does not read it | no |

## Setup and run (from this folder)
```bash
npm install
npx tailwindcss -i ./public/css/input.css -o ./public/css/output.css
npm start
```

## Expected output
`Scalekit initialized successfully`, then `Server is running in development mode on port 3000`. Submitting an email on http://localhost:3000/sso-login redirects to `https://<your-env>/oauth/authorize?…`. After the simulator login, the app redirects to `/profile` and shows the name, email and decoded ID token.

## Scalekit calls
`new Scalekit(envUrl, clientId, clientSecret)` from `@scalekit-sdk/node`. `getAuthorizationUrl(redirectUri, { loginHint })` on `POST /sso-login`. `authenticateWithCode(code, redirectUri)` and `validateToken(accessToken)` on `GET /callback`.

## How to adapt
- Add a scope: set `options.scopes` (an array) in the `POST /sso-login` route. Unset, the SDK sends `openid profile email`.
- Force an organization or connection: set `options.organizationId` or `options.connectionId` in that route. The SDK sends them as `organization_id` and `connection_id`.
- Change the redirect: edit the hard-coded `redirectUri` and register the same value in the dashboard. `PORT` does not change it.

## Gotchas
- `redirect_uri` mismatch: the Redirect URI in `.env` must match the dashboard entry exactly, including the port and path.
- The Redirect URI is hard-coded to `http://localhost:3000/callback` in `server.js`. Changing `PORT` does not change it, so keep `PORT=3000`.
- `npm run build:css` runs Tailwind with `--watch` and keeps running. The setup line above builds the CSS once instead.
- `public/css/output.css` is gitignored. The page has no styles until the one-shot Tailwind line has run.
- `DEMO_USER_PASSWORD` is unread. The email-and-password form checks the password against a hash in `server.js`.
- Sessions live in memory: restarting the server signs everyone out.
- Do not add a lockfile. `package-lock.json` is gitignored. `bun.lockb` stays.
