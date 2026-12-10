# Scalekit login box with Express: browser → Scalekit

An Express app with one button, "Preview Scalekit-managed loginbox", that signs a user in with Scalekit and shows a profile page. Scalekit handles the login redirect and the code exchange. The app keeps the session in memory for that page.

**Apps:** browser · **Scalekit:** SSO and sessions

## Run it with your agent

Paste this into your coding agent (Claude Code, Codex, Cursor…). It clones the repo if you haven't:

```text
Run the Scalekit example at https://github.com/scalekit-inc/nodejs-example-apps/tree/main/expressjs-loginbox-authn.
If the current folder isn't this example in a clone of that repo, run
`git clone https://github.com/scalekit-inc/nodejs-example-apps.git` and `cd nodejs-example-apps/expressjs-loginbox-authn`.
Then install Scalekit's setup skill there with
`npx skills add scalekit-inc/authstack --skill setup-saaskit`,
and follow "How to run this example" in that folder's AGENTS.md.
```

Your agent asks you to paste your Scalekit API credentials into `.env` yourself, so they never pass through the chat.

**Expected result:** opening http://localhost:3000 and choosing "Preview Scalekit-managed loginbox" redirects to Scalekit. In a development environment, an `@example.com` email reaches the SSO simulator. After you submit its form, the app shows your profile.

Your agent reads [`AGENTS.md`](AGENTS.md) for the redirect URI, env vars, expected output, safe-first-run rules and gotchas.

## Prerequisites
- Node.js 18 or later
- A Scalekit account: [sign up](https://scalekit.com)

## Run it yourself
Clone the repo:

```bash
git clone https://github.com/scalekit-inc/nodejs-example-apps.git
cd nodejs-example-apps/expressjs-loginbox-authn
```

1. In the Scalekit dashboard, add `http://localhost:3000/api/callback` under Authentication → Redirect URLs.
2. `cp .env.example .env`, then paste your API credentials (Developers → Settings → API Credentials) into the three `SCALEKIT_` lines. Keep `PORT=3000`: the redirect URI in `server.js` is hard-coded to that port. The samples keep the prefixes the app checks at startup (`https://`, `skc_`, `test_` or `live_`).
3. Install, build the CSS and start:

   ```bash
   npm install
   npm run build:css
   npm start
   ```

   Bun works too: `bun install`, `bun run build:css`, then `bun run start`. `npm run build:css` writes `public/css/output.css` once and exits. Run it again after you edit the views.
4. Open http://localhost:3000 and choose "Preview Scalekit-managed loginbox". Sign in with any `@example.com` email (the dev environment's SSO simulator).

![App Overview](public/images/login-page.png)

For more screenshots, see the [screenshots folder](public/images).

## Features

- Hosted Scalekit login from one button
- Profile page after login, with the decoded ID token
- Server-side rendering with EJS templates
- Styled with Tailwind CSS

## Demo credentials

The home page has no password form. `GET /login` redirects to `/`. The old demo list was email `demo@example.com` and password `demo123`. `server.js` reads `DEMO_USER_EMAIL` onto an in-memory user and does not read `DEMO_USER_PASSWORD`.

## Technologies used

- Scalekit SSO
- Node.js and Express
- EJS templates
- Tailwind CSS
- express-session
