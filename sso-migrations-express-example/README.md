# Scalekit and WorkOS migration with Express: browser → Scalekit or WorkOS

An Express app that asks for a work email and signs that user in with Scalekit, except for `@example.com` and `@megasoft.com`, which it sends to WorkOS. Scalekit handles the Scalekit login redirect and the code exchange. The app keeps the session in memory for the profile page.

**Apps:** browser, WorkOS · **Scalekit:** SSO and sessions

## Run it with your agent

Paste this into your coding agent (Claude Code, Codex, Cursor…). It clones the repo if you haven't:

```text
Run the Scalekit example at https://github.com/scalekit-inc/nodejs-example-apps/tree/main/sso-migrations-express-example.
If the current folder isn't this example in a clone of that repo, run
`git clone https://github.com/scalekit-inc/nodejs-example-apps.git` and `cd nodejs-example-apps/sso-migrations-express-example`.
Then install Scalekit's setup skill there with
`npx skills add scalekit-inc/authstack --skill setup-saaskit`,
and follow "How to run this example" in that folder's AGENTS.md.
```

Your agent asks you to paste your Scalekit API credentials into `.env` yourself, so they never pass through the chat.

**Expected result:** submitting an `@example.org` email on http://localhost:3000/sso-login redirects to Scalekit's SSO simulator. After you fill in its form, the app shows your profile and the decoded ID token. An `@example.com` email goes to WorkOS instead, and that side needs a WorkOS account.

Your agent reads [`AGENTS.md`](AGENTS.md) for the redirect URI, env vars, expected output, safe-first-run rules and gotchas.

## Prerequisites
- Node.js 18 or later
- A Scalekit account: [sign up](https://scalekit.com)
- A WorkOS account only if you exercise the WorkOS domains (`@example.com`, `@megasoft.com`). Setup: [WorkOS SSO](https://workos.com/docs/sso). The Scalekit simulator run does not need it.

## Run it yourself
Clone the repo:

```bash
git clone https://github.com/scalekit-inc/nodejs-example-apps.git
cd nodejs-example-apps/sso-migrations-express-example
```

1. In the Scalekit dashboard, add `http://localhost:3000/from-scalekit/callback` under Authentication → Redirect URLs. For the WorkOS side, register `http://localhost:3000/from-workos/callback` in WorkOS.
2. `cp .env.example .env`, then paste your API credentials (Developers → Settings → API Credentials) into the three `SCALEKIT_` lines. Keep `PORT=3000`: the redirect URIs in `server.js` are hard-coded to that port. The `WORKOS_` lines are only for the WorkOS side.
3. Install, build the CSS and start:

   ```bash
   npm install
   npx tailwindcss -i ./public/css/input.css -o ./public/css/output.css
   npm start
   ```

   Bun works too: `bun install`, the same `bunx tailwindcss …` line, then `bun run start`. While you edit the views, `npm run build:css` rebuilds the CSS on every change and keeps running. The line above builds it once.
4. Open http://localhost:3000/sso-login and sign in with any `@example.org` email (the dev environment's SSO simulator). `@example.com` is routed to WorkOS in this example. The email-and-password form at http://localhost:3000/login uses the demo user below.

![App Overview](public/images/login-page.png)

For more screenshots, see the [screenshots folder](public/images).

## Features

- Work-email form that sends some domains to WorkOS and the rest to Scalekit
- Profile page after either login
- A local email-and-password form beside the SSO form
- Server-side rendering with EJS templates
- Styled with Tailwind CSS

## Demo credentials

- Email: the `DEMO_USER_EMAIL` value (sample `demo@example.com`)
- Password: `demo123`, checked against a hash in `server.js`. The code does not read `DEMO_USER_PASSWORD`.

## Technologies used

- Scalekit SSO
- WorkOS SSO, for `@example.com` and `@megasoft.com`
- Node.js and Express
- EJS templates
- Tailwind CSS
- express-session
