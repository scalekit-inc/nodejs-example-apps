# Scalekit SSO with Express: browser → Scalekit

An Express app that asks for a work email and signs that user in with Scalekit SSO, then shows a profile page. Scalekit handles the login redirect and the code exchange. The app keeps the session in memory for that page.

**Apps:** browser · **Scalekit:** SSO and sessions

## Run it with your agent

Paste this into your coding agent (Claude Code, Codex, Cursor…). It clones the repo if you haven't:

```text
Run the Scalekit example at https://github.com/scalekit-inc/nodejs-example-apps/tree/main/sso-express-example.
If the current folder isn't this example in a clone of that repo, run
`git clone https://github.com/scalekit-inc/nodejs-example-apps.git` and `cd nodejs-example-apps/sso-express-example`.
Then install Scalekit's setup skill there with
`npx skills add scalekit-inc/authstack --skill setup-saaskit`,
and follow "How to run this example" in that folder's AGENTS.md.
```

Your agent asks you to paste your Scalekit API credentials into `.env` yourself, so they never pass through the chat.

**Expected result:** submitting an `@example.com` email on http://localhost:3000/sso-login redirects to Scalekit's SSO simulator. After you fill in its form, the app shows your profile and the decoded ID token.

Your agent reads [`AGENTS.md`](AGENTS.md) for the redirect URI, env vars, expected output, safe-first-run rules and gotchas.

## Prerequisites
- Node.js 18 or later
- A Scalekit account: [sign up](https://scalekit.com)

## Run it yourself
Clone the repo:

```bash
git clone https://github.com/scalekit-inc/nodejs-example-apps.git
cd nodejs-example-apps/sso-express-example
```

1. In the Scalekit dashboard, add `http://localhost:3000/callback` under Authentication → Redirect URLs.
2. `cp .env.example .env`, then paste your API credentials (Developers → Settings → API Credentials) into the three `SCALEKIT_` lines. Keep `PORT=3000`: the redirect URI in `server.js` is hard-coded to that port.
3. Install, build the CSS and start:

   ```bash
   npm install
   npx tailwindcss -i ./public/css/input.css -o ./public/css/output.css
   npm start
   ```

   Bun works too: `bun install`, the same `bunx tailwindcss …` line, then `bun run start`. While you edit the views, `npm run build:css` rebuilds the CSS on every change and keeps running. The line above builds it once.
4. Open http://localhost:3000/sso-login and sign in with any `@example.com` email (the dev environment's SSO simulator). The email-and-password form at http://localhost:3000/login uses the demo user below.

![App Overview](public/images/login-page.png)

For more screenshots, see the [screenshots folder](public/images).

## Features

- Single sign-on with Scalekit from a work-email form
- Profile page after login, with the decoded ID token
- A local email-and-password form beside the SSO form
- Server-side rendering with EJS templates
- Styled with Tailwind CSS

## Demo credentials

- Email: the `DEMO_USER_EMAIL` value (sample `demo@example.com`)
- Password: `demo123`, checked against a hash in `server.js`. The code does not read `DEMO_USER_PASSWORD`.

## Technologies used

- Scalekit SSO
- Node.js and Express
- EJS templates
- Tailwind CSS
- express-session
