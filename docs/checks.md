# What Stanch checks

| Category | Example |
|---|---|
| Secrets | A Stripe live key in a committed env file, or a database master key shipped to the browser |
| Database | A Supabase table anyone can read, or a public bucket that holds private files |
| Access | A server route that uses admin power without checking who is asking |
| Money and data | A payment marked paid without a confirmed charge, or an unverified webhook |
| Customer flows | A link to a page that does not exist, or a delete flow that breaks halfway |
| Claims | "We never store card details" while the code does |
| Known harmless look-alikes | A test-mode key in a test file, a Firebase client key, or a demo password in a seed script that refuses to run in production is explained under "Noted, not counted" and never changes the verdict |
| Settings and dependencies | Open cross-site settings (CORS that lets any website call your API, in the common web frameworks, found by rule and labelled as a heuristic), or a package with a known advisory |
| Mobile apps | A secret key bundled into the app, sign-in tokens in plain storage, plain http allowed, certificate checks skipped, a release build left debuggable, or Firebase rules left open |

## What it cannot see

1. Stanch reads code only. It cannot see your Supabase dashboard, hosting settings or live environment variables, and anything that depends on them is marked unknown.
2. It does not run your app or attack it.
3. It works best on Next.js or Vite React apps with Supabase. Other stacks get the general checks, the AI review and the route rules in the [language table](languages.md), and the report says so.
4. The mobile checks read only committed source and config files, not a built app. They cannot see native folders that Expo or Flutter generate at build time.
5. A clean result means Stanch found nothing in what it could see. It is not a promise of safety.
6. AI review can miss things and can be wrong, so treat likely findings as a prompt to look.

Back to the [README](../README.md). Every command and file is in the [reference](reference.md).
