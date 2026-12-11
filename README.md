<p align="center"><img src="assets/icon.png" alt="Stanch" width="64" height="64"></p>

<h1 align="center">Stanch</h1>

<p align="center">A launch check for apps built with AI.</p>

<p align="center">
<a href="LICENSE"><img alt="License Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
<img alt="Version 0.4.0" src="https://img.shields.io/badge/version-0.4.0-informational">
<a href="https://github.com/nyladic/stanch/actions/workflows/test.yml"><img alt="CI" src="https://github.com/nyladic/stanch/actions/workflows/test.yml/badge.svg"></a>
</p>

Your AI says the app is done. Stanch checks if that is true, before your users find out.

It is a free, open source Claude Code plugin with two checks.

1. **Before launch.** It finds leaked keys, open databases, unchecked admin routes and broken customer flows, and tells you what to fix first.
2. **While you build.** When Claude says it is done, it checks that everything your app should do is really connected.

Stanch is early. It can miss problems and it can be wrong.

![A Stanch report on go-app, a made-up test app, with the verdict and what to fix first](assets/report.png)

## Install

Needs Claude Code and Node 20 or newer. Run `node --version` to check, and get Node from [nodejs.org](https://nodejs.org) if needed. Then run this in a terminal.

```sh
claude plugin marketplace add nyladic/stanch && claude plugin install stanch@stanch
```

In Windows PowerShell, run the two commands one at a time.

## First run

1. Open Claude Code in your project and check the app.

   ```text
   /stanch:check
   ```

2. Read the verdict and what to fix first. This light check never gives a go. Run `/stanch:check full` to review every planned file.
3. Fix one problem, with its id from the report. The fix lands on its own branch for you to review. Lowercase ids work too. Leaked keys are yours to change.

   ```text
   /stanch:fix S-001
   ```

The [reference](docs/reference.md#light-and-full-modes) covers the cost estimate, `/stanch:check full yes` for scripts and `/stanch:check recheck` for later runs.

## Done check

An AI can say "done" when a feature is not connected to anything.

1. Run `/stanch:done` once. It writes `PROMISES.md`, a plain list of what your app should do. Edit it as you like.
2. From then on, when Claude says it is done, a second agent reads your code against the list, and Claude tells you what is not connected.

![A real terminal recording of the done check finding eight unconnected features in a test app](docs/done-check.gif)

This is a real recording on a test app with eight planted faults, with the waiting cut short. The check asks at most once per change. It uses your own Claude plan and adds about a minute. Your app is not run, so it never says a feature works. Delete `PROMISES.md` to turn it off. See [how it works](docs/done-check.md).

## Works with our other tools

[Tabstop](https://github.com/nyladic/tabstop) keeps where each project stopped. The two work on their own.

## Privacy

1. Stanch reads your project files and git history, on your machine.
2. Stanch keeps its findings memory in a private state folder outside your project (`~/.local/state/stanch/`), and the report and agent files in `.stanch/`. Delete the project's folder in the state folder to reset that memory. Fixes can also create a branch and a sibling worktree.
3. Claude sends the project content it reads to Anthropic under your Claude terms. Dependency checks can contact your npm registry, registry.npmjs.org by default, and api.osv.dev. Trivy can fetch advisories from ghcr.io and mirror.gcr.io. See [what leaves your computer](docs/reference.md#what-leaves-the-computer). Nothing goes to us.
4. The hosts the plugin declares, including registry.npmjs.org, are in `network.hosts` of `.claude-plugin/plugin.json`.

## Status and limits

1. Stanch reads project files and git history. It cannot inspect your running app's settings or environment. It does not attack your app, and runs its code only if you type [`stanch gate`](docs/reference.md#the-release-gate).
2. Stanch can review 14 languages, and 8 are tested. See the [language table](docs/languages.md) for coverage.
3. On 8 test apps we made ourselves, a full check caught about 9 of every 10 planted bugs. Real bugs are harder to find, and we have not measured real apps yet. See [the results](docs/results.md).
4. A go means the check finished without a blocker. AI review can miss things and can be wrong.

## Updating

Run this, then restart Claude Code. Or turn on auto-update once, under `/plugin` in the Marketplaces tab.

```sh
claude plugin update stanch@stanch
```

## Docs

The [reference](docs/reference.md) covers every command, the [FAQ](docs/faq.md) answers common questions, and [what it checks](docs/checks.md), [results](docs/results.md), [architecture](docs/architecture.md), [security](SECURITY.md) and the [changelog](CHANGELOG.md) cover the rest.

## Help and license

Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.
Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.
Built your app in Lovable, Bolt or v0 and cannot run plugins? Send us the repository link and we will run the check for you.

We welcome help. See [CONTRIBUTING.md](CONTRIBUTING.md). Stanch is Apache-2.0. See [LICENSE](LICENSE).

Built by [Yateesh R](https://github.com/yatysh), founder of [Nyladic Labs](https://nyladic.com).
