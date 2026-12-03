<p align="center"><img src="assets/icon.png" alt="Stanch" width="64" height="64"></p>

<h1 align="center">Stanch</h1>

<p align="center">A launch check for apps built with AI.</p>

<p align="center">
<a href="LICENSE"><img alt="License Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
<img alt="Version 0.2.1" src="https://img.shields.io/badge/version-0.2.1-informational">
<a href="https://github.com/nyladic/stanch/actions/workflows/test.yml"><img alt="CI" src="https://github.com/nyladic/stanch/actions/workflows/test.yml/badge.svg"></a>
</p>

Stanch checks an app before you launch it. It finds leaked keys, open databases, unchecked admin routes and broken customer flows, and explains each in plain words. It is a free, open source plugin for Claude Code, and still early.

We tested it on 8 sealed apps of our own, with 133 planted bugs and 62 decoys. A separate agent scored them. Stanch alone caught 92.5 percent, Codex alone 88 percent, and both together 97 percent. See [the full results and method](docs/results.md).

![A Stanch report on go-app, a made-up test app](assets/report.png)

## Install

Needs Claude Code and Node 20 or newer. Run `node --version` to check, and get Node from [nodejs.org](https://nodejs.org) if it is missing. Type these in Claude Code.

```text
/plugin marketplace add nyladic/stanch
```

```text
/plugin install stanch@stanch
```

## First run

1. Open Claude Code inside the project you want to check.
2. Run the check. It is light by default, so it reads the riskiest files and never gives a go.

   ```text
   /stanch:check
   ```

3. Read the verdict and the "Fix these first" list. Replace `S-005` with an id from your report. Fix refuses secrets, protected files and files with uncommitted changes, so rotate keys by hand. A fix goes on its own branch, and lowercase ids work too.

   ```text
   /stanch:fix S-005
   ```

Run `/stanch:check full` to read every planned file. It prints an estimate first and a `stanch progress` line per batch. `/stanch:check full yes` skips the plan question for CI. Run `/stanch:check recheck` to review changed files and the files that import them. It needs an earlier full check, or it runs one. If over a third of planned files changed, or the scan plan changed, it runs no AI passes and asks for a full check. Modes are in the [reference](docs/reference.md).

## Works with our other tools

Nyladic Labs makes three tools that work together.

1. Tabstop keeps where each project stopped, across your Claude Code and Codex sessions.
2. Connect brings Tabstop's state, and the files you allow, into claude.ai and ChatGPT.
3. Stanch checks an app before you launch it.

You are reading about Stanch. Writing findings into Tabstop notes is planned, and it is not built yet. Stanch works on its own.

## Privacy

1. Stanch reads your project files and git history, on your machine.
2. It writes `.stanch/` in your project. Delete it to reset. `/stanch:fix` also makes a git branch and a worktree folder.
3. Claude sends the code it reads to Anthropic, under your own Claude terms. `npm audit` sends package names and versions to your npm registry. With osv-scanner installed they also go to api.osv.dev. Trivy, if installed, fetches advisories from ghcr.io and mirror.gcr.io. Nothing goes to us.
4. The hosts the plugin declares, including registry.npmjs.org, are in `network.hosts` of `.claude-plugin/plugin.json`.

## Status and limits

1. Stanch reads code only. It cannot see your dashboards, hosting settings or live variables, and it does not run or attack your app.
2. It reads 14 languages and 8 are tested. See the [language table](docs/languages.md) for which pass the bar.
3. The benchmark apps are our own, and planted bugs are blunter than real ones. We have no study on real apps yet.
4. A clean result means Stanch found nothing in what it could see. AI review can miss things and can be wrong.

## Updating

Turn on auto-update once. Run `/plugin`, open the Marketplaces tab, choose the `stanch` marketplace and turn it on. Or update by hand, then restart Claude Code.

```sh
claude plugin update stanch@stanch
```

The About section of the report says which version ran. Changes are in [CHANGELOG.md](CHANGELOG.md).

## Docs

1. [Reference](docs/reference.md) for every command and file.
2. [Architecture](docs/architecture.md) for how a run works.
3. [What it checks](docs/checks.md) for the kinds of problems it finds.
4. [Results](docs/results.md) for the benchmark tables and method.
5. [Languages](docs/languages.md) for what each language gets.
6. [FAQ](docs/faq.md) and the [security policy](SECURITY.md).

## Help and license

Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.
Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.
Built your app in Lovable, Bolt or v0 and cannot run plugins? Send us the repository link and we will run the check for you.

We welcome help, see [CONTRIBUTING.md](CONTRIBUTING.md). Stanch is Apache-2.0, see [LICENSE](LICENSE).

Built by [Yateesh R](https://github.com/yatysh), founder of [Nyladic Labs](https://nyladic.com).
