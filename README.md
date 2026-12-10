<p align="center"><img src="assets/icon.png" alt="Stanch" width="64" height="64"></p>

<h1 align="center">Stanch</h1>

<p align="center">A launch check for apps built with AI.</p>

<p align="center">
<a href="LICENSE"><img alt="License Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-blue"></a>
<img alt="Version 0.3.0" src="https://img.shields.io/badge/version-0.3.0-informational">
<a href="https://github.com/nyladic/stanch/actions/workflows/test.yml"><img alt="CI" src="https://github.com/nyladic/stanch/actions/workflows/test.yml/badge.svg"></a>
</p>

Stanch checks an app before you launch it. It looks for leaked keys, open databases, unchecked admin routes and broken customer flows, then explains findings plainly. Stanch is a free, open source Claude Code plugin and is still early.

We tested it on 8 sealed apps of our own, with 133 planted bugs and 62 decoys. A separate agent scored them. Stanch alone caught 92.5 percent, Codex alone 88 percent, and both together 97 percent. See [the full results and method](docs/results.md).

![A Stanch report on go-app, a made-up test app](assets/report.png)

## Install

Needs Claude Code and Node 20 or newer. Run `node --version` to check. Get Node from [nodejs.org](https://nodejs.org) if needed. Enter these commands in Claude Code.

```text
/plugin marketplace add nyladic/stanch
```

```text
/plugin install stanch@stanch
```

## First run

1. Open Claude Code inside the project you want to check.
2. Run the check. It is light by default and never gives a go. See [light and full modes](docs/reference.md#light-and-full-modes).

   ```text
   /stanch:check
   ```

3. Read the verdict and the "Fix these first" list. Replace `YOUR-ID` with an eligible id from your report. Rotate leaked keys by hand. See the [fix flow](docs/reference.md#the-fix-flow) for what it refuses. Lowercase ids work too.

   ```text
   /stanch:fix YOUR-ID
   ```

See the [reference](docs/reference.md#re-check-estimate-and-progress) for `estimate`, `stanch progress`, `/stanch:check full yes` and `/stanch:check recheck`.

## Done check

An AI can say "done" when a feature is not connected to anything. Run `/stanch:done` once to make a `PROMISES.md`, a plain list of what your app must do. After that, when Claude says it is done, Stanch has a fresh agent check the list against the code and Claude shows you what is unwired. It runs at most once per change and uses your own Claude plan. The app is not run, so it never says a feature works. Delete `PROMISES.md` to turn it off. [How it works](docs/done-check.md).

![Claude says done, then Stanch checks the list and finds eight unwired features](docs/done-check.gif)

A replay of a real run on a test app with eight hidden faults, sped up. Without Stanch the same task mentioned one of the eight.

## Works with our other tools

Nyladic Labs makes three tools that work together.

1. Tabstop keeps where each project stopped, across your Claude Code and Codex sessions.
2. Connect brings Tabstop's state, and the files you allow, into claude.ai and ChatGPT.
3. Stanch checks an app before you launch it.

You are reading about Stanch. Writing findings into Tabstop notes is planned, and it is not built yet. Stanch works on its own.

## Privacy

1. Stanch reads your project files and git history, on your machine.
2. Stanch keeps its findings memory in a private state folder outside your project (`~/.local/state/stanch/`), and the report and agent files in `.stanch/`. Delete the project's folder in the state folder to reset that memory. Fixes can also create a branch and a sibling worktree.
3. Claude sends the project content it reads to Anthropic under your Claude terms. Dependency checks can contact your npm registry, registry.npmjs.org by default, and api.osv.dev. Trivy can fetch advisories from ghcr.io and mirror.gcr.io. See [what leaves your computer](docs/reference.md#what-leaves-the-computer). Nothing goes to us.
4. The hosts the plugin declares, including registry.npmjs.org, are in `network.hosts` of `.claude-plugin/plugin.json`.

## Status and limits

1. Stanch reads project files and git history. It cannot inspect your running app's settings or environment. It does not run or attack your app.
2. Stanch can review 14 languages, and 8 are tested. See the [language table](docs/languages.md) for coverage.
3. The benchmark apps are our own, and planted bugs are blunter than real ones. We have no study on real apps yet.
4. A go means the check finished without a blocker. AI review can miss things and can be wrong.

## Updating

Turn on auto-update once. Run `/plugin` and open the Marketplaces tab. Choose the `stanch` marketplace and turn it on. Or update by hand, then restart Claude Code.

```sh
claude plugin update stanch@stanch
```

The About section of the report says which version ran. Changes are in [CHANGELOG.md](CHANGELOG.md).

## Docs

1. The [reference](docs/reference.md) covers commands and files.
2. The [architecture](docs/architecture.md) explains how a run works.
3. [What it checks](docs/checks.md) describes the problems Stanch looks for.
4. [Results](docs/results.md) gives the benchmark tables and method.
5. Read the [FAQ](docs/faq.md) and [security policy](SECURITY.md).

## Help and license

Stanch is free and runs on your own Claude. Most of this you can fix yourself, and /stanch:fix helps.
Stuck on anything, a key to rotate, a dashboard setting, a fix that will not pass? Write to hello@nyladic.com. A person reads every message and replies within two days.
Built your app in Lovable, Bolt or v0 and cannot run plugins? Send us the repository link and we will run the check for you.

We welcome help. See [CONTRIBUTING.md](CONTRIBUTING.md). Stanch is Apache-2.0. See [LICENSE](LICENSE).

Built by [Yateesh R](https://github.com/yatysh), founder of [Nyladic Labs](https://nyladic.com).
