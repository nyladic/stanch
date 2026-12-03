# Languages

Stanch reads 14 languages and has tested 8 of them on sealed benchmark apps. SQL files are also AI-reviewed and are not counted as a language. Back to the [README](../README.md).

Stanch does not claim to cover every language. It says, per language, what it did, at three levels. Rule-checked means plain code rules ran, with no AI. AI-reviewed means an AI pass may read the files, with no parser behind it, so the quality varies with the language. Deep means Stanch has route and sign-in rules for a named framework. When coverage data exists and source files were found, the report shows a coverage table for your project, without the Full support column. It lists the first 40 source files no AI pass was planned to read, then a count of the rest. The full planned list is `scopePlan.notRead` in `.stanch/map.json`, and the report has a separate section for planned files an incomplete pass did not read.

## Full support

Full support is a measured bar. On the language's sealed test app, Stanch must give the right verdict, catch at least 75 percent of the planted problems and raise no hard false alarm. Only a language that passes is marked Full. The method is in [results](results.md).

1. Full means the language passed on a sealed app. These are JavaScript and TypeScript (web, Node and React Native), Python, Go, Java, PHP, Ruby, Rust and Dart with Flutter.
2. Read, not tested means Stanch reads and reviews the files but has no scored test app for the language yet. Treat these rows as a first pass.

## Table

The dependency files in the Rule-checked column are checked for advisories by osv-scanner, so those checks need it installed. Without it they are recorded as not run. The exceptions are the root package-lock.json, which npm audit checks first with osv-scanner as the fallback if it fails (nested package-lock.json files go to osv-scanner), and Package.resolved and Podfile.lock, which need Trivy.

| Language | Full support | Rule-checked | AI-reviewed | Deep framework rules |
| --- | --- | --- | --- | --- |
| JavaScript/TypeScript | Full | Secrets, settings, package-lock.json by npm audit, yarn.lock, pnpm-lock.yaml and bun.lock by osv-scanner (bun.lockb is not read) | Yes | Next.js or Vite with Supabase, Express routes |
| Python | Full | Secrets, settings, requirements.txt, poetry.lock, Pipfile.lock, pdm.lock, pylock.toml, uv.lock | Yes | FastAPI, Flask, Django |
| Go | Full | Secrets, settings, go.mod | Yes | net/http, gin, echo, chi |
| Java | Full | Secrets, settings, pom.xml, gradle.lockfile, Android checks | Yes | Spring |
| Kotlin | Read, not tested | Secrets, settings, pom.xml, gradle.lockfile, Android checks | Yes | Ktor, Spring |
| C# | Read, not tested | Secrets, settings, packages.lock.json, packages.config | Yes | ASP.NET |
| PHP | Full | Secrets, settings, composer.lock | Yes | Laravel |
| Ruby | Full | Secrets, settings, Gemfile.lock | Yes | Rails |
| Rust | Full | Secrets, settings, Cargo.lock | Yes | axum, actix |
| Swift | Read, not tested | Secrets, settings, iOS checks, Package.resolved and Podfile.lock only when Trivy is installed | Yes | Vapor |
| Dart | Full (with Flutter) | Secrets, settings, pubspec.lock, Flutter checks | Yes | None |
| Elixir | Read, not tested | Secrets, settings, mix.lock | Yes | Phoenix |
| Scala | Read, not tested | Secrets, settings, pom.xml, gradle.lockfile | Yes | None |
| C/C++ | Read, not tested | Secrets, settings, conan.lock | Yes | None |

Vendored, generated and build output folders are left out and listed as not checked. In a light check the planner picks files by factors such as entry points, route markers, mobile files, scan flags, SQL files, payment terms and risk words. A file none of these picks is not sent to an AI review, and is listed as not read.
