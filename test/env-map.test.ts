import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

const READERS: Record<string, [string, string]> = {
  'main.go': ['GO_VAR', 'package main\n\nimport "os"\n\nfunc f() { _ = os.Getenv("GO_VAR"); _, _ = os.LookupEnv("GO_LOOKUP") }\n'],
  'app.rb': ['RB_VAR', 'x = ENV["RB_VAR"]\ny = ENV.fetch("RB_FETCH", "d")\nz = ENV[\'RB_SINGLE\']\n'],
  'index.php': ['PHP_VAR', '<?php\n$a = getenv("PHP_VAR");\n$b = $_ENV[\'PHP_ENV\'];\n$c = env(\'PHP_LARAVEL\');\n$d = $_SERVER["PHP_SERVER"];\n'],
  'App.java': ['JAVA_VAR', 'class A { String a = System.getenv("JAVA_VAR"); }\n'],
  'App.kt': ['KT_VAR', 'val a = System.getenv("KT_VAR")\n'],
  'App.scala': ['SCALA_VAR', 'val a = sys.env("SCALA_VAR")\nval b = sys.env.get("SCALA_GET")\n'],
  'App.cs': ['CS_VAR', 'var a = Environment.GetEnvironmentVariable("CS_VAR");\n'],
  'main.rs': ['RS_VAR', 'fn f() { let a = std::env::var("RS_VAR"); let b = env::var_os("RS_OS"); let c = env!("RS_MACRO"); let d = dotenv::var("RS_DOTENV"); }\n'],
  'App.swift': ['SWIFT_VAR', 'let a = ProcessInfo.processInfo.environment["SWIFT_VAR"]\nlet b = getenv("SWIFT_GETENV")\n'],
  'main.dart': ['DART_VAR', "final a = Platform.environment['DART_VAR'];\nfinal b = dotenv.env['DART_DOTENV'];\nconst c = String.fromEnvironment('DART_DEFINE');\nfinal d = dotenv.get('DART_GET');\n"],
  'app.ex': ['EX_VAR', 'a = System.get_env("EX_VAR")\nb = System.fetch_env!("EX_FETCH")\n'],
  'main.c': ['C_VAR', '#include <stdlib.h>\nchar *a = getenv("C_VAR");\n'],
  'main.cpp': ['CPP_VAR', 'auto a = std::getenv("CPP_VAR");\n'],
  'deno.ts': ['DENO_VAR', 'const a = Deno.env.get("DENO_VAR");\nconst b = Bun.env.BUN_VAR;\n'],
};

test('env map: every language reads its standard env readers', () => {
  const files: Record<string, string> = { '.env': 'DECLARED_ONLY=1\nGO_VAR=x\n' };
  for (const [file, [, text]] of Object.entries(READERS)) files[file] = text;
  const res: Raw = scan(repo(files), { audit: false, history: false });
  const env = new Map<string, Raw>(res.map.env.map((e: Raw) => [e.name, e]));
  const extra: Record<string, string> = { 'app.rb': 'RB_FETCH', 'index.php': 'PHP_ENV', 'App.scala': 'SCALA_GET', 'main.rs': 'RS_OS', 'App.swift': 'SWIFT_GETENV', 'main.dart': 'DART_DOTENV', 'app.ex': 'EX_FETCH', 'deno.ts': 'BUN_VAR' };
  for (const [file, [name]] of Object.entries(READERS)) {
    assert.ok(env.get(name)?.uses.some((u: Raw) => u.file === file && u.line >= 1), `${name} read in ${file}`);
    if (extra[file]) assert.ok(env.get(extra[file])?.uses.some((u: Raw) => u.file === file), `${extra[file]} read in ${file}`);
  }
  for (const name of ['RB_SINGLE', 'PHP_LARAVEL', 'PHP_SERVER', 'RS_MACRO', 'RS_DOTENV', 'DART_DEFINE', 'DART_GET', 'GO_LOOKUP']) assert.ok(env.has(name), `${name} is in the map`);
  assert.equal(env.get('GO_VAR')?.declared, true);
  assert.equal(env.get('DECLARED_ONLY')?.declared, true);
  assert.equal(env.get('DECLARED_ONLY')?.uses.length, 0);
});

test('env map: lookalikes are not env reads', () => {
  const res: Raw = scan(repo({ 'a.go': 'package a\n\nfunc f() { Getenv("NOT_OS"); myos.Getenv2("NOPE") }\n', 'a.rb': 'ENVIRONMENT["NOPE_RB"]\n', 'a.php': '<?php\n$x = my_getenv_x("NOPE_PHP");\n' }), { audit: false, history: false });
  const names = res.map.env.map((e: Raw) => e.name);
  for (const n of ['NOPE', 'NOPE_RB', 'NOPE_PHP']) assert.ok(!names.includes(n), n);
});
