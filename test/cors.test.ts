import test from 'node:test';
import assert from 'node:assert/strict';
import { scan } from '../src/scan.js';
import { repo, type Raw } from './helpers.js';

const run = (files: Record<string, string>): Raw[] => scan(repo({ 'README.md': '# x\n', ...files }), { audit: false, history: false }).scan.findings.filter((g) => g.check === 'config.cors_any_origin' || g.check === 'config.cors_credentials');
const only = (files: Record<string, string>): Raw[] => run(files).filter((g) => g.check === 'config.cors_any_origin');
const SIGN_IN = (ext: string, text: string): Record<string, string> => ({ [`auth_login.${ext}`]: text });

/** One true case per framework: any origin together with credentials is high and certain. */
const WITH_CREDENTIALS: Record<string, Record<string, string>> = {
  FastAPI: { 'app/main.py': 'from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n' },
  'FastAPI regex': { 'app/main.py': 'from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origin_regex=".*", allow_credentials=True)\n' },
  Flask: { 'app.py': 'from flask import Flask\nfrom flask_cors import CORS\napp = Flask(__name__)\nCORS(app, origins="*", supports_credentials=True)\n' },
  Django: { 'config/settings.py': 'INSTALLED_APPS = ["corsheaders"]\nCORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n' },
  gin: { 'main.go': 'package main\nimport ("github.com/gin-contrib/cors"; "github.com/gin-gonic/gin")\nfunc main() { r := gin.Default(); r.Use(cors.New(cors.Config{AllowAllOrigins: true, AllowCredentials: true})) }\n' },
  echo: { 'main.go': 'package main\nimport ("github.com/labstack/echo/v4"; "github.com/labstack/echo/v4/middleware")\nfunc main() { e := echo.New(); e.Use(middleware.CORSWithConfig(middleware.CORSConfig{AllowOrigins: []string{"*"}, AllowCredentials: true})) }\n' },
  chi: { 'main.go': 'package main\nimport ("github.com/go-chi/chi/v5"; "github.com/go-chi/cors")\nfunc main() { r := chi.NewRouter(); r.Use(cors.Handler(cors.Options{AllowedOrigins: []string{"*"}, AllowCredentials: true})) }\n' },
  'Go net/http reflect': { 'main.go': 'package main\nimport "net/http"\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tw.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\nfunc main() { http.HandleFunc("/x", h) }\n' },
  Rails: { 'config/initializers/cors.rb': 'Rails.application.config.middleware.insert_before 0, Rack::Cors do\n  allow do\n    origins "*"\n    resource "*", headers: :any, credentials: true\n  end\nend\n' },
  Laravel: { 'config/cors.php': "<?php\nreturn ['paths' => ['api/*'], 'allowed_origins' => ['*'], 'supports_credentials' => true];\n" },
  Spring: { 'src/Cfg.java': 'import org.springframework.web.servlet.config.annotation.CorsRegistry;\nclass Cfg { void m(CorsRegistry r) { r.addMapping("/**").allowedOriginPatterns("*").allowCredentials(true); } }\n' },
  Ktor: { 'src/Main.kt': 'import io.ktor.server.plugins.cors.routing.*\nfun Application.m() { install(CORS) { anyHost(); allowCredentials = true } }\n' },
  'ASP.NET': { 'Program.cs': 'var b = WebApplication.CreateBuilder(args);\nb.Services.AddCors(o => o.AddPolicy("p", p => p.AllowAnyOrigin().AllowCredentials()));\n' },
  'ASP.NET reflect': { 'Program.cs': 'var b = WebApplication.CreateBuilder(args);\nb.Services.AddCors(o => o.AddPolicy("p", p => p.SetIsOriginAllowed(_ => true).AllowCredentials()));\n' },
  axum: { 'src/main.rs': 'use axum::Router;\nuse tower_http::cors::{CorsLayer, Any};\nfn app() { let _ = CorsLayer::new().allow_origin(Any).allow_credentials(true); }\n' },
  actix: { 'src/main.rs': 'use actix_cors::Cors;\nfn c() { let _ = Cors::default().allow_any_origin().supports_credentials(); }\n' },
  Express: { 'server.js': 'const express = require("express");\nconst cors = require("cors");\nconst app = express();\napp.use(cors({ origin: "*", credentials: true }));\n' },
  Phoenix: { 'lib/web/endpoint.ex': 'defmodule Web.Endpoint do\n  plug CORSPlug, origin: "*", credentials: true\nend\n' },
};

for (const [name, files] of Object.entries(WITH_CREDENTIALS)) {
  test(`cors: ${name}, any origin with credentials is high and certain`, () => {
    const found = run(files);
    assert.ok(found.length >= 1, `${name} is reported`);
    const g = found[0]!;
    assert.ok(g.severity === 'high' || (name === 'Express' && g.check === 'config.cors_credentials'), `${name} severity ${g.severity}`);
    assert.equal(g.confidence, 'certain');
    assert.equal(new Set(found.map((x) => `${x.file}:${x.check}`)).size, found.length, 'no duplicate for one file');
  });
}

test('cors: the new check says its framework detection is a heuristic', () => {
  const g = only(WITH_CREDENTIALS['Django']!)[0]!;
  assert.match(g.title, /CORS allows any origin together with credentials/);
  assert.match(g.evidence + g.fix + g.title, /guessed|heuristic/i);
});

test('cors: any origin without credentials is medium and likely, and only on an app with a sign-in', () => {
  const noCreds = 'from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["*"])\n';
  assert.deepEqual(only({ 'app/main.py': noCreds }), [], 'a public API with no sign-in is not flagged');
  const withSignIn = only({ 'app/main.py': noCreds, ...SIGN_IN('py', 'from fastapi import Depends\ndef login(user=Depends(current_user)):\n    return user\n') });
  assert.equal(withSignIn.length, 1);
  assert.equal(withSignIn[0]!.severity, 'medium');
  assert.equal(withSignIn[0]!.confidence, 'likely');
});

test('cors: lookalikes are not flagged', () => {
  const lookalikes: Record<string, Record<string, string>> = {
    'a fixed allow list': { 'app/main.py': 'from fastapi import FastAPI\nfrom fastapi.middleware.cors import CORSMiddleware\napp = FastAPI()\napp.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)\n' },
    'localhost in dev config': { 'config/settings/dev.py': 'CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n', 'config/settings.py': 'CORS_ALLOWED_ORIGINS = ["http://localhost:3000"]\nCORS_ALLOW_CREDENTIALS = True\n' },
    'a comment': { 'main.go': 'package main\nimport "github.com/gin-gonic/gin"\n// cors.Config{AllowAllOrigins: true, AllowCredentials: true}\nfunc main() { gin.Default() }\n' },
    'a rails allow list': { 'config/initializers/cors.rb': 'Rack::Cors do\n  allow do\n    origins "https://app.example.com"\n    resource "*", credentials: true\n  end\nend\n' },
    'a test file': { 'tests/cors_test.py': 'from fastapi.middleware.cors import CORSMiddleware\napp.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)\n' },
  };
  for (const [name, files] of Object.entries(lookalikes)) assert.deepEqual(only(files), [], name);
});

test('cors: a file the older rule reports is not reported twice', () => {
  const found = run(WITH_CREDENTIALS['Express']!);
  assert.equal(found.length, 1);
  assert.equal(found[0]!.check, 'config.cors_credentials', 'the existing rule keeps its case');
});
