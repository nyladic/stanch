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

// A reflected origin held in a variable first: the most common Go form (found on a real run, which the one-line corpus case missed).
const REFLECTED: Record<string, Record<string, string>> = {
  'Go net/http variable': { 'internal/middleware/cors.go': 'package middleware\n\nimport "net/http"\n\nfunc CORS(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\tif origin := r.Header.Get("Origin"); origin != "" {\n\t\t\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\t\t\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n\t\t}\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\n' },
  'gin variable': { 'mw/cors.go': 'package mw\n\nimport "github.com/gin-gonic/gin"\n\nfunc CORS() gin.HandlerFunc {\n\treturn func(c *gin.Context) {\n\t\torigin := c.GetHeader("Origin")\n\t\tc.Header("Access-Control-Allow-Origin", origin)\n\t\tc.Header("Access-Control-Allow-Credentials", "true")\n\t\tc.Next()\n\t}\n}\n' },
  'echo variable': { 'mw/cors.go': 'package mw\n\nimport "github.com/labstack/echo/v4"\n\nfunc CORS(next echo.HandlerFunc) echo.HandlerFunc {\n\treturn func(c echo.Context) error {\n\t\torigin := c.Request().Header.Get("Origin")\n\t\tc.Response().Header().Set("Access-Control-Allow-Origin", origin)\n\t\tc.Response().Header().Set("Access-Control-Allow-Credentials", "true")\n\t\treturn next(c)\n\t}\n}\n' },
  'chi variable': { 'mw/cors.go': 'package mw\n\nimport ("net/http"; "github.com/go-chi/chi/v5")\n\nvar _ = chi.NewRouter\n\nfunc CORS(next http.Handler) http.Handler {\n\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\torigin := r.Header.Get("Origin")\n\t\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\t\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n\t\tnext.ServeHTTP(w, r)\n\t})\n}\n' },
  'Flask variable': { 'app.py': 'from flask import Flask, request\napp = Flask(__name__)\n\n@app.after_request\ndef cors(resp):\n    origin = request.headers.get("Origin")\n    resp.headers["Access-Control-Allow-Origin"] = origin\n    resp.headers["Access-Control-Allow-Credentials"] = "true"\n    return resp\n' },
};
for (const [name, files] of Object.entries(REFLECTED)) {
  test(`cors: a reflected request origin held in a variable, ${name}, with credentials is high and certain`, () => {
    const g = run(files);
    assert.equal(g.length, 1, `${name} is reported once`);
    assert.equal(g[0]!.check, 'config.cors_any_origin');
    assert.equal(g[0]!.severity, 'high');
    assert.equal(g[0]!.confidence, 'certain');
  });
}

test('cors: a request origin checked against an allow list before it is set is not flagged', () => {
  const lookalikes: Record<string, Record<string, string>> = {
    'Go map allow list': { 'cors.go': 'package mw\n\nimport "net/http"\n\nvar allowed = map[string]bool{"https://app.example.com": true}\n\nfunc CORS(w http.ResponseWriter, r *http.Request) {\n\torigin := r.Header.Get("Origin")\n\tif allowed[origin] {\n\t\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\t\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n\t}\n}\n' },
    'Go slices.Contains': { 'cors.go': 'package mw\n\nimport ("net/http"; "slices")\n\nfunc CORS(w http.ResponseWriter, r *http.Request, trusted []string) {\n\tif origin := r.Header.Get("Origin"); slices.Contains(trusted, origin) {\n\t\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\t\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n\t}\n}\n' },
    'gin allow list': { 'cors.go': 'package mw\n\nimport "github.com/gin-gonic/gin"\n\nfunc CORS(c *gin.Context, allowedOrigins map[string]bool) {\n\torigin := c.GetHeader("Origin")\n\tif !allowedOrigins[origin] {\n\t\treturn\n\t}\n\tc.Header("Access-Control-Allow-Origin", origin)\n\tc.Header("Access-Control-Allow-Credentials", "true")\n}\n' },
    'a fixed value': { 'cors.go': 'package mw\n\nimport "net/http"\n\nfunc CORS(w http.ResponseWriter, r *http.Request) {\n\torigin := "https://app.example.com"\n\tw.Header().Set("Access-Control-Allow-Origin", origin)\n\tw.Header().Set("Access-Control-Allow-Credentials", "true")\n}\n' },
  };
  for (const [name, files] of Object.entries(lookalikes)) assert.deepEqual(run(files), [], name);
});
