package main

import "github.com/go-chi/chi/v5"

func routes() {
	r := chi.NewRouter()
	r.Get("/news", news)
	r.Post("/pay", authenticated(pay))
}
