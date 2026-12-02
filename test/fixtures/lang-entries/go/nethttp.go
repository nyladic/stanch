package main

import "net/http"

func main() {
	http.HandleFunc("/ping", ping)
	http.HandleFunc("/admin", requireAuth(admin))
	http.ListenAndServe(":8080", nil)
}
