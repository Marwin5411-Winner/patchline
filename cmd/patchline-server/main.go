// patchline-server serves the patchline API.
//
// Configuration is by environment variable:
//
//	PATCHLINE_ADMIN_TOKEN  required; bearer token for the admin API
//	PATCHLINE_ADDR         listen address (default ":8080")
//	PATCHLINE_DATA_DIR     where state and blobs live (default "./data")
//	PATCHLINE_PUBLIC_URL   base URL devices download from (default: request host)
package main

import (
	"log"
	"net/http"
	"os"
	"time"

	"patchline/internal/server"
	"patchline/internal/store"
)

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	token := os.Getenv("PATCHLINE_ADMIN_TOKEN")
	if len(token) < 16 {
		log.Fatal("PATCHLINE_ADMIN_TOKEN must be set to at least 16 characters")
	}
	st, err := store.Open(env("PATCHLINE_DATA_DIR", "./data"))
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	addr := env("PATCHLINE_ADDR", ":8080")
	srv := &http.Server{
		Addr:              addr,
		Handler:           server.New(st, token, os.Getenv("PATCHLINE_PUBLIC_URL")).Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}
	log.Printf("patchline-server listening on %s", addr)
	log.Fatal(srv.ListenAndServe())
}
