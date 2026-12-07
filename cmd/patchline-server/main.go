// patchline-server serves the patchline API.
//
// Configuration is by environment variable:
//
//	PATCHLINE_ADMIN_TOKEN  required; the root token of the admin API
//	PATCHLINE_ADDR         listen address (default ":8080")
//	PATCHLINE_DATA_DIR     where state and blobs live (default "./data")
//	PATCHLINE_PUBLIC_URL   base URL devices download from (default: request host)
package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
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
	api := server.New(st, token, os.Getenv("PATCHLINE_PUBLIC_URL"))
	srv := &http.Server{
		Addr:              addr,
		Handler:           api.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Event counters are kept in memory and written out here.
	go func() {
		tick := time.NewTicker(5 * time.Second)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				api.FlushStats()
				if err := st.Flush(); err != nil {
					log.Printf("flush: %v", err)
				}
			}
		}
	}()

	drained := make(chan struct{})
	go func() {
		defer close(drained)
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		srv.Shutdown(shutdown)
	}()

	log.Printf("patchline-server listening on %s", addr)
	if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
	<-drained // requests in flight have finished
	api.FlushStats()
	if err := st.Flush(); err != nil {
		log.Fatalf("flush: %v", err)
	}
	log.Print("stopped")
}
