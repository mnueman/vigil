package main

import (
	"database/sql"
	"log"
	"net/http"
	"os"
	"time"

	_ "github.com/mattn/go-sqlite3"

	"github.com/acme/notes/internal/api"
	"github.com/acme/notes/internal/auth"
	"github.com/acme/notes/internal/store"
	"github.com/acme/notes/internal/webhook"
)

func main() {
	db, err := sql.Open("sqlite3", envOr("NOTES_DB", "notes.db"))
	if err != nil {
		log.Fatalf("open db: %v", err)
	}
	defer db.Close()

	st := store.New(db)
	if err := st.Migrate(); err != nil {
		log.Fatalf("migrate: %v", err)
	}

	verifier, err := auth.NewVerifier([]byte(os.Getenv("NOTES_JWT_SECRET")))
	if err != nil {
		log.Fatalf("auth: %v", err)
	}

	srv := api.NewServer(st, envOr("NOTES_FILES", "./data/files"), webhook.New(os.Getenv("NOTES_WEBHOOK_URL")))
	mux := http.NewServeMux()
	srv.Routes(mux, verifier)

	s := &http.Server{
		Addr:              envOr("NOTES_ADDR", ":8080"),
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
	}
	log.Printf("listening on %s", s.Addr)
	log.Fatal(s.ListenAndServe())
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
