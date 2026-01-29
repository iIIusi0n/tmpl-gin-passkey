package main

import (
	"log"

	"passkey/internal/app"
	"passkey/internal/config"
)

func main() {
	cfg := config.Load()

	router, err := app.NewRouter(cfg)
	if err != nil {
		log.Fatalf("failed to initialize app: %v", err)
	}

	log.Printf("passkey demo listening on %s", cfg.HTTPAddr)
	if err := router.Run(cfg.HTTPAddr); err != nil {
		log.Fatalf("server stopped: %v", err)
	}
}
