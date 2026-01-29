package app

import (
	"github.com/gin-gonic/gin"

	"passkey/internal/config"
	"passkey/internal/handlers"
	"passkey/internal/store"
	"passkey/internal/webauthn"
)

func NewRouter(cfg config.Config) (*gin.Engine, error) {
	users := store.NewMemoryUserStore()
	sessions := store.NewMemorySessionStore()

	svc, err := webauthn.NewService(cfg, users)
	if err != nil {
		return nil, err
	}

	h := handlers.NewWebAuthnHandler(cfg, svc, users, sessions)

	router := gin.Default()
	if err := router.SetTrustedProxies(nil); err != nil {
		return nil, err
	}

	router.StaticFile("/", "web/index.html")
	router.StaticFile("/index.html", "web/index.html")

	api := router.Group("/webauthn")
	api.POST("/register/start", h.RegisterStart)
	api.POST("/register/finish", h.RegisterFinish)
	api.POST("/login/start", h.LoginStart)
	api.POST("/login/finish", h.LoginFinish)

	return router, nil
}
