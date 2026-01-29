package handlers

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
	"passkey/internal/config"
	"passkey/internal/models"
	"passkey/internal/store"
	"passkey/internal/webauthn"
)

type WebAuthnHandler struct {
	cfg      config.Config
	svc      *webauthn.Service
	users    store.UserStore
	sessions store.SessionStore
}

type registerStartRequest struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
}

func NewWebAuthnHandler(cfg config.Config, svc *webauthn.Service, users store.UserStore, sessions store.SessionStore) *WebAuthnHandler {
	return &WebAuthnHandler{
		cfg:      cfg,
		svc:      svc,
		users:    users,
		sessions: sessions,
	}
}

func (h *WebAuthnHandler) RegisterStart(c *gin.Context) {
	var req registerStartRequest
	if err := c.ShouldBindJSON(&req); err != nil {
		h.respondError(c, http.StatusBadRequest, "invalid request body")
		return
	}

	username := strings.TrimSpace(req.Username)
	if username == "" {
		h.respondError(c, http.StatusBadRequest, "username is required")
		return
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = username
	}

	user, _, err := h.users.GetOrCreate(username, displayName)
	if err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to load user")
		return
	}

	creation, sessionData, err := h.svc.BeginRegistration(user)
	if err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to start registration")
		return
	}

	id, err := h.sessions.Save(&store.Session{
		Type:     store.SessionRegister,
		Username: user.Name,
		Data:     sessionData,
	})
	if err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to save session")
		return
	}

	h.setSessionCookie(c, id)
	c.JSON(http.StatusOK, creation)
}

func (h *WebAuthnHandler) RegisterFinish(c *gin.Context) {
	session, err := h.loadSession(c, store.SessionRegister)
	if err != nil {
		h.respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	user, ok := h.users.GetByUsername(session.Username)
	if !ok {
		h.respondError(c, http.StatusBadRequest, "user not found")
		return
	}

	credential, err := h.svc.FinishRegistration(user, session.Data, c.Request)
	if err != nil {
		h.respondError(c, http.StatusBadRequest, "unable to finish registration")
		return
	}

	if err := h.users.AddCredential(user.Name, *credential); err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to save credential")
		return
	}

	h.sessions.Delete(session.ID)
	c.JSON(http.StatusOK, gin.H{"status": "ok"})
}

func (h *WebAuthnHandler) LoginStart(c *gin.Context) {
	assertion, sessionData, err := h.svc.BeginLogin()
	if err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to start login")
		return
	}

	id, err := h.sessions.Save(&store.Session{
		Type: store.SessionLogin,
		Data: sessionData,
	})
	if err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to save session")
		return
	}

	h.setSessionCookie(c, id)
	c.JSON(http.StatusOK, assertion)
}

func (h *WebAuthnHandler) LoginFinish(c *gin.Context) {
	session, err := h.loadSession(c, store.SessionLogin)
	if err != nil {
		h.respondError(c, http.StatusBadRequest, err.Error())
		return
	}

	user, credential, err := h.svc.FinishPasskeyLogin(session.Data, c.Request)
	if err != nil {
		h.respondError(c, http.StatusBadRequest, "unable to finish login")
		return
	}

	modelUser, ok := user.(*models.User)
	if !ok {
		h.respondError(c, http.StatusInternalServerError, "unexpected user type")
		return
	}

	updated, err := h.users.UpdateCredentialByID(modelUser.ID, *credential)
	if err != nil {
		h.respondError(c, http.StatusInternalServerError, "unable to update credential")
		return
	}
	if !updated {
		h.respondError(c, http.StatusBadRequest, "credential not found")
		return
	}

	h.sessions.Delete(session.ID)
	c.JSON(http.StatusOK, gin.H{"status": "ok", "username": modelUser.Name})
}

func (h *WebAuthnHandler) loadSession(c *gin.Context, expectedType store.SessionType) (*store.Session, error) {
	id, err := c.Cookie(h.cfg.CookieName)
	if err != nil || id == "" {
		return nil, errors.New("session not found")
	}

	session, ok := h.sessions.Get(id)
	if !ok {
		return nil, errors.New("session not found")
	}

	if session.Type != expectedType {
		return nil, errors.New("session type mismatch")
	}

	if h.cfg.SessionTTL > 0 && time.Since(session.CreatedAt) > h.cfg.SessionTTL {
		h.sessions.Delete(id)
		return nil, errors.New("session expired")
	}

	return session, nil
}

func (h *WebAuthnHandler) setSessionCookie(c *gin.Context, id string) {
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(h.cfg.CookieName, id, int(h.cfg.SessionTTL.Seconds()), "/", "", h.cfg.CookieSecure, true)
}

func (h *WebAuthnHandler) respondError(c *gin.Context, status int, message string) {
	c.JSON(status, gin.H{"error": message})
}
