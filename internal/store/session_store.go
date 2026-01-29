package store

import (
	"crypto/rand"
	"encoding/base64"
	"io"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
)

type SessionType string

const (
	SessionRegister SessionType = "register"
	SessionLogin    SessionType = "login"
)

type Session struct {
	ID        string
	Type      SessionType
	Username  string
	Data      *webauthn.SessionData
	CreatedAt time.Time
}

type SessionStore interface {
	Save(session *Session) (string, error)
	Get(id string) (*Session, bool)
	Delete(id string)
}

type MemorySessionStore struct {
	mu       sync.RWMutex
	sessions map[string]*Session
}

func NewMemorySessionStore() *MemorySessionStore {
	return &MemorySessionStore{
		sessions: make(map[string]*Session),
	}
}

func (s *MemorySessionStore) Save(session *Session) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if session.ID == "" {
		id, err := newSessionID(32)
		if err != nil {
			return "", err
		}
		session.ID = id
	}
	if session.CreatedAt.IsZero() {
		session.CreatedAt = time.Now()
	}

	s.sessions[session.ID] = session
	return session.ID, nil
}

func (s *MemorySessionStore) Get(id string) (*Session, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	session, ok := s.sessions[id]
	return session, ok
}

func (s *MemorySessionStore) Delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.sessions, id)
}

func newSessionID(size int) (string, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
