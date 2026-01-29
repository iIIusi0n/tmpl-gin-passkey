package store

import (
	"crypto/rand"
	"errors"
	"io"
	"sync"

	"github.com/go-webauthn/webauthn/webauthn"

	"passkey/internal/models"
)

var errUserNotFound = errors.New("user not found")

type UserStore interface {
	GetByUsername(username string) (*models.User, bool)
	GetByID(id []byte) (*models.User, bool)
	Save(user *models.User) error
	GetOrCreate(username, displayName string) (*models.User, bool, error)
	AddCredential(username string, cred webauthn.Credential) error
	UpdateCredentialByID(userID []byte, cred webauthn.Credential) (bool, error)
}

type MemoryUserStore struct {
	mu         sync.RWMutex
	byUsername map[string]*models.User
	byID       map[string]*models.User
}

func NewMemoryUserStore() *MemoryUserStore {
	return &MemoryUserStore{
		byUsername: make(map[string]*models.User),
		byID:       make(map[string]*models.User),
	}
}

func (s *MemoryUserStore) GetByUsername(username string) (*models.User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, ok := s.byUsername[username]
	return user, ok
}

func (s *MemoryUserStore) GetByID(id []byte) (*models.User, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	user, ok := s.byID[string(id)]
	return user, ok
}

func (s *MemoryUserStore) Save(user *models.User) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.byUsername[user.Name] = user
	s.byID[string(user.ID)] = user
	return nil
}

func (s *MemoryUserStore) GetOrCreate(username, displayName string) (*models.User, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if user, ok := s.byUsername[username]; ok {
		if displayName != "" && user.DisplayName != displayName {
			user.DisplayName = displayName
		}
		return user, false, nil
	}

	id, err := newRandomID(32)
	if err != nil {
		return nil, false, err
	}

	user := models.NewUser(id, username, displayName)
	s.byUsername[username] = user
	s.byID[string(user.ID)] = user

	return user, true, nil
}

func (s *MemoryUserStore) AddCredential(username string, cred webauthn.Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	user, ok := s.byUsername[username]
	if !ok {
		return errUserNotFound
	}

	user.AddCredential(cred)
	return nil
}

func (s *MemoryUserStore) UpdateCredentialByID(userID []byte, cred webauthn.Credential) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	user, ok := s.byID[string(userID)]
	if !ok {
		return false, errUserNotFound
	}

	updated := user.UpdateCredential(cred)
	return updated, nil
}

func newRandomID(size int) ([]byte, error) {
	buf := make([]byte, size)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, err
	}
	return buf, nil
}
