package webauthn

import (
	"errors"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"passkey/internal/config"
	"passkey/internal/store"
)

type Service struct {
	wa    *webauthn.WebAuthn
	users store.UserStore
}

func NewService(cfg config.Config, users store.UserStore) (*Service, error) {
	wa, err := webauthn.New(&webauthn.Config{
		RPDisplayName: cfg.RPDisplayName,
		RPID:          cfg.RPID,
		RPOrigins:     cfg.RPOrigins,
	})
	if err != nil {
		return nil, err
	}

	return &Service{
		wa:    wa,
		users: users,
	}, nil
}

func (s *Service) BeginRegistration(user webauthn.User) (*protocol.CredentialCreation, *webauthn.SessionData, error) {
	opts := []webauthn.RegistrationOption{
		webauthn.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		webauthn.WithExclusions(webauthn.Credentials(user.WebAuthnCredentials()).CredentialDescriptors()),
		webauthn.WithExtensions(map[string]any{"credProps": true}),
	}

	return s.wa.BeginMediatedRegistration(user, protocol.MediationDefault, opts...)
}

func (s *Service) FinishRegistration(user webauthn.User, sessionData *webauthn.SessionData, r *http.Request) (*webauthn.Credential, error) {
	return s.wa.FinishRegistration(user, *sessionData, r)
}

func (s *Service) BeginLogin() (*protocol.CredentialAssertion, *webauthn.SessionData, error) {
	return s.wa.BeginDiscoverableMediatedLogin(protocol.MediationDefault)
}

func (s *Service) FinishPasskeyLogin(sessionData *webauthn.SessionData, r *http.Request) (webauthn.User, *webauthn.Credential, error) {
	return s.wa.FinishPasskeyLogin(s.loadUserByHandle, *sessionData, r)
}

func (s *Service) loadUserByHandle(rawID, userHandle []byte) (webauthn.User, error) {
	user, ok := s.users.GetByID(userHandle)
	if !ok {
		return nil, errors.New("user not found")
	}

	return user, nil
}
