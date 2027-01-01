package secrets

import (
	"encoding/json"
	"errors"
	"fmt"
	"sync"
)

var ErrInvalidReleaseContents = errors.New("confidential secret release contents are invalid")

// Store holds what a gateway starts with: Control's settings and the secrets that only this boot
// could open.
type Store struct {
	mu      sync.RWMutex
	secrets map[string]Secret
	closed  bool
}

type Secret struct {
	Name  string
	Value []byte
}

var requiredSecretNames = []string{
	"API_KEY_PEPPER",
	"BYOK_ENCRYPTION_SECRET",
	"DATABASE_SCHEMA",
	"DATABASE_URL",
	"INFERENCE_TOKEN_KEY",
}

func NewStore() *Store {
	return &Store{secrets: map[string]Secret{}}
}

// InstallBoot takes the settings and the opened secrets, a JSON object of values by name, exactly
// once. Renewal never calls this method; changing either requires a new boot. A name in both is a
// mistake, and which of the two values counts must not depend on their order.
func (s *Store) InstallBoot(settings map[string]string, opened []byte) error {
	if s == nil {
		return fmt.Errorf("%w: secret store is nil", ErrInvalidReleaseContents)
	}
	var sealed map[string]string
	if err := json.Unmarshal(opened, &sealed); err != nil {
		// The decoder's error can quote the secrets.
		return fmt.Errorf("%w: secrets are not values by name", ErrInvalidReleaseContents)
	}
	next := make(map[string]Secret, len(settings)+len(sealed))
	installed := false
	defer func() {
		if !installed {
			for _, secret := range next {
				clear(secret.Value)
			}
		}
	}()
	for _, values := range []map[string]string{settings, sealed} {
		for name, value := range values {
			if !validName(name) || value == "" {
				return fmt.Errorf("%w: a name or value is invalid", ErrInvalidReleaseContents)
			}
			if _, exists := next[name]; exists {
				return fmt.Errorf("%w: %s is both a setting and a secret", ErrInvalidReleaseContents, name)
			}
			next[name] = Secret{Name: name, Value: []byte(value)}
		}
	}
	for _, name := range requiredSecretNames {
		if _, ok := next[name]; !ok {
			return fmt.Errorf("%w: %s is missing", ErrInvalidReleaseContents, name)
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || len(s.secrets) > 0 {
		return fmt.Errorf("%w: runtime configuration is already installed; replace the guest to apply changes", ErrInvalidReleaseContents)
	}
	s.secrets = next
	installed = true
	return nil
}

func validName(name string) bool {
	if name == "" || name[0] < 'A' || name[0] > 'Z' {
		return false
	}
	for _, c := range []byte(name) {
		if !(c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_') {
			return false
		}
	}
	return true
}

// Close erases owned plaintext after request processing and finalization finish.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, secret := range s.secrets {
		clear(secret.Value)
	}
	s.secrets = nil
	s.closed = true
}

func (s *Store) Ready() bool {
	if s == nil {
		return false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, name := range requiredSecretNames {
		if _, ok := s.secrets[name]; !ok {
			return false
		}
	}
	return true
}

func (s *Store) Get(name string) (Secret, bool) {
	if s == nil {
		return Secret{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	secret, ok := s.secrets[name]
	if !ok {
		return Secret{}, false
	}
	secret.Value = append([]byte(nil), secret.Value...)
	return secret, true
}
