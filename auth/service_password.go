package auth

import "fmt"

// HashPassword implements Authenticator.
func (s *Service) HashPassword(plain string) (string, error) {
	if len(plain) > s.maxPasswordBytes() {
		return "", ErrPasswordTooLong
	}
	h, err := s.hasher.Hash(plain)
	if err != nil {
		return "", fmt.Errorf("auth: hash password: %w", err)
	}
	return h, nil
}

// VerifyPassword implements Authenticator.
func (s *Service) VerifyPassword(plain, hash string) error {
	if err := s.hasher.Verify(plain, hash); err != nil {
		return fmt.Errorf("auth: verify password: %w", err)
	}
	return nil
}

// NeedsRehash implements Authenticator.
func (s *Service) NeedsRehash(hash string) bool {
	return s.hasher.NeedsRehash(hash)
}

// ValidatePasswordPolicy implements Authenticator. Lengths are measured in
// BYTES of the UTF-8 encoding, not characters, for both the minimum
// (Config.PasswordMinLen) and the hasher's limit (MaxPasswordBytes unless it
// implements PasswordLengthLimiter).
func (s *Service) ValidatePasswordPolicy(plain string) error {
	if len(plain) < s.cfg.PasswordMinLen {
		return ErrPasswordTooShort(s.cfg.PasswordMinLen)
	}
	if len(plain) > s.maxPasswordBytes() {
		return ErrPasswordTooLong
	}
	return nil
}

// maxPasswordBytes is the longest password the hasher handles faithfully.
func (s *Service) maxPasswordBytes() int {
	if l, ok := s.hasher.(PasswordLengthLimiter); ok {
		return l.MaxPasswordBytes()
	}

	return MaxPasswordBytes
}
