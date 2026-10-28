package identity

import (
	"context"
	"fmt"

	"github.com/ralvarezdev/identity/v2/auth"
	"github.com/ralvarezdev/identity/v2/user"
)

// legacyBackupCodeCounter is the auth service's report surface: how many stored
// backup codes are outside the keyring form.
type legacyBackupCodeCounter interface {
	CountLegacyBackupCodes(ctx context.Context) (int, error)
}

// plaintextTOTPSecretCounter is the user service's count of TOTP secrets that
// are not sealed.
type plaintextTOTPSecretCounter interface {
	CountPlaintextTOTPSecrets(ctx context.Context) (int, error)
}

// LegacyDataReport counts the stored values a newer format supersedes, so the
// retirement of the readers behind them is decided with data instead of a date.
type LegacyDataReport struct {
	// PasswordHashes is what PasswordHashReport returns: the pool's stored
	// hashes by algorithm, for the migration off bcrypt.
	PasswordHashes user.PasswordHashReport
	// PlaintextTOTPSecrets counts enabled TOTP secrets outside the enc:v<N>:
	// sealing: a deployment without a SecretBox has all of them, and one that
	// adopted it later still has the rows written before.
	PlaintextTOTPSecrets int
	// LegacyBackupCodes counts stored backup codes outside the keyring form
	// (h3:v<N>:): bare SHA-256 codes and the unversioned h2: pepper.
	LegacyBackupCodes int
}

// LegacyDataReport reports how much legacy data the pool still stores. Every
// count is optional store surface: the report returns auth.ErrUnsupported when
// the configured Accounts or authenticator cannot count one of them. Use it
// before removing a legacy reader; the readers themselves stay until the count
// reaches zero.
func (a *Service) LegacyDataReport(ctx context.Context) (LegacyDataReport, error) {
	hashes, err := a.PasswordHashReport(ctx)
	if err != nil {
		return LegacyDataReport{}, fmt.Errorf("app: legacy data report: %w", err)
	}
	totpCounter, ok := a.users.(plaintextTOTPSecretCounter)
	if !ok {
		return LegacyDataReport{}, fmt.Errorf("app: legacy data report: %w", auth.ErrUnsupported)
	}
	plaintext, err := totpCounter.CountPlaintextTOTPSecrets(ctx)
	if err != nil {
		return LegacyDataReport{}, fmt.Errorf("app: legacy data report: totp secrets: %w", err)
	}
	codeCounter, ok := a.authn.(legacyBackupCodeCounter)
	if !ok {
		return LegacyDataReport{}, fmt.Errorf("app: legacy data report: %w", auth.ErrUnsupported)
	}
	codes, err := codeCounter.CountLegacyBackupCodes(ctx)
	if err != nil {
		return LegacyDataReport{}, fmt.Errorf("app: legacy data report: backup codes: %w", err)
	}

	return LegacyDataReport{
		PasswordHashes:       hashes,
		PlaintextTOTPSecrets: plaintext,
		LegacyBackupCodes:    codes,
	}, nil
}
