package memory

import (
	"context"
	"strings"
	"time"
	"uuid"

	"github.com/ralvarezdev/identity/v2/auth"
)

// SaveBackupCodes implements auth.BackupCodeStore: the hashes replace every
// code userID had, in one step, so re-running a pending setup never
// accumulates stale codes.
func (s *Store) SaveBackupCodes(_ context.Context, userID string, hashes []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	codes := make([]auth.BackupCode, len(hashes))
	for i, hash := range hashes {
		codes[i] = auth.BackupCode{ID: uuid.NewV7().String(), UserID: userID, Hash: hash}
	}
	s.backupCodes[userID] = codes

	return nil
}

// CountLegacyBackupCodes implements auth.LegacyBackupCodeCounter. The in-memory
// store has no pools, so it counts every code it holds.
func (s *Store) CountLegacyBackupCodes(_ context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	n := 0
	for _, codes := range s.backupCodes {
		for _, c := range codes {
			if !strings.HasPrefix(c.Hash, "h3:v") {
				n++
			}
		}
	}

	return n, nil
}

// FindBackupCodeByHash implements auth.BackupCodeStore.
func (s *Store) FindBackupCodeByHash(_ context.Context, userID, hash string) (auth.BackupCode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, c := range s.backupCodes[userID] {
		if c.Hash == hash {
			return c, nil
		}
	}

	return auth.BackupCode{}, auth.ErrNotFound
}

// MarkBackupCodeUsed implements auth.BackupCodeStore: only an unused code can
// be consumed, so two attempts with one code cannot both succeed.
func (s *Store) MarkBackupCodeUsed(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	for userID, codes := range s.backupCodes {
		for i, c := range codes {
			if c.ID != id {
				continue
			}
			if c.UsedAt != nil {
				return auth.ErrBackupCodeInvalid
			}
			now := time.Now()
			c.UsedAt = &now
			codes[i] = c
			s.backupCodes[userID] = codes

			return nil
		}
	}

	return auth.ErrBackupCodeInvalid
}

// DeleteAllBackupCodes implements auth.BackupCodeStore.
func (s *Store) DeleteAllBackupCodes(_ context.Context, userID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.backupCodes, userID)

	return nil
}
