package postgres

import (
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgtype"

	"github.com/ralvarezdev/pgkit"

	"github.com/ralvarezdev/identity/v2/auth"
)

// optTime maps the zero time to SQL NULL.
func optTime(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return pgkit.Timestamptz(t)
}

func rowToRole(id, code, name string, description pgtype.Text) auth.Role {
	return auth.Role{ID: id, Code: code, Name: name, Description: pgkit.TextPtr(description)}
}

func nullUUIDToStr(u pgtype.UUID) *string {
	if !u.Valid {
		return nil
	}
	s := uuid.UUID(u.Bytes).String()
	return &s
}
