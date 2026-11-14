package postgres

import (
	"time"
	"uuid"

	"github.com/jackc/pgx/v5/pgtype"

	"go.ralva.dev/lib/db/postgres"

	"go.ralva.dev/identity/v3/auth"
)

// optTime maps the zero time to SQL NULL.
func optTime(t time.Time) pgtype.Timestamptz {
	if t.IsZero() {
		return pgtype.Timestamptz{}
	}
	return postgres.Timestamptz(t)
}

func rowToRole(id, code, name string, description pgtype.Text) auth.Role {
	return auth.Role{ID: id, Code: code, Name: name, Description: postgres.TextPtr(description)}
}

func nullUUIDToStr(u pgtype.UUID) *string {
	if !u.Valid {
		return nil
	}
	s := uuid.UUID(u.Bytes).String()
	return &s
}
