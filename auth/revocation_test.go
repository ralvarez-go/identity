package auth

import (
	"testing"
	"time"
)

func TestRevokedByEpoch(t *testing.T) {
	t.Parallel()

	now := time.Now().UTC()
	claims := Claims{IssuedAt: now}

	if claims.RevokedByEpoch(time.Time{}) {
		t.Error("a zero epoch must never revoke")
	}
	if !claims.RevokedByEpoch(now.Add(time.Second)) {
		t.Error("a token issued before the epoch must be revoked")
	}
	if claims.RevokedByEpoch(now.Add(-time.Second)) {
		t.Error("a token issued after the epoch must survive")
	}
	if (Claims{}).RevokedByEpoch(now) {
		t.Error("an unset IssuedAt must not revoke")
	}
}
