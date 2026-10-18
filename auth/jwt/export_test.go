package jwt

import "time"

// SetClock replaces the client's clock so tests can move time.
func (c *JWKSClient) SetClock(now func() time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = now
}
