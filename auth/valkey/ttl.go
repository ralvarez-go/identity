package valkey

import "time"

// positiveTTL returns ttl rounded up to whole seconds (Valkey EX takes
// seconds, and EX 0 is an error), or def when ttl is not positive.
func positiveTTL(ttl, def time.Duration) time.Duration {
	if ttl <= 0 {
		ttl = def
	}
	d := ttl.Truncate(time.Second)
	if d < ttl {
		d += time.Second
	}
	return d
}
