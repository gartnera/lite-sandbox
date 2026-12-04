//go:build !unix

package config

// lockRuntimeCache is a no-op where flock is unavailable: concurrent hook
// processes may then each re-detect an expired entry.
func lockRuntimeCache(string, bool) (unlock func(), busy, ok bool) {
	return nil, false, false
}
