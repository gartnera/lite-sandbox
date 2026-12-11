// Package testenv isolates tests from the user's environment.
package testenv

import "testing"

// IsolateCache redirects os.UserCacheDir on Linux and macOS.
func IsolateCache(t testing.TB) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("XDG_CACHE_HOME", dir)
	t.Setenv("HOME", dir)
}

// Project returns a fresh working directory separate from the isolated cache.
func Project(t testing.TB) string {
	t.Helper()
	IsolateCache(t)
	return t.TempDir()
}
