//go:build unix

package config

import (
	"errors"
	"os"
	"syscall"
)

// lockRuntimeCache takes an exclusive advisory lock on a file beside the
// runtime cache, so that only one hook process re-detects at a time. When
// wait is false and another process holds the lock it returns busy instead of
// blocking. The lock is released by calling unlock, or by the kernel if the
// process exits first, so a crashed detection never wedges later ones. ok is
// false when the lock file could not be opened or locked for any other
// reason; callers then proceed without it.
func lockRuntimeCache(cachePath string, wait bool) (unlock func(), busy, ok bool) {
	f, err := os.OpenFile(cachePath+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, false
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	for {
		err = syscall.Flock(int(f.Fd()), how)
		if !errors.Is(err, syscall.EINTR) {
			break
		}
	}
	if err != nil {
		f.Close()
		return nil, errors.Is(err, syscall.EWOULDBLOCK), false
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, false, true
}
