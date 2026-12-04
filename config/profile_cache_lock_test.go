//go:build unix

package config

import (
	"reflect"
	"testing"
	"time"
)

// expireEntry rewrites name's cache entry to have expired age ago.
func expireEntry(t *testing.T, name string, age time.Duration) {
	t.Helper()
	path := runtimeCachePath()
	cache := loadRuntimeCache(path)
	e, ok := cache.Entries[name]
	if !ok {
		t.Fatalf("no cache entry for %s", name)
	}
	e.ExpiresAt = time.Now().Add(-age)
	cache.Entries[name] = e
	saveRuntimeCache(path, cache)
}

// holdLock takes the re-detection lock as another hook process would.
func holdLock(t *testing.T) func() {
	t.Helper()
	unlock, _, ok := lockRuntimeCache(runtimeCachePath(), true)
	if !ok {
		t.Fatal("could not take the runtime cache lock")
	}
	return unlock
}

func TestCachedDetect_ServesStaleWhileAnotherProcessRefreshes(t *testing.T) {
	setCacheDir(t)
	cachedDetect("testrt", nil, func() []string { return []string{"/old"} })
	expireEntry(t, "testrt", time.Minute)

	unlock := holdLock(t)
	defer unlock()
	calls := 0
	got := cachedDetect("testrt", nil, func() []string { calls++; return []string{"/new"} })
	if calls != 0 {
		t.Fatalf("detect ran %d times while another process held the lock, want 0", calls)
	}
	if !reflect.DeepEqual(got, []string{"/old"}) {
		t.Fatalf("got %v, want the expired entry while it is being refreshed", got)
	}
}

func TestCachedDetect_RefreshesExpiredEntryWhenUnlocked(t *testing.T) {
	setCacheDir(t)
	cachedDetect("testrt", nil, func() []string { return []string{"/old"} })
	expireEntry(t, "testrt", time.Minute)

	got := cachedDetect("testrt", nil, func() []string { return []string{"/new"} })
	if !reflect.DeepEqual(got, []string{"/new"}) {
		t.Fatalf("got %v, want a fresh detection", got)
	}
}

func TestCachedDetect_WaitsForHolderWithoutStaleEntry(t *testing.T) {
	setCacheDir(t)
	unlock := holdLock(t)

	type result struct {
		paths []string
		calls int
	}
	done := make(chan result)
	go func() {
		calls := 0
		paths := cachedDetect("testrt", nil, func() []string { calls++; return []string{"/waiter"} })
		done <- result{paths, calls}
	}()

	select {
	case <-done:
		t.Fatal("cachedDetect returned while another process held the lock and no entry existed")
	case <-time.After(100 * time.Millisecond):
	}
	// The holder writes its result and releases the lock.
	path := runtimeCachePath()
	cache := loadRuntimeCache(path)
	cache.Entries["testrt"] = runtimeCacheEntry{Paths: []string{"/holder"}, ExpiresAt: time.Now().Add(time.Hour), Env: map[string]string{}}
	saveRuntimeCache(path, cache)
	unlock()

	r := <-done
	if r.calls != 0 || !reflect.DeepEqual(r.paths, []string{"/holder"}) {
		t.Fatalf("got %v after %d detections, want the holder's result and no detection", r.paths, r.calls)
	}
}

func TestCachedDetect_StaleBeyondGraceIsNotServed(t *testing.T) {
	setCacheDir(t)
	cachedDetect("testrt", nil, func() []string { return []string{"/old"} })
	expireEntry(t, "testrt", runtimeStaleGrace+time.Minute)

	unlock := holdLock(t)
	done := make(chan []string)
	go func() { done <- cachedDetect("testrt", nil, func() []string { return []string{"/new"} }) }()
	select {
	case got := <-done:
		t.Fatalf("got %v while locked, want it to wait rather than serve an entry past the grace", got)
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	if got := <-done; !reflect.DeepEqual(got, []string{"/new"}) {
		t.Fatalf("got %v, want a fresh detection", got)
	}
}

func TestCachedDetect_StaleNotServedAcrossEnvChange(t *testing.T) {
	setCacheDir(t)
	t.Setenv("LITE_SANDBOX_TEST_ENV", "a")
	keys := []string{"LITE_SANDBOX_TEST_ENV"}
	cachedDetect("testrt", keys, func() []string { return []string{"/a"} })
	expireEntry(t, "testrt", time.Minute)
	t.Setenv("LITE_SANDBOX_TEST_ENV", "b")

	unlock := holdLock(t)
	done := make(chan []string)
	go func() { done <- cachedDetect("testrt", keys, func() []string { return []string{"/b"} }) }()
	select {
	case got := <-done:
		t.Fatalf("got %v while locked, want it to wait rather than serve another environment's entry", got)
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	if got := <-done; !reflect.DeepEqual(got, []string{"/b"}) {
		t.Fatalf("got %v, want detection under the new environment", got)
	}
}
