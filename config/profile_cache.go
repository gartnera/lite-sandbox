package config

import (
	"encoding/json"
	"log/slog"
	"maps"
	"os"
	"path/filepath"
	"time"
)

// Runtime path detection (e.g. `go env`, `pnpm store path`) spawns subprocesses
// that can take hundreds of milliseconds. The PreToolUse hook runs as a fresh
// process on every tool call, so an in-process cache cannot amortize that cost;
// results are persisted to a small JSON file instead. Entries carry the
// environment variables that influence the detected paths and expire after
// runtimeDetectCacheTTL, so a changed environment or relocated store is picked
// up promptly.

// runtimeDetectCacheTTL bounds how long a persisted detection result is reused.
const runtimeDetectCacheTTL = time.Hour

// runtimeCacheVersion identifies the detection logic that produced the cached
// entries. Bump it whenever a detect function changes which paths it returns,
// so an upgraded binary re-detects immediately instead of serving stale paths
// for up to the TTL.
const runtimeCacheVersion = 4

type runtimeCacheEntry struct {
	Paths     []string          `json:"paths"`
	ExpiresAt time.Time         `json:"expires_at"`
	Env       map[string]string `json:"env,omitempty"`
}

type runtimeCacheFile struct {
	Version int                          `json:"version"`
	Entries map[string]runtimeCacheEntry `json:"entries"`
}

// runtimeCachePath returns the persistent cache file location, or "" when no
// user cache directory is available (caching is then skipped). The
// LITE_SANDBOX_RUNTIME_CACHE env var overrides the location (mirroring
// LITE_SANDBOX_CONFIG); tests rely on this since os.UserCacheDir ignores
// XDG_CACHE_HOME on macOS.
func runtimeCachePath() string {
	if p := os.Getenv("LITE_SANDBOX_RUNTIME_CACHE"); p != "" {
		return p
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "lite-sandbox", "runtime-paths.json")
}

// envFingerprint captures the current values of the environment variables that
// influence a runtime's detected paths, so cache entries are invalidated when
// the environment changes.
func envFingerprint(keys []string) map[string]string {
	fp := make(map[string]string, len(keys))
	for _, k := range keys {
		if v, ok := os.LookupEnv(k); ok {
			fp[k] = v
		}
	}
	return fp
}

// runtimeStaleGrace bounds how long past its expiry an entry may still be
// served while another process is re-detecting it (see cachedDetect).
const runtimeStaleGrace = time.Hour

// cachedDetect returns the detection result for name from the persistent cache
// when it is fresh and was produced under the same environment, otherwise runs
// detect and refreshes the cache. Empty results are returned but not cached, so
// a transient detection failure does not stick for the full TTL.
//
// An agent often fires many tool calls at once (reading 100+ files), each a
// separate hook process, so an expired entry would otherwise be re-detected by
// every one of them at the same moment: hundreds of milliseconds of `go env`
// and `pnpm` per process, all competing for the CPU. Re-detection is therefore
// serialized by a lock beside the cache file. The process that takes it
// re-detects; the others reuse the just-expired entry (same environment,
// within runtimeStaleGrace) instead of waiting, or, with no such entry, wait
// for the lock and read what the holder wrote. Holding the lock across the
// re-read, detect and write also keeps concurrent refreshes of different
// entries from overwriting each other's results.
func cachedDetect(name string, envKeys []string, detect func() []string) []string {
	cachePath := runtimeCachePath()
	if cachePath == "" {
		return detect()
	}
	fp := envFingerprint(envKeys)
	cache := loadRuntimeCache(cachePath)
	e, hit := cache.Entries[name]
	hit = hit && maps.Equal(e.Env, fp)
	now := time.Now()
	if hit && now.Before(e.ExpiresAt) {
		return e.Paths
	}
	stale := hit && now.Before(e.ExpiresAt.Add(runtimeStaleGrace))

	if err := os.MkdirAll(filepath.Dir(cachePath), 0o755); err == nil {
		unlock, busy, ok := lockRuntimeCache(cachePath, !stale)
		if busy && stale {
			// Another process is re-detecting; its result lands shortly.
			return e.Paths
		}
		if ok {
			defer unlock()
			// The holder we may have waited on has likely refreshed it.
			cache = loadRuntimeCache(cachePath)
			if e, hit := cache.Entries[name]; hit && maps.Equal(e.Env, fp) && time.Now().Before(e.ExpiresAt) {
				return e.Paths
			}
		}
	}
	paths := detect()
	if len(paths) == 0 {
		return paths
	}
	cache.Entries[name] = runtimeCacheEntry{
		Paths:     paths,
		ExpiresAt: time.Now().Add(runtimeDetectCacheTTL),
		Env:       fp,
	}
	saveRuntimeCache(cachePath, cache)
	return paths
}

// loadRuntimeCache reads the cache file, returning an empty cache on any error
// (missing file, corrupt JSON, version mismatch) so callers always get a
// usable value. The unmarshal target must be a zero value: Unmarshal leaves
// absent fields untouched, so decoding a legacy version-less file into a
// struct pre-filled with the current version would wrongly pass the check.
func loadRuntimeCache(path string) runtimeCacheFile {
	empty := runtimeCacheFile{Version: runtimeCacheVersion, Entries: map[string]runtimeCacheEntry{}}
	data, err := os.ReadFile(path)
	if err != nil {
		return empty
	}
	var cache runtimeCacheFile
	if err := json.Unmarshal(data, &cache); err != nil || cache.Version != runtimeCacheVersion || cache.Entries == nil {
		return empty
	}
	return cache
}

// saveRuntimeCache writes the cache atomically (temp file + rename) so
// concurrent hook processes never observe a partially written file. Failures
// are logged and otherwise ignored; the cache is purely an optimization.
func saveRuntimeCache(path string, cache runtimeCacheFile) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		slog.Debug("failed to create runtime cache directory", "error", err)
		return
	}
	data, err := json.Marshal(cache)
	if err != nil {
		slog.Debug("failed to marshal runtime cache", "error", err)
		return
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".runtime-paths-*.json")
	if err != nil {
		slog.Debug("failed to create runtime cache temp file", "error", err)
		return
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		slog.Debug("failed to write runtime cache", "error", err)
		return
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		slog.Debug("failed to replace runtime cache", "error", err)
	}
}
