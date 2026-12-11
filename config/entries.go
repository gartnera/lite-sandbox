package config

// withoutKey copies retained entries so editing an override cannot mutate
// a shared backing array. An empty section reverts to inheritance.
func withoutKey[T any](entries []T, key string, keyOf func(T) string) ([]T, bool) {
	var kept []T
	for _, e := range entries {
		if keyOf(e) != key {
			kept = append(kept, e)
		}
	}
	return kept, len(kept) != len(entries)
}

// removeLegacy preserves explicitly empty lists when nothing matched.
func removeLegacy(list *[]string, key string, normalize func(string) string) bool {
	kept, changed := withoutKey(*list, key, normalize)
	if changed {
		*list = kept
	}
	return changed
}
