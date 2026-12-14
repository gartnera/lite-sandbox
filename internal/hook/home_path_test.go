package hook

import "testing"

// TestHomePath checks that a ~ path's expansion keeps its ".." as written, so
// the boundary checks see both of its readings.
func TestHomePath(t *testing.T) {
	for _, tt := range []struct{ home, rest, want string }{
		{"/h", "", "/h"},
		{"/h", "/", "/h"},
		{"/h", "/a", "/h/a"},
		{"/h/", "/a", "/h/a"},
		{"/h", "/up/../x", "/h/up/../x"},
		{"/h", "up/../x", "/h/up/../x"},
		{"", "/a", "/a"},
	} {
		if got := homePath(tt.home, tt.rest); got != tt.want {
			t.Errorf("homePath(%q, %q) = %q, want %q", tt.home, tt.rest, got, tt.want)
		}
	}
}
