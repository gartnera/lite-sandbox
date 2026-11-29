package bash_sandboxed

import "strings"

// optionalToolNotes are sentences for the bash tool's description from
// features a build tag compiles in (js, under the quickjs tag). Each returns
// "" when its feature is off in the current config.
var optionalToolNotes []func(*Sandbox) string

// ToolDescriptionNotes returns the notes the bash tool's description should
// carry for the current config, each on its own paragraph, or "".
func (s *Sandbox) ToolDescriptionNotes() string {
	var out []string
	for _, note := range optionalToolNotes {
		if n := note(s); n != "" {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return ""
	}
	return "\n\n" + strings.Join(out, "\n\n")
}
