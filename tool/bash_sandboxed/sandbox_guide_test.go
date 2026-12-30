package bash_sandboxed

import (
	"strings"
	"testing"

	"github.com/gartnera/lite-sandbox/internal/skills"
)

// TestSandboxGuideQuotesRealErrors checks that the errors the sandbox-guide
// skill quotes, so the agent can tell which kind of rejection it hit, are the
// ones the sandbox emits: a guide quoting stale text leaves the agent unable
// to match it.
func TestSandboxGuideQuotesRealErrors(t *testing.T) {
	guide, err := skills.Render(skills.SandboxGuide, nil)
	if err != nil {
		t.Fatal(err)
	}
	flat := strings.Join(strings.Fields(guide), " ")
	notAllowed, _, _ := strings.Cut(commandNotAllowed("X").Error(), ";")
	for _, msg := range []string{
		(&boundaryError{what: "path", orig: "P", resolved: "R"}).Error(),
		notAllowed,
	} {
		if !strings.Contains(flat, "`"+msg+"`") {
			t.Errorf("the guide doesn't quote the sandbox's error %q", msg)
		}
	}
}
