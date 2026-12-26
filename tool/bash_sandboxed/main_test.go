package bash_sandboxed

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestMain starts compiling the shared monty runtime (see sharedMonty) in the
// background, so the one-off compile overlaps the tests that never run Python
// instead of stalling the first one that does.
//
// Run under a name starting with lsbx- (signalTestSandbox's copy), the test
// binary is instead a process to signal: it sleeps for its first argument in
// seconds.
func TestMain(m *testing.M) {
	if strings.HasPrefix(filepath.Base(os.Args[0]), "lsbx-") {
		secs := 30.0
		if len(os.Args) > 1 {
			if f, err := strconv.ParseFloat(os.Args[1], 64); err == nil {
				secs = f
			}
		}
		time.Sleep(time.Duration(secs * float64(time.Second)))
		os.Exit(0)
	}
	go sharedMontyRunner()
	os.Exit(m.Run())
}
