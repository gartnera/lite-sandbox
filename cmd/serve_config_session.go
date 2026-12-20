package cmd

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"gopkg.in/yaml.v3"

	"github.com/gartnera/lite-sandbox/config"
	"github.com/gartnera/lite-sandbox/internal/approval"
	"github.com/gartnera/lite-sandbox/internal/configrequest"
)

// configSession holds the config requests the user approved during this MCP
// server's run. An approved request is temporary: it is applied on top of the
// config file (overlay) and never written to it, so it lasts until the server
// exits. The agent keeps one by repeating it with --save, which the server
// runs only for a request it holds here: one approved in this session. A
// request approved in an earlier session, or in another server, must be
// approved again first.
type configSession struct {
	mu sync.Mutex
	// temporary is replayed, in order, onto every config the server loads.
	temporary []sessionRequest
	// approved is every request approved in this session, saved or not,
	// keyed by sessionRequest.key: --save may write any of them.
	approved map[string]sessionRequest
}

// sessionRequest is an approved config request as the server ran it: its
// arguments (without --save), the working directory it ran from, and the
// scope the user approved.
type sessionRequest struct {
	req      configrequest.Request
	cwd      string
	scopeDir string
	global   bool
}

func (r sessionRequest) key() string {
	return strings.Join(append([]string{r.cwd, r.scopeDir}, r.req.Args...), "\x00")
}

func newConfigSession() *configSession {
	return &configSession{approved: map[string]sessionRequest{}}
}

// approve records r, which the user just approved, as applied for the session
// and as one --save may write later. It records a grant too, so the hook
// answers the --save without asking (see configrequest.Grant).
func (s *configSession) approve(r sessionRequest) {
	s.mu.Lock()
	s.temporary = append(s.temporary, r)
	s.approved[r.key()] = r
	s.mu.Unlock()
	if err := configrequest.Grant(r.cwd, r.scopeDir, r.req); err != nil {
		// Without the grant the hook refuses the --save; nothing is allowed
		// that should not be.
		slog.Warn("could not record a config request's approval for its --save", "request", r.req.Command(), "error", err)
	}
}

// isApproved reports whether r was approved in this session.
func (s *configSession) isApproved(r sessionRequest) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.approved[r.key()]
	return ok
}

// saved drops r from the requests replayed onto the config, now that the
// config file holds it.
func (s *configSession) saved(r sessionRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := r.key()
	s.temporary = slices.DeleteFunc(s.temporary, func(t sessionRequest) bool { return t.key() == k })
}

// close removes the grants this session recorded, so the hook stops
// pre-approving their --save once the server that could run it is gone.
func (s *configSession) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.approved {
		configrequest.Revoke(r.cwd, r.scopeDir, r.req)
	}
}

// overlay returns cfg, the config file as loaded, with the session's
// temporary requests applied in the order they were approved. A request that
// no longer applies (the user has since edited the file) is skipped and
// logged. cfg is returned unchanged when the session holds none.
func (s *configSession) overlay(ctx context.Context, cfg *config.Config) (*config.Config, error) {
	if s == nil {
		return cfg, nil
	}
	s.mu.Lock()
	reqs := slices.Clone(s.temporary)
	s.mu.Unlock()
	if len(reqs) == 0 {
		return cfg, nil
	}
	out, _, err := replay(ctx, cfg, reqs, false)
	return out, err
}

// replay applies reqs in order to a private copy of cfg and returns the
// result, with the last request's output. Each is run as the config command
// it is, so it means exactly what it would have meant written to the file.
// With strict, the first request that fails ends the replay with its error;
// otherwise a failing request is skipped and logged.
func replay(ctx context.Context, cfg *config.Config, reqs []sessionRequest, strict bool) (*config.Config, string, error) {
	// The copy lives beside the approval tickets, in lite-sandbox's cache
	// directory, which sandboxed commands cannot write.
	base, err := approval.Dir()
	if err != nil {
		return nil, "", err
	}
	base = filepath.Join(filepath.Dir(base), "session")
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, "", err
	}
	dir, err := os.MkdirTemp(base, "overlay-*")
	if err != nil {
		return nil, "", err
	}
	defer os.RemoveAll(dir)
	file := filepath.Join(dir, "config.yaml")
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, "", err
	}
	if err := os.WriteFile(file, data, 0o600); err != nil {
		return nil, "", err
	}
	var out string
	for _, r := range reqs {
		out, err = runConfigCommand(ctx, configRun{dir: r.cwd, scopeDir: r.scopeDir, args: r.req.Args, global: r.global, configFile: file})
		if err != nil {
			if strict {
				return nil, out, err
			}
			slog.Warn("a config request approved for this session no longer applies; skipping it",
				"request", r.req.Command(), "error", err, "output", strings.TrimSpace(out))
		}
	}
	data, err = os.ReadFile(file)
	if err != nil {
		return nil, out, err
	}
	result, err := config.Parse(data)
	if err != nil {
		return nil, out, fmt.Errorf("parsing the session's config: %w", err)
	}
	return result, out, nil
}
