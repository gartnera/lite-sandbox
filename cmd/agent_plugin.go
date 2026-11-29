package cmd

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// lite-sandbox installs itself into Claude Code, Grok Build and Antigravity
// CLI as plugins of those agents by default: a directory lite-sandbox owns
// outright, holding a manifest that names it, which the agent loads from its
// plugins location. The helpers here write such a directory and refuse to
// replace one that isn't lite-sandbox's.

// agentPluginDir is one generated plugin directory: its name (the directory
// and the manifest's name), the manifest's path relative to the directory,
// and its files by relative path.
type agentPluginDir struct {
	name     string
	manifest string
	files    map[string][]byte
}

// marshalPluginJSON renders v as indented JSON with a trailing newline, the
// form of every generated plugin file.
func marshalPluginJSON(v any) ([]byte, error) {
	data, err := json.MarshalIndent(v, "", "  ")
	return append(data, '\n'), err
}

// checkPluginDir reports whether dir/<p.name> can take plugin p: it doesn't
// exist, or holds a copy of p an earlier install wrote, recognized by its
// manifest's name. A directory of that name that isn't a lite-sandbox
// plugin, such as a plugin or skill of the user's own, must be left alone.
func checkPluginDir(dir string, p agentPluginDir) (exists bool, err error) {
	pluginDir := filepath.Join(dir, p.name)
	if _, err := os.Lstat(pluginDir); err != nil {
		return false, nil
	}
	var manifest struct {
		Name string `json:"name"`
	}
	data, err := os.ReadFile(filepath.Join(pluginDir, p.manifest))
	if err != nil || json.Unmarshal(data, &manifest) != nil || manifest.Name != p.name {
		return true, fmt.Errorf("%s exists and is not a lite-sandbox plugin; move it aside and rerun install", pluginDir)
	}
	return true, nil
}

// writePluginDir writes p into dir/<p.name>, replacing a copy an earlier
// install wrote (so files a newer version dropped don't linger), and
// refusing to replace anything else (checkPluginDir).
func writePluginDir(dir string, p agentPluginDir) (string, error) {
	pluginDir := filepath.Join(dir, p.name)
	exists, err := checkPluginDir(dir, p)
	if err != nil {
		return "", err
	}
	if exists {
		if err := os.RemoveAll(pluginDir); err != nil {
			return "", err
		}
	}
	for rel, data := range p.files {
		path := filepath.Join(pluginDir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			return "", err
		}
		if err := os.WriteFile(path, data, 0644); err != nil {
			return "", err
		}
	}
	return pluginDir, nil
}

// removePluginDir removes dir/<p.name> when it holds a copy of p an earlier
// install wrote, as switching to the settings-file install (--plugin=false)
// does, so the agent doesn't load both. It reports whether it removed one;
// a directory that isn't lite-sandbox's is left alone and reported.
func removePluginDir(dir string, p agentPluginDir) (bool, error) {
	exists, err := checkPluginDir(dir, p)
	if err != nil || !exists {
		return false, err
	}
	return true, os.RemoveAll(filepath.Join(dir, p.name))
}
