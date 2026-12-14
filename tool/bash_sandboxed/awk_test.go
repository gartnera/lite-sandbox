package bash_sandboxed

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// executeInDir runs command in the given dir, using it as the sole
// read+write allowed path.
func executeInDir(t *testing.T, dir, command string) (string, error) {
	t.Helper()
	s := newTestSandbox()
	paths := []string{dir}
	return s.Execute(context.Background(), command, dir, paths, paths)
}

func TestAwk(t *testing.T) {
	tests := []struct {
		name    string
		command string
		setup   func(t *testing.T, dir string)
		wantOut string // substring expected in output; empty means don't check
		wantErr bool
		check   func(t *testing.T, dir string) // extra assertions after execution
	}{
		{
			name:    "basic execution",
			command: `echo -e "a\nb\nc" | awk '{print NR, $0}'`,
			wantOut: "1 a",
		},
		{
			name:    "field separator",
			command: `echo "a:b:c" | awk -F: '{print $2}'`,
			wantOut: "b",
		},
		{
			name:    "variable",
			command: `echo "hello" | awk -v greeting=hi '{print greeting, $0}'`,
			wantOut: "hi hello",
		},
		{
			name: "file arg",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "data.txt"), []byte("foo\nbar\n"), 0600)
			},
			command: `awk '{print toupper($0)}' data.txt`,
			wantOut: "FOO",
		},
		{
			name: "program from -f file",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "prog.awk"), []byte(`{print "line:", $0}`), 0600)
			},
			command: `echo "hello" | awk -f prog.awk`,
			wantOut: "line: hello",
		},
		{
			name:    "env vars via ENVIRON",
			command: `echo x | awk '{print ENVIRON["AWK_TEST_VAR"]}'`,
			setup: func(t *testing.T, dir string) {
				t.Setenv("AWK_TEST_VAR", "hello_from_env")
			},
			wantOut: "hello_from_env",
		},
		{
			name:    "shell output redirect",
			command: `echo "hello" | awk '{print}' > out.txt`,
			check: func(t *testing.T, dir string) {
				data, err := os.ReadFile(filepath.Join(dir, "out.txt"))
				if err != nil {
					t.Fatalf("output file not created: %v", err)
				}
				if strings.TrimSpace(string(data)) != "hello" {
					t.Errorf("unexpected file content: %q", string(data))
				}
			},
		},
		{
			name:    "blocks system()",
			command: `echo x | awk '{system("echo pwned")}'`,
			wantErr: true,
		},
		{
			name:    "blocks command pipe",
			command: `echo x | awk '{print | "cat"}'`,
			wantErr: true,
		},
		{
			name:    "blocks awk file write",
			command: `echo x | awk '{print > "out.txt"}'`,
			wantErr: true,
		},
		{
			name: "var=value and - operands",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "data.txt"), []byte("foo\n"), 0600)
			},
			command: `echo bar | awk '{print x, $0}' x=1 data.txt x=2 -`,
			wantOut: "1 foo\n2 bar",
		},
		{
			name: "getline from absolute literal in boundary",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "data.txt"), []byte("foo\n"), 0600)
			},
			command: `awk "BEGIN{getline l < \"$PWD/data.txt\"; print l}"`,
			wantOut: "foo",
		},
		{
			name:    "getline from stdin",
			command: `echo foo | awk 'BEGIN{getline l < "-"; print l}'`,
			wantOut: "foo",
		},
		{
			name:    "reads ARGV",
			command: `echo x | awk 'BEGIN{print ARGC, ARGV[0], length(ARGV[0]); delete ARGV[1]}' y`,
			wantOut: "2 awk 3",
		},
		{
			name:    "blocks getline from file outside boundary",
			command: `awk 'BEGIN{while((getline l < "/etc/hosts")>0) n++; print n" lines"}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline var from parenthesized file outside boundary",
			command: `awk 'BEGIN{getline l < ("/etc/hosts"); print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline from computed file",
			command: `awk 'BEGIN{f = "/etc/hosts"; getline l < f; print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline from relative literal",
			command: `awk 'BEGIN{getline l < "data.txt"; print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline from /dev/stdin",
			command: `echo x | awk 'BEGIN{getline l < "/dev/stdin"; print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks ARGV assignment",
			command: `awk 'BEGIN{ARGV[1] = "/etc/hosts"; ARGC = 2} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks ARGV write through a function",
			command: `awk 'function f(a) { a[1] = "/etc/hosts" } BEGIN{f(ARGV); ARGC = 2} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks split into ARGV",
			command: `awk 'BEGIN{ARGC = split("x /etc/hosts", ARGV)} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks sub on ARGV",
			command: `awk 'BEGIN{sub(/x/, "/etc/hosts", ARGV[1])} {print}' x`,
			wantErr: true,
		},
		{
			name:    "blocks getline into ARGV",
			command: `printf '/e%s' tc/hosts | awk 'BEGIN{getline ARGV[1] < "-"; ARGC = 2} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks ARGV increment",
			command: `awk 'BEGIN{ARGV[1]++} {print}' 1`,
			wantErr: true,
		},
		{
			name: "var=value and - operands",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "data.txt"), []byte("foo\n"), 0600)
			},
			command: `echo bar | awk '{print x, $0}' x=1 data.txt x=2 -`,
			wantOut: "1 foo\n2 bar",
		},
		{
			name: "getline from absolute literal in boundary",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "data.txt"), []byte("foo\n"), 0600)
			},
			command: `awk "BEGIN{getline l < \"$PWD/data.txt\"; print l}"`,
			wantOut: "foo",
		},
		{
			name:    "getline from stdin",
			command: `echo foo | awk 'BEGIN{getline l < "-"; print l}'`,
			wantOut: "foo",
		},
		{
			name:    "reads ARGV",
			command: `echo x | awk 'BEGIN{print ARGC, ARGV[0], length(ARGV[0]); delete ARGV[1]}' y`,
			wantOut: "2 awk 3",
		},
		{
			name:    "ENVIRON holds exported shell variables only",
			command: `export AWK_EXP=yes; AWK_LOCAL=no; awk 'BEGIN{print ENVIRON["AWK_EXP"] "/" ENVIRON["AWK_LOCAL"] "/"}'`,
			wantOut: "yes//",
		},
		{
			name: "leaves a shared stdin open",
			setup: func(t *testing.T, dir string) {
				os.WriteFile(filepath.Join(dir, "f.txt"), []byte("a\n"), 0600)
			},
			command: `{ awk 'NR==1{print "awk:" $0}'; cat; echo done; } < f.txt`,
			wantOut: "awk:a\ndone",
		},
		{
			name:    "blocks getline from file outside boundary",
			command: `awk 'BEGIN{while((getline l < "/etc/hosts")>0) n++; print n" lines"}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline var from parenthesized file outside boundary",
			command: `awk 'BEGIN{getline l < ("/etc/hosts"); print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline from computed file",
			command: `awk 'BEGIN{f = "/etc/hosts"; getline l < f; print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline from relative literal",
			command: `awk 'BEGIN{getline l < "data.txt"; print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks getline from /dev/stdin",
			command: `echo x | awk 'BEGIN{getline l < "/dev/stdin"; print l}'`,
			wantErr: true,
		},
		{
			name:    "blocks ARGV assignment",
			command: `awk 'BEGIN{ARGV[1] = "/etc/hosts"; ARGC = 2} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks ARGV write through a function",
			command: `awk 'function f(a) { a[1] = "/etc/hosts" } BEGIN{f(ARGV); ARGC = 2} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks split into ARGV",
			command: `awk 'BEGIN{ARGC = split("x /etc/hosts", ARGV)} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks sub on ARGV",
			command: `awk 'BEGIN{sub(/x/, "/etc/hosts", ARGV[1])} {print}' x`,
			wantErr: true,
		},
		{
			name:    "blocks getline into ARGV",
			command: `printf '/e%s' tc/hosts | awk 'BEGIN{getline ARGV[1] < "-"; ARGC = 2} {print}'`,
			wantErr: true,
		},
		{
			name:    "blocks ARGV increment",
			command: `awk 'BEGIN{ARGV[1]++} {print}' 1`,
			wantErr: true,
		},
		{
			name:    "blocks unsupported flag",
			command: `echo x | awk --sandbox-break '{print}'`,
			wantErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.setup != nil {
				tt.setup(t, dir)
			}
			out, err := executeInDir(t, dir, tt.command)
			if tt.wantErr {
				if err == nil {
					t.Fatal("expected error, got none")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantOut != "" && !strings.Contains(out, tt.wantOut) {
				t.Errorf("output %q does not contain %q", out, tt.wantOut)
			}
			if tt.check != nil {
				tt.check(t, dir)
			}
		})
	}
}

// TestAwkNoStdinDoesNotReadServerStdin checks that awk run without a stdin
// reads nothing, rather than the server's own stdin (the MCP transport for a
// stdio server), and leaves that open.
func TestAwkNoStdinDoesNotReadServerStdin(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	w.WriteString("SERVER-STDIN-LINE\n")
	w.Close()
	orig := os.Stdin
	os.Stdin = r
	t.Cleanup(func() { os.Stdin = orig; r.Close() })

	out, err := executeInDir(t, t.TempDir(), `awk 'BEGIN{r = getline l < "-"; print "r=" r " l=" l}'; awk '{print "main:" $0}'`)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if strings.Contains(out, "SERVER-STDIN") || !strings.Contains(out, "r=0 l=") {
		t.Errorf("awk read the server's stdin: %q", out)
	}
	if _, err := r.Stat(); err != nil {
		t.Errorf("server stdin closed: %v", err)
	}
}
