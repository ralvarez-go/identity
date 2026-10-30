package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeTree writes files under the working directory.
func writeTree(t *testing.T, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(".", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", name, err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}

func TestRender(t *testing.T) {
	t.Parallel()

	got := render("docs/diagrams/a.mmd", "flowchart LR\n    a --> b\n")
	want := "<!-- diagram: docs/diagrams/a.mmd -->\n```mermaid\nflowchart LR\n    a --> b\n```\n<!-- /diagram -->\n"
	if got != want {
		t.Errorf("render = %q, want %q", got, want)
	}
}

//nolint:paralleltest // it changes the working directory
func TestRun_syncsAndChecks(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTree(t, map[string]string{
		"docs/diagrams/a.mmd": "flowchart LR\n    a --> b\n",
		"README.md":           "# t\n\n<!-- diagram: docs/diagrams/a.mmd -->\n<!-- /diagram -->\n",
	})

	if err := run(false); err != nil {
		t.Fatalf("run: %v", err)
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(readme), "```mermaid\nflowchart LR\n    a --> b\n```") {
		t.Errorf("README was not synced:\n%s", readme)
	}
	if err = run(true); err != nil {
		t.Errorf("check after sync: %v", err)
	}

	writeTree(t, map[string]string{"docs/diagrams/a.mmd": "flowchart LR\n    a --> c\n"})
	if err = run(true); err == nil {
		t.Error("check passed with a stale block")
	}
}

//nolint:paralleltest // it changes the working directory
func TestRun_rejectsAnOrphanSource(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTree(t, map[string]string{
		"docs/diagrams/a.mmd": "flowchart LR\n    a --> b\n",
		"README.md":           "# t\n",
	})
	if err := run(false); err == nil {
		t.Error("run passed with an unreferenced source")
	}
}

//nolint:paralleltest // it changes the working directory
func TestRun_rejectsAMalformedBlock(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTree(t, map[string]string{
		"docs/diagrams/a.mmd": "flowchart LR\n    a --> b\n",
		"README.md":           "<!-- diagram: docs/diagrams/a.mmd -->\n```mermaid\nx\n```\n",
	})
	if err := run(false); err == nil {
		t.Error("run passed with an unclosed block")
	}
}

//nolint:paralleltest // it changes the working directory
func TestRun_rejectsAMissingSource(t *testing.T) {
	t.Chdir(t.TempDir())
	writeTree(t, map[string]string{
		"README.md":      "<!-- diagram: docs/diagrams/a.mmd -->\n<!-- /diagram -->\n",
		"docs/README.md": "# docs\n",
	})
	if err := run(false); err == nil {
		t.Error("run passed with a missing source")
	}
}
