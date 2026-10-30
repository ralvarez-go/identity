// Command diagrams writes the Mermaid sources in docs/diagrams/ into the markdown blocks that reference
// them, so a diagram lives once and the README and the guides show the same content. A block is:
//
//	<!-- diagram: docs/diagrams/<name>.mmd -->
//	```mermaid
//	...
//	```
//	<!-- /diagram -->
//
// Run it with `task diagrams`; `task diagrams:check` fails when a block is out of date or a diagram
// is not referenced anywhere.
package main

import (
	"flag"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const (
	// readme is the file at the repository root, always scanned.
	readme = "README.md"
	// docsDir is the tree scanned for more blocks.
	docsDir = "docs"
	// diagramsDir is where the sources live.
	diagramsDir = "docs/diagrams"
	// fileMode is the permission of a markdown file the command writes.
	fileMode = 0o644
)

var (
	// blockRe matches one block, from its opening comment to the closing one, across lines.
	blockRe = regexp.MustCompile(`(?ms)^<!-- diagram: (docs/diagrams/[a-z0-9-]+\.mmd) -->\n.*?<!-- /diagram -->\n`)
	// diagramRe matches the name of a source file.
	diagramRe = regexp.MustCompile(`^[a-z0-9-]+\.mmd$`)
)

func main() {
	check := flag.Bool("check", false, "report stale blocks and unreferenced diagrams instead of writing")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "diagrams: "+err.Error())
		os.Exit(1)
	}
}

// run syncs every markdown block and, in check mode, reports what is out of date.
func run(check bool) error {
	files, err := markdownFiles()
	if err != nil {
		return err
	}
	referenced, stale := make(map[string]bool), make(map[string]bool)
	for _, file := range files {
		if err := syncFile(file, check, referenced, stale); err != nil {
			return err
		}
	}
	if err := checkOrphans(referenced); err != nil {
		return err
	}
	if check && len(stale) > 0 {
		return fmt.Errorf("out of date: %s (run task diagrams)", strings.Join(slices.Sorted(maps.Keys(stale)), ", "))
	}

	return nil
}

// markdownFiles returns README.md and every markdown file under docs.
func markdownFiles() ([]string, error) {
	files := []string{readme}
	err := filepath.WalkDir(docsDir, func(path string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !entry.IsDir() && strings.HasSuffix(path, ".md") {
			files = append(files, path)
		}

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", docsDir, err)
	}

	return files, nil
}

// syncFile replaces every block in path with the current source, or records it as stale in check
// mode.
func syncFile(path string, check bool, referenced, stale map[string]bool) error {
	src, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	blocks := blockRe.FindAllString(string(src), -1)
	if len(blocks) != strings.Count(string(src), "<!-- diagram:") ||
		len(blocks) != strings.Count(string(src), "<!-- /diagram -->") {
		return fmt.Errorf("%s: a diagram block is malformed (an opening comment without its closing one)", path)
	}
	var readErr error
	out := blockRe.ReplaceAllStringFunc(string(src), func(block string) string {
		match := blockRe.FindStringSubmatch(block)
		source := match[1]
		referenced[source] = true
		body, err := os.ReadFile(source)
		if err != nil {
			readErr = fmt.Errorf("read %s (referenced from %s): %w", source, path, err)

			return block
		}
		want := render(source, string(body))
		if want != block {
			stale[path] = true
		}

		return want
	})
	if readErr != nil {
		return readErr
	}
	if check || out == string(src) {
		return nil
	}
	if err = os.WriteFile(path, []byte(out), fileMode); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}

// render is the canonical block for a source.
func render(source, body string) string {
	return "<!-- diagram: " + source + " -->\n" +
		"```mermaid\n" +
		strings.TrimRight(body, "\n") + "\n```\n<!-- /diagram -->\n"
}

// checkOrphans fails when a source is not referenced by any block.
func checkOrphans(referenced map[string]bool) error {
	entries, err := os.ReadDir(diagramsDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", diagramsDir, err)
	}
	var orphans []string
	for _, entry := range entries {
		if entry.IsDir() || !diagramRe.MatchString(entry.Name()) {
			continue
		}
		if !referenced[diagramsDir+"/"+entry.Name()] {
			orphans = append(orphans, entry.Name())
		}
	}
	if len(orphans) > 0 {
		return fmt.Errorf("not referenced by any block: %s", strings.Join(orphans, ", "))
	}

	return nil
}
