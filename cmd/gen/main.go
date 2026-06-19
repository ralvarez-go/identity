// Command gen extracts the Up sections from goose migration files, writes them
// to a temporary schema.sql, runs sqlc generate, then removes schema.sql.
//
// Usage:
//
//	go run ./cmd/gen
//
// or via go generate (see generate.go at the module root).
package main

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
)

const (
	migrationsDir = "migrations"
	schemaFile    = "schema.sql"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "gen: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	entries, err := os.ReadDir(migrationsDir)
	if err != nil {
		return fmt.Errorf("read %s: %w", migrationsDir, err)
	}

	var paths []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			paths = append(paths, filepath.Join(migrationsDir, e.Name()))
		}
	}
	sort.Strings(paths)

	var schema bytes.Buffer
	for _, p := range paths {
		up, err := extractUp(p)
		if err != nil {
			return fmt.Errorf("parse %s: %w", p, err)
		}
		schema.WriteString("-- " + filepath.Base(p) + "\n")
		schema.WriteString(up)
		schema.WriteByte('\n')
	}

	if err := os.WriteFile(schemaFile, schema.Bytes(), 0o644); err != nil {
		return fmt.Errorf("write %s: %w", schemaFile, err)
	}
	defer os.Remove(schemaFile)

	cmd := exec.Command("sqlc", "generate")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("sqlc generate: %w", err)
	}

	return nil
}

// extractUp returns the SQL lines between "-- +goose Up" and "-- +goose Down"
// (or EOF if there is no Down section).
func extractUp(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	var buf bytes.Buffer
	inUp := false
	scanner := bufio.NewScanner(bytes.NewReader(data))
	for scanner.Scan() {
		line := scanner.Text()
		switch strings.TrimSpace(line) {
		case "-- +goose Up":
			inUp = true
		case "-- +goose Down":
			return buf.String(), nil
		default:
			if inUp {
				buf.WriteString(line)
				buf.WriteByte('\n')
			}
		}
	}
	return buf.String(), scanner.Err()
}
