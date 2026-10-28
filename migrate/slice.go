package migrate

import (
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	pgmigrate "github.com/ralvarezdev/pgkit/migrate"
)

const (
	// CoreSlice names the core schema in Slice.After. Core always runs before
	// any slice, so naming it only documents the assumption; it is not an
	// error.
	CoreSlice = "core"
	// maxSliceNameLength bounds a slice name, and so the suffix of its version
	// table.
	maxSliceNameLength = 32
	// sliceTablePrefix and sliceTableSuffix compose a slice's goose version
	// table: identity_<name>_schema_version.
	sliceTablePrefix = "identity_"
	sliceTableSuffix = "_schema_version"
)

var (
	// ErrSliceInvalid is returned when a Slice cannot be applied: an empty or
	// malformed name, the reserved core name, a nil FS, or a name passed twice.
	ErrSliceInvalid = errors.New("migrate: invalid slice")
	// ErrMissingSlice is returned when a slice runs after another that was not
	// passed to Up or Status. Pass every slice of the dependency closure.
	ErrMissingSlice = errors.New("migrate: missing prerequisite slice")
	// ErrSliceCycle is returned when the After lists form a cycle, so no order
	// satisfies them.
	ErrSliceCycle = errors.New("migrate: slice dependency cycle")

	// sliceName is the shape a slice name must have: a lowercase letter
	// followed by lowercase letters, digits or underscores.
	sliceName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
)

// Slice is one optional feature module's schema: its own embedded goose
// migrations in its own version table, applied after the core schema and after
// the slices it names in After.
//
// A slice's tables may hold foreign keys into core tables and never into
// another slice's tables; cross-slice links are plain ids resolved at the root
// (ADR 0001). A consumer that wires none of the optional features passes no
// slices and pays no tables.
type Slice struct {
	// FS holds the slice's goose .sql files, normally an embed.FS in the
	// slice's own migrations package.
	FS fs.FS
	// Name identifies the slice and names its version table:
	// identity_<name>_schema_version. Use lowercase letters, digits and
	// underscores, starting with a letter, at most 32 characters.
	Name string
	// After names the slices that must be applied before this one. Naming
	// CoreSlice is allowed and redundant: core always runs first.
	After []string
}

// TableName returns the goose version table this slice records its history in:
// identity_schema_version for the core schema, otherwise
// identity_<name>_schema_version.
func (s Slice) TableName() string {
	if s.Name == CoreSlice {
		return TableName
	}

	return sliceTablePrefix + s.Name + sliceTableSuffix
}

// config binds the slice's files and version table to pgkit's runner.
func (s Slice) config() pgmigrate.Config {
	return pgmigrate.Config{FS: s.FS, TableName: s.TableName()}
}

// validate reports why the slice cannot be applied, or nil.
func (s Slice) validate() error {
	if !sliceName.MatchString(s.Name) || len(s.Name) > maxSliceNameLength {
		return fmt.Errorf(
			"%w: name %q must be 1-%d lowercase letters, digits or underscores starting with a letter",
			ErrSliceInvalid, s.Name, maxSliceNameLength,
		)
	}
	if s.Name == CoreSlice {
		return fmt.Errorf("%w: %q is reserved for the core schema", ErrSliceInvalid, CoreSlice)
	}
	if s.FS == nil {
		return fmt.Errorf("%w: %q has no FS", ErrSliceInvalid, s.Name)
	}
	for _, dep := range s.After {
		if dep != CoreSlice && !sliceName.MatchString(dep) {
			return fmt.Errorf("%w: %q runs after %q, which is not a slice name", ErrSliceInvalid, s.Name, dep)
		}
	}

	return nil
}

// orderSlices validates the slices and returns them in dependency order,
// keeping the order they were given where the dependencies allow it.
func orderSlices(slices []Slice) ([]Slice, error) {
	known := make(map[string]struct{}, len(slices))
	for _, s := range slices {
		if err := s.validate(); err != nil {
			return nil, err
		}
		if _, dup := known[s.Name]; dup {
			return nil, fmt.Errorf("%w: %q given twice", ErrSliceInvalid, s.Name)
		}
		known[s.Name] = struct{}{}
	}
	for _, s := range slices {
		for _, dep := range s.After {
			if dep == CoreSlice {
				continue
			}
			if _, ok := known[dep]; !ok {
				return nil, fmt.Errorf("%w: %q runs after %q, which was not passed", ErrMissingSlice, s.Name, dep)
			}
		}
	}

	ordered := make([]Slice, 0, len(slices))
	applied := make(map[string]struct{}, len(slices))
	for len(ordered) < len(slices) {
		progressed := false
		for _, s := range slices {
			if _, done := applied[s.Name]; done || !prerequisitesApplied(s, applied) {
				continue
			}
			ordered = append(ordered, s)
			applied[s.Name] = struct{}{}
			progressed = true
		}
		if !progressed {
			return nil, fmt.Errorf("%w: %s", ErrSliceCycle, pendingNames(slices, applied))
		}
	}

	return ordered, nil
}

// prerequisitesApplied reports whether every slice s runs after is applied.
func prerequisitesApplied(s Slice, applied map[string]struct{}) bool {
	for _, dep := range s.After {
		if dep == CoreSlice {
			continue
		}
		if _, ok := applied[dep]; !ok {
			return false
		}
	}

	return true
}

// pendingNames lists the slices that could not be ordered, for the cycle error.
func pendingNames(slices []Slice, applied map[string]struct{}) string {
	names := make([]string, 0, len(slices))
	for _, s := range slices {
		if _, done := applied[s.Name]; !done {
			names = append(names, s.Name)
		}
	}

	return strings.Join(names, ", ")
}
