package migrate_test

import (
	"errors"
	"testing"
	"testing/fstest"

	"github.com/ralvarezdev/identity/v2/migrate"
)

// emptyFS stands in for a slice's embedded migrations in the tests that only
// exercise ordering and validation.
var emptyFS = fstest.MapFS{}

// tableNameCase is one row of TestSlice_TableName.
type tableNameCase struct {
	want  string
	slice migrate.Slice
}

// sliceCase is one row of the validation table.
type sliceCase struct {
	want   error
	name   string
	slices []migrate.Slice
}

func TestSlice_TableName(t *testing.T) {
	t.Parallel()

	cases := []tableNameCase{
		{slice: migrate.Slice{Name: migrate.CoreSlice, FS: emptyFS}, want: migrate.TableName},
		{slice: migrate.Slice{Name: "org", FS: emptyFS}, want: "identity_org_schema_version"},
		{slice: migrate.Slice{Name: "org_teams", FS: emptyFS}, want: "identity_org_teams_schema_version"},
	}
	for _, tc := range cases {
		if got := tc.slice.TableName(); got != tc.want {
			t.Errorf("Slice{%q}.TableName() = %q, want %q", tc.slice.Name, got, tc.want)
		}
	}
}

func TestStatus_SlicesNeedAUsableDefinition(t *testing.T) {
	t.Parallel()

	cases := []sliceCase{
		{
			name:   "empty name",
			slices: []migrate.Slice{{FS: emptyFS}},
			want:   migrate.ErrSliceInvalid,
		},
		{
			name:   "uppercase name",
			slices: []migrate.Slice{{Name: "Org", FS: emptyFS}},
			want:   migrate.ErrSliceInvalid,
		},
		{
			name:   "name with a dash",
			slices: []migrate.Slice{{Name: "org-teams", FS: emptyFS}},
			want:   migrate.ErrSliceInvalid,
		},
		{
			name:   "reserved core name",
			slices: []migrate.Slice{{Name: migrate.CoreSlice, FS: emptyFS}},
			want:   migrate.ErrSliceInvalid,
		},
		{
			name:   "no files",
			slices: []migrate.Slice{{Name: "org"}},
			want:   migrate.ErrSliceInvalid,
		},
		{
			name:   "given twice",
			slices: []migrate.Slice{{Name: "org", FS: emptyFS}, {Name: "org", FS: emptyFS}},
			want:   migrate.ErrSliceInvalid,
		},
		{
			name:   "prerequisite not passed",
			slices: []migrate.Slice{{Name: "teams", FS: emptyFS, After: []string{"org"}}},
			want:   migrate.ErrMissingSlice,
		},
		{
			name: "cycle",
			slices: []migrate.Slice{
				{Name: "org", FS: emptyFS, After: []string{"teams"}},
				{Name: "teams", FS: emptyFS, After: []string{"org"}},
			},
			want: migrate.ErrSliceCycle,
		},
		{
			name:   "depends on itself",
			slices: []migrate.Slice{{Name: "org", FS: emptyFS, After: []string{"org"}}},
			want:   migrate.ErrSliceCycle,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			// A nil database is safe: validation and ordering run before the
			// database is touched, which is the point of the contract.
			if _, err := migrate.Status(t.Context(), nil, tc.slices...); !errors.Is(err, tc.want) {
				t.Errorf("Status() error = %v, want %v", err, tc.want)
			}
		})
	}
}
