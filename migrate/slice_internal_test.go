package migrate

import (
	"errors"
	"testing"
	"testing/fstest"
)

// fs0 is an empty embedded FS; ordering never reads it.
var fs0 = fstest.MapFS{}

// orderCase is one row of TestOrderSlices.
type orderCase struct {
	name   string
	slices []Slice
	want   []string
}

// orderErrCase is one row of TestOrderSlices_Errors.
type orderErrCase struct {
	want   error
	name   string
	slices []Slice
}

func names(slices []Slice) []string {
	out := make([]string, 0, len(slices))
	for _, s := range slices {
		out = append(out, s.Name)
	}

	return out
}

func TestOrderSlices(t *testing.T) {
	t.Parallel()

	cases := []orderCase{
		{
			name:   "no slices",
			slices: nil,
			want:   []string{},
		},
		{
			name:   "one slice",
			slices: []Slice{{Name: "org", FS: fs0}},
			want:   []string{"org"},
		},
		{
			name: "dependency first when given last",
			slices: []Slice{
				{Name: "teams", FS: fs0, After: []string{"org"}},
				{Name: "org", FS: fs0},
			},
			want: []string{"org", "teams"},
		},
		{
			name: "independent slices keep their order",
			slices: []Slice{
				{Name: "alpha", FS: fs0},
				{Name: "beta", FS: fs0, After: []string{"alpha"}},
				{Name: "gamma", FS: fs0},
			},
			want: []string{"alpha", "beta", "gamma"},
		},
		{
			name: "naming core in After is allowed and redundant",
			slices: []Slice{
				{Name: "org", FS: fs0, After: []string{CoreSlice}},
			},
			want: []string{"org"},
		},
		{
			name: "chain",
			slices: []Slice{
				{Name: "c", FS: fs0, After: []string{"b"}},
				{Name: "b", FS: fs0, After: []string{"a"}},
				{Name: "a", FS: fs0},
			},
			want: []string{"a", "b", "c"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := orderSlices(tc.slices)
			if err != nil {
				t.Fatalf("orderSlices() error = %v", err)
			}
			if names(got) == nil || len(got) != len(tc.want) {
				t.Fatalf("orderSlices() = %v, want %v", names(got), tc.want)
			}
			for i, want := range tc.want {
				if got[i].Name != want {
					t.Fatalf("orderSlices() = %v, want %v", names(got), tc.want)
				}
			}
		})
	}
}

func TestOrderSlices_Errors(t *testing.T) {
	t.Parallel()

	cases := []orderErrCase{
		{
			name:   "missing prerequisite",
			slices: []Slice{{Name: "teams", FS: fs0, After: []string{"org"}}},
			want:   ErrMissingSlice,
		},
		{
			name: "two-slice cycle",
			slices: []Slice{
				{Name: "org", FS: fs0, After: []string{"teams"}},
				{Name: "teams", FS: fs0, After: []string{"org"}},
			},
			want: ErrSliceCycle,
		},
		{
			name:   "duplicate",
			slices: []Slice{{Name: "org", FS: fs0}, {Name: "org", FS: fs0}},
			want:   ErrSliceInvalid,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if _, err := orderSlices(tc.slices); !errors.Is(err, tc.want) {
				t.Errorf("orderSlices() error = %v, want %v", err, tc.want)
			}
		})
	}
}
