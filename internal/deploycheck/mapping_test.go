package deploycheck_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/ralvarezdev/identity/v2/internal/deploycheck"
	"github.com/ralvarezdev/identity/v2/tenancy"
)

const (
	appOne  = "00000000-0000-7000-8000-0000000000a1"
	appTwo  = "00000000-0000-7000-8000-0000000000a2"
	poolOne = "00000000-0000-7000-8000-0000000000b1"
	poolTwo = "00000000-0000-7000-8000-0000000000b2"
)

const validFile = `{"hosts": [
  {"host": "shop.example.com", "app_id": "00000000-0000-7000-8000-0000000000a1", "code": "shop", "pool_id": "00000000-0000-7000-8000-0000000000b1"},
  {"host": "admin.example.com", "app_id": "00000000-0000-7000-8000-0000000000a2", "code": "admin", "pool_id": "00000000-0000-7000-8000-0000000000b2"}
]}`

var (
	shop  = deploycheck.MappingHost{Host: "shop.example.com", AppID: appOne, Code: "shop", PoolID: poolOne}
	admin = deploycheck.MappingHost{Host: "admin.example.com", AppID: appTwo, Code: "admin", PoolID: poolTwo}
)

// fakeLookup answers the platform lookup from a map; a nil entry is deleted.
type fakeLookup struct {
	rows    map[string]*tenancy.Application
	err     error
	lookups int
}

func (f *fakeLookup) GetApplicationPlatform(_ context.Context, id string) (tenancy.Application, error) {
	f.lookups++
	if f.err != nil {
		return tenancy.Application{}, f.err
	}
	row, known := f.rows[id]
	switch {
	case !known:
		return tenancy.Application{}, tenancy.ErrApplicationNotFound
	case row == nil:
		return tenancy.Application{}, tenancy.ErrApplicationDeleted
	}

	return *row, nil
}

func liveRows() *fakeLookup {
	return &fakeLookup{rows: map[string]*tenancy.Application{
		appOne: {ID: appOne, Code: "shop", PoolID: poolOne},
		appTwo: {ID: appTwo, Code: "admin", PoolID: poolTwo},
	}}
}

func mapping(hosts ...deploycheck.MappingHost) deploycheck.Mapping {
	return deploycheck.Mapping{Hosts: hosts}
}

func TestCheckMapping_validMapping(t *testing.T) {
	t.Parallel()
	if err := deploycheck.CheckMapping(t.Context(), liveRows(), mapping(shop, admin)); err != nil {
		t.Errorf("CheckMapping = %v, want nil", err)
	}
}

func TestCheckMapping_failures(t *testing.T) {
	t.Parallel()
	wrongCode, wrongPool := shop, admin
	wrongCode.Code = "store"
	wrongPool.PoolID = poolOne
	ghost := deploycheck.MappingHost{
		Host:   "ghost.example.com",
		AppID:  "00000000-0000-7000-8000-0000000000ff",
		Code:   "g",
		PoolID: poolOne,
	}
	deleted := liveRows()
	deleted.rows[appOne] = nil

	for name, tc := range map[string]struct {
		want   error
		lookup *fakeLookup
		m      deploycheck.Mapping
	}{
		"unknown application": {lookup: liveRows(), m: mapping(ghost), want: tenancy.ErrApplicationNotFound},
		"deleted application": {lookup: deleted, m: mapping(shop), want: tenancy.ErrApplicationDeleted},
		"different code":      {lookup: liveRows(), m: mapping(wrongCode), want: tenancy.ErrApplicationCodeMismatch},
		"different pool":      {lookup: liveRows(), m: mapping(wrongPool), want: tenancy.ErrApplicationPoolMismatch},
	} {
		err := deploycheck.CheckMapping(t.Context(), tc.lookup, tc.m)
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
		if err != nil && !strings.Contains(err.Error(), tc.m.Hosts[0].Host) {
			t.Errorf("%s: %q does not name the host", name, err)
		}
	}
}

func TestCheckMapping_aggregatesEveryFailure(t *testing.T) {
	t.Parallel()
	wrongCode, wrongPool := shop, admin
	wrongCode.Code = "store"
	wrongPool.PoolID = poolOne
	ghost := deploycheck.MappingHost{
		Host:   "ghost.example.com",
		AppID:  "00000000-0000-7000-8000-0000000000ff",
		Code:   "g",
		PoolID: poolOne,
	}

	err := deploycheck.CheckMapping(t.Context(), liveRows(), mapping(wrongCode, wrongPool, ghost, shop))
	for _, want := range []error{
		tenancy.ErrApplicationCodeMismatch, tenancy.ErrApplicationPoolMismatch, tenancy.ErrApplicationNotFound,
	} {
		if !errors.Is(err, want) {
			t.Errorf("err = %v, want it to include %v", err, want)
		}
	}
	for _, host := range []string{wrongCode.Host, wrongPool.Host, ghost.Host} {
		if !strings.Contains(err.Error(), host) {
			t.Errorf("err %q does not name %s", err, host)
		}
	}
}

func TestCheckMapping_anEmptyMappingFails(t *testing.T) {
	t.Parallel()
	look := liveRows()
	if err := deploycheck.CheckMapping(t.Context(), look, mapping()); !errors.Is(err, deploycheck.ErrMappingEmpty) {
		t.Errorf("err = %v, want ErrMappingEmpty", err)
	}
	if look.lookups != 0 {
		t.Errorf("an empty mapping read %d rows", look.lookups)
	}
}

func TestCheckMapping_aStoreWithoutTheCapabilityFails(t *testing.T) {
	t.Parallel()
	look := &fakeLookup{err: tenancy.ErrNotSupported}
	if err := deploycheck.CheckMapping(t.Context(), look, mapping(shop)); !errors.Is(err, tenancy.ErrNotSupported) {
		t.Errorf("err = %v, want ErrNotSupported", err)
	}
}

func TestCheckMapping_aReadErrorFailsClosed(t *testing.T) {
	t.Parallel()
	look := &fakeLookup{err: errors.New("connection reset")}
	err := deploycheck.CheckMapping(t.Context(), look, mapping(shop, admin))
	if err == nil || !strings.Contains(err.Error(), "connection reset") {
		t.Errorf("err = %v, want the read error", err)
	}
}

func TestCheckMapping_anIncompleteDeclarationFails(t *testing.T) {
	t.Parallel()
	blank := shop
	blank.Code = ""
	err := deploycheck.CheckMapping(t.Context(), liveRows(), mapping(blank))
	if !errors.Is(err, tenancy.ErrApplicationRefIncomplete) {
		t.Errorf("err = %v, want ErrApplicationRefIncomplete", err)
	}
}

func TestParseMapping_readsTheDocumentedFormat(t *testing.T) {
	t.Parallel()
	m, err := deploycheck.ParseMapping(strings.NewReader(validFile))
	if err != nil {
		t.Fatalf("ParseMapping: %v", err)
	}
	if len(m.Hosts) != 2 || m.Hosts[0] != shop || m.Hosts[1] != admin {
		t.Errorf("hosts = %+v, want shop and admin", m.Hosts)
	}
}

func TestParseMapping_rejects(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		want error
		doc  string
	}{
		"not json":            {doc: `hosts: []`, want: deploycheck.ErrMappingFormat},
		"an unknown field":    {doc: `{"hosts": [], "pools": []}`, want: deploycheck.ErrMappingFormat},
		"an unknown host key": {doc: `{"hosts": [{"host":"a.example.com","app":"x","code":"c","pool_id":"p"}]}`, want: deploycheck.ErrMappingFormat},
		"trailing content":    {doc: validFile + ` {}`, want: deploycheck.ErrMappingFormat},
		"empty document":      {doc: ``, want: deploycheck.ErrMappingFormat},
		"a host with a scheme": {doc: `{"hosts": [{"host":"https://a.example.com","app_id":"x","code":"c","pool_id":"p"}]}`,
			want: deploycheck.ErrMappingHost},
		"a host with a port": {doc: `{"hosts": [{"host":"a.example.com:8080","app_id":"x","code":"c","pool_id":"p"}]}`,
			want: deploycheck.ErrMappingHost},
		"a blank host": {doc: `{"hosts": [{"host":"","app_id":"x","code":"c","pool_id":"p"}]}`, want: deploycheck.ErrMappingHost},
		"a repeated host": {doc: `{"hosts": [
		  {"host":"a.example.com","app_id":"x","code":"c","pool_id":"p"},
		  {"host":"a.example.com","app_id":"y","code":"d","pool_id":"p"}]}`, want: deploycheck.ErrMappingHost},
	} {
		if _, err := deploycheck.ParseMapping(strings.NewReader(tc.doc)); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
}

// TestParseMapping_normalizesTheHostLikeTheHostMap: identitygin lower-cases the
// host and drops a trailing dot, so a file written either way names the same host.
func TestParseMapping_normalizesTheHostLikeTheHostMap(t *testing.T) {
	t.Parallel()
	m, err := deploycheck.ParseMapping(strings.NewReader(
		`{"hosts": [{"host":" Shop.Example.com. ","app_id":"a","code":"c","pool_id":"p"}]}`))
	if err != nil || m.Hosts[0].Host != "shop.example.com" {
		t.Errorf("ParseMapping = %+v, %v; want the host shop.example.com", m, err)
	}
}
