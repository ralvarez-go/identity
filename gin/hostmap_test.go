package gin_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"

	"go.ralva.dev/identity/v3/scope"

	identitygin "go.ralva.dev/identity/gin"
)

const (
	testHostA = "acme.example.com"
	testHostB = "beta.example.com"
	testAppA  = "0190a000-0000-7000-8000-0000000000a1"
	testAppB  = "0190a000-0000-7000-8000-0000000000b1"
	testPoolA = "00000000-0000-7000-8000-0000000000a1"
	testPoolB = "00000000-0000-7000-8000-0000000000b1"
)

// fakeApplicationSource is an ApplicationSource with a fixed map and an optional
// error, for the builder cases.
type fakeApplicationSource struct {
	applications map[string]identitygin.ApplicationIdentity
	err          error
}

func hostMap(t *testing.T) identitygin.HostMap {
	t.Helper()

	hm, err := identitygin.NewHostMap(
		identitygin.HostApplication{Host: testHostA, AppID: testAppA, Code: "acme", Pool: testPoolA},
		identitygin.HostApplication{Host: testHostB, AppID: testAppB, Code: "beta", Pool: testPoolB},
	)
	if err != nil {
		t.Fatalf("NewHostMap: %v", err)
	}

	return hm
}

func TestNewHostMap(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		applications []identitygin.HostApplication
		wantErr      bool
	}{
		{name: "none", applications: nil, wantErr: true},
		{
			name: "valid",
			applications: []identitygin.HostApplication{{
				Host: "a.example.com", AppID: "app", Code: "code", Pool: "pool",
			}},
		},
		{
			name: "normalized",
			applications: []identitygin.HostApplication{{
				Host: "A.Example.COM.:443", AppID: "app", Code: "code", Pool: "pool",
			}},
		},
		{
			name: "no application",
			applications: []identitygin.HostApplication{{
				Host: "a.example.com", Code: "code", Pool: "pool",
			}},
			wantErr: true,
		},
		{
			name: "no code",
			applications: []identitygin.HostApplication{{
				Host: "a.example.com", AppID: "app", Pool: "pool",
			}},
			wantErr: true,
		},
		{
			name: "no pool",
			applications: []identitygin.HostApplication{{
				Host: "a.example.com", AppID: "app", Code: "code",
			}},
			wantErr: true,
		},
		{
			name: "duplicate host",
			applications: []identitygin.HostApplication{
				{Host: "a.example.com", AppID: "app1", Code: "c1", Pool: "p1"},
				{Host: "A.example.com:443", AppID: "app2", Code: "c2", Pool: "p2"},
			},
			wantErr: true,
		},
		{
			name: "scheme",
			applications: []identitygin.HostApplication{{
				Host: "https://a.example.com", AppID: "app", Code: "code", Pool: "pool",
			}},
			wantErr: true,
		},
		{
			name: "path",
			applications: []identitygin.HostApplication{{
				Host: "a.example.com/login", AppID: "app", Code: "code", Pool: "pool",
			}},
			wantErr: true,
		},
		{
			name: "wildcard",
			applications: []identitygin.HostApplication{{
				Host: "*.example.com", AppID: "app", Code: "code", Pool: "pool",
			}},
			wantErr: true,
		},
		{
			name: "port",
			applications: []identitygin.HostApplication{{
				Host: "a.example.com:8080", AppID: "app", Code: "code", Pool: "pool",
			}},
			wantErr: true,
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if _, err := identitygin.NewHostMap(c.applications...); (err != nil) != c.wantErr {
				t.Errorf("NewHostMap = %v, want error %v", err, c.wantErr)
				if err != nil && !errors.Is(err, identitygin.ErrHostMap) {
					t.Errorf("the error must wrap identitygin.ErrHostMap: %v", err)
				}
			}
		})
	}
}

func (f fakeApplicationSource) Lookup(
	_ context.Context, appID string,
) (identitygin.ApplicationIdentity, error) {
	if f.err != nil {
		return identitygin.ApplicationIdentity{}, f.err
	}
	app, ok := f.applications[appID]
	if !ok {
		return identitygin.ApplicationIdentity{}, fmt.Errorf("fake: application %q: %w", appID, identitygin.ErrHostMap)
	}

	return app, nil
}

func TestNewHostMapFromSource(t *testing.T) {
	t.Parallel()

	source := fakeApplicationSource{applications: map[string]identitygin.ApplicationIdentity{
		testAppA: {ID: testAppA, Code: "acme", Pool: testPoolA},
		testAppB: {ID: testAppB, Code: "beta", Pool: testPoolB},
	}}
	hm, err := identitygin.NewHostMapFromSource(context.Background(), source,
		identitygin.HostRef{Host: testHostA, AppID: testAppA},
		identitygin.HostRef{Host: testHostB, AppID: testAppB},
	)
	if err != nil {
		t.Fatalf("NewHostMapFromSource: %v", err)
	}
	if got, ok := hm.Lookup(testHostA); !ok || got.Code != "acme" || got.Pool != testPoolA {
		t.Errorf("host A = %+v, %v; want the source's code and pool", got, ok)
	}
}

func TestNewHostMapFromSourceRefusesBadDeclarations(t *testing.T) {
	t.Parallel()

	valid := fakeApplicationSource{applications: map[string]identitygin.ApplicationIdentity{
		testAppA: {ID: testAppA, Code: "acme", Pool: testPoolA},
	}}
	cases := []struct {
		name   string
		source identitygin.ApplicationSource
		refs   []identitygin.HostRef
	}{
		{name: "nil source", source: nil, refs: []identitygin.HostRef{{Host: testHostA, AppID: testAppA}}},
		{name: "no refs", source: valid, refs: nil},
		{name: "no app id", source: valid, refs: []identitygin.HostRef{{Host: testHostA}}},
		{
			name:   "unknown application",
			source: valid,
			refs:   []identitygin.HostRef{{Host: testHostA, AppID: testAppB}},
		},
		{
			name: "wrong id",
			source: fakeApplicationSource{applications: map[string]identitygin.ApplicationIdentity{
				testAppA: {ID: testAppB, Code: "acme", Pool: testPoolA},
			}},
			refs: []identitygin.HostRef{{Host: testHostA, AppID: testAppA}},
		},
		{
			name: "empty code",
			source: fakeApplicationSource{applications: map[string]identitygin.ApplicationIdentity{
				testAppA: {ID: testAppA, Pool: testPoolA},
			}},
			refs: []identitygin.HostRef{{Host: testHostA, AppID: testAppA}},
		},
		{
			name:   "source failure",
			source: fakeApplicationSource{err: errors.New("database unavailable")},
			refs:   []identitygin.HostRef{{Host: testHostA, AppID: testAppA}},
		},
		{
			name:   "duplicate host",
			source: valid,
			refs: []identitygin.HostRef{
				{Host: testHostA, AppID: testAppA},
				{Host: "ACME.example.com:443", AppID: testAppA},
			},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()

			if _, err := identitygin.NewHostMapFromSource(context.Background(), c.source, c.refs...); !errors.Is(
				err, identitygin.ErrHostMap,
			) {
				t.Errorf("NewHostMapFromSource = %v, want identitygin.ErrHostMap", err)
			}
		})
	}
}

func TestStaticApplicationSource(t *testing.T) {
	t.Parallel()

	source, err := identitygin.NewStaticApplicationSource(
		identitygin.ApplicationIdentity{ID: testAppA, Code: "acme", Pool: testPoolA},
		identitygin.ApplicationIdentity{ID: testAppB, Code: "beta", Pool: testPoolB},
	)
	if err != nil {
		t.Fatalf("NewStaticApplicationSource: %v", err)
	}
	if got, err := source.Lookup(context.Background(), testAppA); err != nil || got.Code != "acme" {
		t.Errorf("Lookup = %+v, %v; want the configured application", got, err)
	}
	if _, err := source.Lookup(context.Background(), "unknown"); !errors.Is(err, identitygin.ErrHostMap) {
		t.Errorf("Lookup of an unknown application = %v, want ErrHostMap", err)
	}

	if _, err := identitygin.NewStaticApplicationSource(
		identitygin.ApplicationIdentity{ID: testAppA, Code: "acme", Pool: testPoolA},
		identitygin.ApplicationIdentity{ID: testAppA, Code: "beta", Pool: testPoolB},
	); !errors.Is(err, identitygin.ErrHostMap) {
		t.Errorf("duplicate application = %v, want ErrHostMap", err)
	}
	if _, err := identitygin.NewStaticApplicationSource(
		identitygin.ApplicationIdentity{ID: testAppA, Pool: testPoolA},
	); !errors.Is(err, identitygin.ErrHostMap) {
		t.Errorf("missing code = %v, want ErrHostMap", err)
	}
}

// newHostMapEngine mounts the middleware and a handler that reports the scope the
// request reached it with.
func newHostMapEngine(t *testing.T, hm identitygin.HostMap) (engine *gin.Engine, called *int) {
	t.Helper()
	gin.SetMode(gin.TestMode)
	engine = gin.New()
	engine.Use(hm.Middleware())
	called = new(int)
	engine.GET("/who", func(c *gin.Context) {
		*called++
		ctx := c.Request.Context()
		c.JSON(http.StatusOK, gin.H{
			"pool": scope.Pool(ctx),
			"app":  scope.ApplicationID(ctx),
			"code": scope.ApplicationCode(ctx),
		})
	})

	return engine, called
}

func doHost(t *testing.T, engine *gin.Engine, host string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+host+"/who", nil)
	req.Host = host
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	return rec
}

func TestHostMap_MiddlewareScopesTheRequest(t *testing.T) {
	t.Parallel()

	engine, called := newHostMapEngine(t, hostMap(t))
	for _, host := range []string{testHostA, "ACME.example.com", testHostA + ":443", testHostA + "."} {
		rec := doHost(t, engine, host)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200", host, rec.Code)
		}
		var body map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("%s: decode: %v", host, err)
		}
		if body["pool"] != testPoolA || body["app"] != testAppA || body["code"] != "acme" {
			t.Errorf("%s: scope = %v, want the application and pool of %s", host, body, testHostA)
		}
	}
	if *called != 4 {
		t.Errorf("the handler ran %d times, want 4", *called)
	}

	// The other host is the other application.
	rec := doHost(t, engine, testHostB)
	var body map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body["pool"] != testPoolB || body["app"] != testAppB || body["code"] != "beta" {
		t.Errorf("scope = %v, want the application and pool of %s", body, testHostB)
	}
}

func TestHostMap_MiddlewareRefusesAnUnknownHost(t *testing.T) {
	t.Parallel()

	engine, called := newHostMapEngine(t, hostMap(t))
	for _, host := range []string{"evil.example.com", "", "acme.example.com:8080"} {
		if rec := doHost(t, engine, host); rec.Code != http.StatusNotFound {
			t.Errorf("%q: status = %d, want 404", host, rec.Code)
		}
	}
	if *called != 0 {
		t.Errorf("the handler ran %d times for an unknown host, want 0", *called)
	}

	// The zero value serves nothing: fail closed, never the default pool.
	empty, emptyCalled := newHostMapEngine(t, identitygin.HostMap{})
	if rec := doHost(t, empty, testHostA); rec.Code != http.StatusNotFound {
		t.Errorf("zero HostMap: status = %d, want 404", rec.Code)
	}
	if *emptyCalled != 0 {
		t.Errorf("the handler ran with no host applications, want 0")
	}
}
