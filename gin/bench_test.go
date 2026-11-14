package gin_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/gin-gonic/gin"

	identityauth "go.ralva.dev/identity/v3/auth"

	identitygin "go.ralva.dev/identity/gin"
)

// benchToken is the opaque bearer both adapters present.
const benchToken = "opaque-access-token"

// benchService is the use case behind both adapters: validating the token and
// resolving the caller's permissions. It does no I/O, so the benchmark measures
// the adapter, not a fake backend.
type benchService struct{}

func (benchService) ValidateAccessToken(context.Context, string) (identityauth.Claims, error) {
	return identityauth.Claims{UserID: "u1", Subject: "u1"}, nil
}

func (benchService) AuthenticatePAT(context.Context, string) (identityauth.Claims, error) {
	return identityauth.Claims{UserID: "u1", Subject: "u1"}, nil
}

func (benchService) GetUserPermissions(context.Context, string) ([]string, error) {
	return []string{"users.read"}, nil
}

// authorized returns a request carrying the bearer the fake service accepts.
func authorized(b *testing.B) *http.Request {
	b.Helper()

	req := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "/x", nil)
	req.Header.Set("Authorization", "Bearer "+benchToken)

	return req
}

// BenchmarkRequireAuth_Gin measures the gin adapter: routing plus RequireAuth
// over the authenticated request.
func BenchmarkRequireAuth_Gin(b *testing.B) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/x", identitygin.RequireAuth(benchService{}), func(c *gin.Context) {
		c.Status(http.StatusOK)
	})

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, authorized(b))
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}

// BenchmarkRequireAuth_NetHTTP measures the same use case without the adapter:
// net/http routing, then the same ValidateAccessToken call and an OK.
func BenchmarkRequireAuth_NetHTTP(b *testing.B) {
	service := benchService{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /x", func(w http.ResponseWriter, r *http.Request) {
		raw, ok := bearer(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}
		if _, err := service.ValidateAccessToken(r.Context(), raw); err != nil {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}
		w.WriteHeader(http.StatusOK)
	})

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, authorized(b))
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}

// BenchmarkRequirePermission_Gin adds the permission gate the routes use.
func BenchmarkRequirePermission_Gin(b *testing.B) {
	gin.SetMode(gin.TestMode)
	router := gin.New()
	router.GET("/x",
		identitygin.RequireAuth(benchService{}),
		identitygin.RequirePermission(benchService{}, "users.read"),
		func(c *gin.Context) { c.Status(http.StatusOK) },
	)

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		router.ServeHTTP(rec, authorized(b))
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}

// BenchmarkRequirePermission_NetHTTP is the same two use cases over net/http.
func BenchmarkRequirePermission_NetHTTP(b *testing.B) {
	service := benchService{}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /x", func(w http.ResponseWriter, r *http.Request) {
		raw, ok := bearer(r)
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}
		claims, err := service.ValidateAccessToken(r.Context(), raw)
		if err != nil {
			w.WriteHeader(http.StatusUnauthorized)

			return
		}
		held, err := service.GetUserPermissions(r.Context(), claims.UserID)
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)

			return
		}
		if slices.Contains(held, "users.read") {
			w.WriteHeader(http.StatusOK)

			return
		}
		w.WriteHeader(http.StatusForbidden)
	})

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		rec := httptest.NewRecorder()
		mux.ServeHTTP(rec, authorized(b))
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d", rec.Code)
		}
	}
}

// bearer reads the bearer token the way the net/http handler would.
func bearer(r *http.Request) (string, bool) {
	const prefix = "Bearer "
	header := r.Header.Get("Authorization")
	if len(header) <= len(prefix) || header[:len(prefix)] != prefix {
		return "", false
	}

	return header[len(prefix):], true
}
