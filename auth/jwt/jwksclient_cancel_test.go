package jwt_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"go.ralva.dev/identity/v3/auth/jwt"
)

// jwksWait is the ceiling for a signal these tests await.
const jwksWait = 5 * time.Second

func TestJWKSClientRefreshOutlivesACanceledCaller(t *testing.T) {
	t.Parallel()
	key, err := jwt.GenerateKey()
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	body, err := json.Marshal(jwt.NewJWKS(key.Public()))
	if err != nil {
		t.Fatalf("marshal jwks: %v", err)
	}
	asked, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked <- struct{}{}
		<-release
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	client, err := jwt.NewJWKSClient(jwt.JWKSClientConfig{URL: srv.URL})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	gaveUp := make(chan bool, 1)
	go func() {
		_, ok := client.Key(ctx, key.Public().KID)
		gaveUp <- ok
	}()
	select {
	case <-asked:
	case <-time.After(jwksWait):
		t.Fatal("the issuer was never asked")
	}
	cancel()
	select {
	case ok := <-gaveUp:
		if ok {
			t.Error("a canceled caller got a key nobody had fetched")
		}
	case <-time.After(jwksWait):
		t.Fatal("a canceled caller kept waiting for the fetch")
	}

	// Inside MinRefresh no second fetch starts: this caller gets the key only if
	// the first one survived the cancellation.
	close(release)
	if _, ok := client.Key(t.Context(), key.Public().KID); !ok {
		t.Error("the refresh died with the caller that started it")
	}
}
