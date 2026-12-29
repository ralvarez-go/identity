package gin_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"

	identitygin "go.ralva.dev/identity/gin"
)

func TestAssetLinksHandler(t *testing.T) {
	t.Parallel()

	gin.SetMode(gin.TestMode)

	t.Run("unconfigured returns JSON 404", func(t *testing.T) {
		t.Parallel()

		r := gin.New()
		r.GET(identitygin.PathAssetLinks, identitygin.AssetLinksHandler(nil))

		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, identitygin.PathAssetLinks, nil))
		if w.Code != http.StatusNotFound {
			t.Fatalf("status = %d, want 404", w.Code)
		}
		if ct := w.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
			t.Fatalf("Content-Type = %q, want application/json", ct)
		}
	})

	t.Run("configured returns JSON statements and cache header", func(t *testing.T) {
		t.Parallel()

		input := []identitygin.AssetLinkStatement{{
			Relation: []identitygin.AssetLinkRelation{
				identitygin.AssetLinkHandleAllURLs,
				identitygin.AssetLinkGetLoginCreds,
			},
			Target: identitygin.AssetLinkTarget{
				Namespace:              identitygin.AssetLinksNamespace,
				PackageName:            "app.example.test",
				SHA256CertFingerprints: []string{"AA:BB"},
			},
		}}

		r := gin.New()
		r.GET(identitygin.PathAssetLinks, identitygin.AssetLinksHandler(input))
		// Mutating caller slice must not affect served snapshot.
		input[0].Target.PackageName = "mutated"

		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequestWithContext(t.Context(), http.MethodGet, identitygin.PathAssetLinks, nil))
		if w.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", w.Code)
		}
		if cc := w.Header().Get("Cache-Control"); cc != "public, max-age=3600" {
			t.Fatalf("Cache-Control = %q, want public, max-age=3600", cc)
		}
		var got []struct {
			Target struct {
				Namespace   string `json:"namespace"`
				PackageName string `json:"package_name"`
			} `json:"target"`
			Relation []string `json:"relation"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if len(got) != 1 || got[0].Target.PackageName != "app.example.test" || got[0].Target.Namespace != "android_app" {
			t.Fatalf("unexpected body: %+v", got)
		}
		if len(got[0].Relation) != 2 ||
			got[0].Relation[0] != "delegate_permission/common.handle_all_urls" ||
			got[0].Relation[1] != "delegate_permission/common.get_login_creds" {
			t.Fatalf("relations = %v", got[0].Relation)
		}
	})
}
