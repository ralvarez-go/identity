package gin

import (
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"
)

// Digital Asset Links constants for Android App Links and Credential Manager passkeys.
const (
	PathAssetLinks         = "/.well-known/assetlinks.json"
	AssetLinksNamespace    = "android_app"
	AssetLinkHandleAllURLs = AssetLinkRelation("delegate_permission/common.handle_all_urls")
	AssetLinkGetLoginCreds = AssetLinkRelation("delegate_permission/common.get_login_creds")

	assetLinksCacheControl = "public, max-age=3600"
	assetLinksNotFound     = "not found"
)

// AssetLinkRelation identifies a relation declared in Android Digital Asset Links.
type AssetLinkRelation string

// AssetLinkStatement is one entry of /.well-known/assetlinks.json.
type AssetLinkStatement struct {
	Target   AssetLinkTarget     `json:"target"`
	Relation []AssetLinkRelation `json:"relation"`
}

// AssetLinkTarget identifies an Android app in /.well-known/assetlinks.json.
type AssetLinkTarget struct {
	Namespace              string   `json:"namespace"`
	PackageName            string   `json:"package_name"`
	SHA256CertFingerprints []string `json:"sha256_cert_fingerprints"`
}

type assetLinksErrorResponse struct {
	Error string `json:"error"`
}

// AssetLinksHandler serves /.well-known/assetlinks.json from statements, or
// 404 JSON when no statements are configured (so an SPA NoRoute fallback never
// answers index.html for it).
func AssetLinksHandler(statements []AssetLinkStatement) gin.HandlerFunc {
	snapshot := slices.Clone(statements)

	return func(c *gin.Context) {
		if len(snapshot) == 0 {
			c.JSON(http.StatusNotFound, assetLinksErrorResponse{Error: assetLinksNotFound})

			return
		}
		c.Header("Cache-Control", assetLinksCacheControl)
		c.JSON(http.StatusOK, snapshot)
	}
}
