package gin_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	identity "go.ralva.dev/identity/v3"
	"go.ralva.dev/identity/v3/identitytest"

	identitygin "go.ralva.dev/identity/gin"
)

// passkeyListItem is one entry of the list route's answer.
type passkeyListItem struct {
	CreatedAt  time.Time `json:"created_at"`
	ID         string    `json:"id"`
	Transports []string  `json:"transports"`
}

// passkeyList is the body of GET /passkeys.
type passkeyList struct {
	Passkeys []passkeyListItem `json:"passkeys"`
}

// TestE2E_PasskeyManagement registers a passkey through the routes, lists it,
// deletes it and checks the result against the service's store.
func TestE2E_PasskeyManagement(t *testing.T) {
	t.Parallel()
	k := newE2EKit(t, identity.Config{})
	access := k.login(t, "customer@example.com")

	if w := k.call(t, http.MethodGet, "/passkeys", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous list: %d, want 401", w.Code)
	}
	if w := k.call(t, http.MethodPost, "/passkeys/registration", "", ""); w.Code != http.StatusUnauthorized {
		t.Errorf("anonymous registration: %d, want 401", w.Code)
	}

	// Begin: the browser gets the create() options and the ceremony.
	w := k.call(t, http.MethodPost, "/passkeys/registration", access, "")
	if w.Code != http.StatusOK {
		t.Fatalf("begin: %d %s", w.Code, w.Body)
	}
	if !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
		t.Errorf("begin is cacheable: %q", w.Header().Get("Cache-Control"))
	}
	var begin struct {
		Options  json.RawMessage `json:"options"`
		Ceremony json.RawMessage `json:"ceremony"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &begin); err != nil {
		t.Fatalf("begin body: %v", err)
	}
	if len(begin.Options) == 0 || len(begin.Ceremony) == 0 {
		t.Fatalf("begin body = %s, want options and ceremony", w.Body)
	}

	// A finish without the credential is a 400 and leaves the ceremony usable.
	if w = k.call(
		t,
		http.MethodPost,
		"/passkeys/registration/finish",
		access,
		fmt.Sprintf(`{"ceremony":%s}`, begin.Ceremony),
	); w.Code != http.StatusBadRequest {
		t.Fatalf("missing credential: %d, want 400", w.Code)
	}

	pk := identitytest.NewPasskey(t)
	attestation, err := pk.Register(begin.Options)
	if err != nil {
		t.Fatalf("passkey registration: %v", err)
	}
	body := fmt.Sprintf(`{"ceremony":%s,"credential":%s}`, begin.Ceremony, attestation)
	if w = k.call(t, http.MethodPost, "/passkeys/registration/finish", access, body); w.Code != http.StatusNoContent {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	// The ceremony is single-use.
	if w = k.call(t, http.MethodPost, "/passkeys/registration/finish", access, body); w.Code == http.StatusNoContent {
		t.Error("a replayed ceremony registered the passkey again")
	}

	w = k.call(t, http.MethodGet, "/passkeys", access, "")
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	var list passkeyList
	if err = json.Unmarshal(w.Body.Bytes(), &list); err != nil {
		t.Fatalf("list body: %v", err)
	}
	if len(list.Passkeys) != 1 {
		t.Fatalf("passkeys = %+v, want one", list.Passkeys)
	}
	if got := list.Passkeys[0]; got.ID != pk.CredentialID() || got.CreatedAt.IsZero() {
		t.Errorf("passkey = %+v, want the registered credential %s", got, pk.CredentialID())
	}
	if strings.Contains(w.Body.String(), "public_key") || strings.Contains(w.Body.String(), "sign_count") {
		t.Errorf("the list exposes server-side material: %s", w.Body)
	}

	// A user with a password can delete their only passkey.
	w = k.call(t, http.MethodDelete, "/passkeys/"+pk.CredentialID(), access, "")
	if w.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", w.Code, w.Body)
	}
	credentials, err := k.Store.FindCredentialsByUserID(t.Context(), k.customerID)
	if err != nil || len(credentials) != 0 {
		t.Errorf("stored credentials after delete = %+v, %v", credentials, err)
	}
	if w = k.call(t, http.MethodGet, "/passkeys", access, ""); !strings.Contains(w.Body.String(), `"passkeys":[]`) {
		t.Errorf("list after delete = %s, want an empty array", w.Body)
	}
	// Deleting an unknown credential is idempotent.
	if w = k.call(t, http.MethodDelete, "/passkeys/unknown", access, ""); w.Code != http.StatusNoContent {
		t.Errorf("unknown credential: %d, want 204", w.Code)
	}
}

// TestE2E_PasskeyRoutesConfig checks a route set without its services fails at
// registration instead of panicking on the first request.
func TestE2E_PasskeyRoutesConfig(t *testing.T) {
	t.Parallel()

	if err := (identitygin.PasskeyRoutes{}).Register(nil); err == nil {
		t.Error("Register accepted a route set with no services")
	}
}
