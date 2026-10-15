// Package serviceaccount models non-human callers: a client id and secret that
// an application's backend exchanges for a short-lived access token
// (OAuth2 client_credentials). The secret is generated here, shown to its owner
// once and stored only as a SHA-256 digest.
package serviceaccount
