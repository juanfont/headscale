package types

import (
	"time"

	"github.com/rs/zerolog"
)

// FederatedClientIDPrefix starts the client ID of every [FederatedIdentity].
// The '-' keeps the IDs apart from those of OAuth clients, which are hex
// only, so a client ID names one issuer of access tokens.
const FederatedClientIDPrefix = "fed-"

// FederatedIdentity is a workload identity federation principal (Tailscale's
// "federated identity", keyType "federated" on the keys resource). It holds
// no secret: a workload presents an OIDC ID token from Issuer, and an ID
// token whose audience is Audience and whose claims match Subject and
// CustomClaimRules is exchanged for a short-lived [OAuthAccessToken] limited
// to Scopes and Tags, as an [OAuthClient]'s secret is.
//
// Like an OAuth client, a federated identity is tag/tailnet-scoped, never
// user-owned. UserID only records who created it.
type FederatedIdentity struct {
	ID       uint64 `gorm:"primary_key"`
	ClientID string

	// Issuer is the https URL of the OIDC issuer whose ID tokens are
	// accepted.
	Issuer string
	// Audience is the aud claim an ID token must carry.
	Audience string
	// Subject is the pattern the sub claim must match; '*' matches any run
	// of characters.
	Subject string
	// CustomClaimRules maps claim names (a '.' separates the names of
	// nested claims) to patterns their values must match, as Subject.
	CustomClaimRules map[string]string `gorm:"serializer:json"`

	// Scopes the identity grants. Tags its access tokens may assign (and,
	// transitively, the auth keys and nodes those tokens create).
	Scopes []string `gorm:"serializer:json"`
	Tags   []string `gorm:"serializer:json"`

	Description string

	// UserID records who created the identity; cleared when the user is
	// deleted.
	UserID *uint

	CreatedAt *time.Time
	Revoked   *time.Time
}

// TableName pins the table name the migration creates.
func (*FederatedIdentity) TableName() string { return "federated_identities" }

// MarshalZerologObject implements [zerolog.LogObjectMarshaler].
func (f *FederatedIdentity) MarshalZerologObject(e *zerolog.Event) {
	if f == nil {
		return
	}

	e.Str("federated_identity", f.ClientID).Str("federated_issuer", f.Issuer)

	if len(f.Scopes) > 0 {
		e.Strs("federated_scopes", f.Scopes)
	}

	if len(f.Tags) > 0 {
		e.Strs("federated_tags", f.Tags)
	}

	if f.Revoked != nil {
		e.Time("federated_revoked", *f.Revoked)
	}
}

// FederatedTokenUse records an ID token that was exchanged, so that it is
// exchanged only once: the issuer and jti claim (for a token without one, a
// digest of its claims, see federation.Verified) name the token, and
// Expiration is its exp claim, after which the token is refused anyway and
// the record can go.
type FederatedTokenUse struct {
	Issuer     string `gorm:"primaryKey"`
	JTI        string `gorm:"primaryKey;column:jti"`
	Expiration time.Time
}

// TableName pins the table name.
func (*FederatedTokenUse) TableName() string { return "federated_token_uses" }
