package state

import (
	"context"
	"time"

	hsdb "github.com/juanfont/headscale/hscontrol/db"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
)

// CreateFederatedIdentityIf makes the federated identity f describes when
// check passes, and returns it as stored. See [underPolicy].
func (s *State) CreateFederatedIdentityIf(
	f hsdb.NewFederatedIdentity,
	check func(TagPolicy) error,
) (*types.FederatedIdentity, error) {
	return underPolicy(s, check, func(tx *gorm.DB) (*types.FederatedIdentity, error) {
		return hsdb.CreateFederatedIdentityFrom(tx, f)
	})
}

// GetFederatedIdentity is the federated identity with clientID, revoked or
// not.
func (s *State) GetFederatedIdentity(
	ctx context.Context,
	clientID string,
) (*types.FederatedIdentity, error) {
	return s.db.GetFederatedIdentity(ctx, clientID)
}

// ListFederatedIdentities is every federated identity, revoked ones too.
func (s *State) ListFederatedIdentities(
	ctx context.Context,
) ([]types.FederatedIdentity, error) {
	return s.db.ListFederatedIdentities(ctx)
}

// RevokeFederatedIdentity revokes a federated identity and deletes the
// access tokens it was exchanged for.
func (s *State) RevokeFederatedIdentity(clientID string) error {
	return s.db.RevokeFederatedIdentity(clientID)
}

// ExchangeFederatedToken records a verified ID token as exchanged and mints
// an access token for the federated identity clientID. See
// [hsdb.HSDatabase.ExchangeFederatedToken].
func (s *State) ExchangeFederatedToken(
	clientID, issuer, jti string,
	idTokenExpiry time.Time,
	scopes, tags []string,
	expiration *time.Time,
) (string, *types.OAuthAccessToken, error) {
	return s.db.ExchangeFederatedToken(
		clientID,
		issuer,
		jti,
		idTokenExpiry,
		scopes,
		tags,
		expiration,
	)
}

// DeleteExpiredFederatedTokenUses forgets the exchanged ID tokens that
// expired before cutoff.
func (s *State) DeleteExpiredFederatedTokenUses(cutoff time.Time) (int64, error) {
	return s.db.DeleteExpiredFederatedTokenUses(cutoff)
}

// DestroyRevokedFederatedIdentitiesBefore removes the federated identities
// revoked before cutoff.
func (s *State) DestroyRevokedFederatedIdentitiesBefore(cutoff time.Time) (int64, error) {
	return s.db.DestroyRevokedFederatedIdentitiesBefore(cutoff)
}
