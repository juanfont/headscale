package db

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"tailscale.com/util/rands"
	"tailscale.com/util/set"
)

var (
	ErrFederatedIdentityNotFound = fmt.Errorf(
		"federated identity not found: %w",
		gorm.ErrRecordNotFound,
	)
	ErrFederatedIdentityRevoked = errors.New("federated identity revoked")
	ErrFederatedIdentityInvalid = errors.New("federated identity invalid")

	// ErrFederatedTokenReused is an ID token that was exchanged before.
	ErrFederatedTokenReused = errors.New("ID token was already exchanged")
)

// federatedClientIDLength is the length of the random part of a federated
// identity's client ID, after [types.FederatedClientIDPrefix].
const federatedClientIDLength = 12

// federatedIdentitiesDDL are the tables of workload identity federation, as
// 202612170000-federated-identities makes them, for SQLite (as schema.sql
// holds them) and PostgreSQL.
//
// A federated identity has no secret, so it is not a row of credentials,
// whose checks require a hash; the access tokens it is exchanged for are
// (kind oauth_token, client_id naming the identity).
const (
	federatedIdentitiesDDLSQLite = `CREATE TABLE federated_identities(
  id integer PRIMARY KEY AUTOINCREMENT,
  client_id text NOT NULL,
  issuer text NOT NULL,
  audience text NOT NULL,
  subject text NOT NULL,
  custom_claim_rules text,
  scopes text,
  tags text,
  description text,
  user_id integer,
  created_at datetime,
  revoked datetime,

  CONSTRAINT fk_federated_identities_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
)`

	federatedIdentitiesDDLPostgres = `CREATE TABLE federated_identities(
  id bigserial PRIMARY KEY,
  client_id text NOT NULL,
  issuer text NOT NULL,
  audience text NOT NULL,
  subject text NOT NULL,
  custom_claim_rules text,
  scopes text,
  tags text,
  description text,
  user_id bigint,
  created_at timestamptz,
  revoked timestamptz,

  CONSTRAINT fk_federated_identities_user FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE SET NULL
)`

	federatedTokenUsesDDLSQLite = `CREATE TABLE federated_token_uses(
  issuer text NOT NULL,
  jti text NOT NULL,
  expiration datetime NOT NULL,

  PRIMARY KEY(issuer, jti)
)`

	federatedTokenUsesDDLPostgres = `CREATE TABLE federated_token_uses(
  issuer text NOT NULL,
  jti text NOT NULL,
  expiration timestamptz NOT NULL,

  PRIMARY KEY(issuer, jti)
)`
)

// federatedIndexes are created with the tables.
var federatedIndexes = []string{
	`CREATE UNIQUE INDEX idx_federated_identities_client_id ON federated_identities(client_id)`,
	`CREATE INDEX idx_federated_identities_user_id ON federated_identities(user_id)`,
	`CREATE INDEX idx_federated_token_uses_expiration ON federated_token_uses(expiration)`,
}

// addFederatedIdentities creates the tables of workload identity federation
// in one transaction, and is a no-op once they exist. Both InitSchema and
// 202612170000-federated-identities run it, so fresh and upgraded databases
// match.
func addFederatedIdentities(tx *gorm.DB) error {
	if tx.Migrator().HasTable(&types.FederatedIdentity{}) {
		return nil
	}

	return tx.Transaction(func(tx *gorm.DB) error {
		ddl := []string{federatedIdentitiesDDLSQLite, federatedTokenUsesDDLSQLite}
		if tx.Name() != sqlite.DriverName {
			ddl = []string{federatedIdentitiesDDLPostgres, federatedTokenUsesDDLPostgres}
		}

		for _, stmt := range append(ddl, federatedIndexes...) {
			err := tx.Exec(stmt).Error
			if err != nil {
				return fmt.Errorf("creating federated identity tables: %w", err)
			}
		}

		return nil
	})
}

// NewFederatedIdentity is what a federated identity is made from.
type NewFederatedIdentity struct {
	Issuer, Audience, Subject string
	// AudienceBase, when Audience is empty, makes the audience: it and the
	// client ID, as Tailscale makes api.tailscale.com/<client ID>.
	AudienceBase     string
	CustomClaimRules map[string]string
	Scopes, Tags     []string
	Description      string
	// CreatedBy is the user who made the identity (informational), or nil.
	CreatedBy *types.UserID
	// Maker is the credential that asks for the identity; see
	// [holdCredential].
	Maker uint64
}

// CreateFederatedIdentityFrom makes the identity f describes, its tags
// spelled as tags and its scopes known, each folded and sorted. The caller
// has checked the issuer and the patterns; this checks only that they are
// there.
func CreateFederatedIdentityFrom(
	tx *gorm.DB,
	f NewFederatedIdentity,
) (*types.FederatedIdentity, error) {
	clientID := types.FederatedClientIDPrefix + rands.HexString(federatedClientIDLength)

	if f.Audience == "" && f.AudienceBase != "" {
		f.Audience = f.AudienceBase + clientID
	}

	if f.Issuer == "" || f.Audience == "" || f.Subject == "" {
		return nil, fmt.Errorf(
			"%w: issuer, audience and subject are required",
			ErrFederatedIdentityInvalid,
		)
	}

	tags, err := validateACLTags(f.Tags)
	if err != nil {
		return nil, err
	}

	err = validateScopes(f.Scopes)
	if err != nil {
		return nil, err
	}

	var maker *types.User

	// As for an OAuth client: a maker deleted while the request ran leaves
	// user_id null, and the user is held before the credential that asks.
	if f.CreatedBy != nil {
		maker, err = holdUser(tx, *f.CreatedBy)
		if errors.Is(err, ErrUserNotFound) {
			maker, err = nil, nil
		}

		if err != nil {
			return nil, err
		}
	}

	err = holdCredential(tx, f.Maker)
	if err != nil {
		return nil, err
	}

	scopes := set.SetOf(f.Scopes).Slice()
	slices.Sort(scopes)

	now := time.Now().UTC()
	fi := types.FederatedIdentity{
		ClientID:         clientID,
		Issuer:           f.Issuer,
		Audience:         f.Audience,
		Subject:          f.Subject,
		CustomClaimRules: f.CustomClaimRules,
		Scopes:           scopes,
		Tags:             tags,
		Description:      f.Description,
		CreatedAt:        &now,
	}

	if maker != nil {
		fi.UserID = &maker.ID
	}

	err = tx.Create(&fi).Error
	if err != nil {
		return nil, fmt.Errorf("saving federated identity: %w", err)
	}

	return &fi, nil
}

// GetFederatedIdentity is the federated identity with clientID, revoked or
// not.
func GetFederatedIdentity(
	rx *gorm.DB,
	clientID string,
) (*types.FederatedIdentity, error) {
	// Every client ID of a federated identity starts so; another is not
	// looked up, which keeps an OAuth client's ID from ever naming one.
	if !strings.HasPrefix(clientID, types.FederatedClientIDPrefix) {
		return nil, ErrFederatedIdentityNotFound
	}

	var fi types.FederatedIdentity

	err := rx.Where("client_id = ?", clientID).First(&fi).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrFederatedIdentityNotFound
	}

	if err != nil {
		return nil, err
	}

	return &fi, nil
}

// GetFederatedIdentity is the federated identity with clientID, revoked or
// not.
func (hsdb *HSDatabase) GetFederatedIdentity(
	ctx context.Context,
	clientID string,
) (*types.FederatedIdentity, error) {
	return GetFederatedIdentity(hsdb.DB.WithContext(ctx), clientID)
}

// ListFederatedIdentities is every federated identity, revoked ones too, in
// the order they were made.
func (hsdb *HSDatabase) ListFederatedIdentities(
	ctx context.Context,
) ([]types.FederatedIdentity, error) {
	var out []types.FederatedIdentity

	err := hsdb.DB.WithContext(ctx).Order("id").Find(&out).Error

	return out, err
}

// RevokeFederatedIdentity revokes the identity, as Tailscale's DELETE does:
// the row stays retrievable, revoked, and the access tokens it was exchanged
// for are deleted in the same transaction, so none of them authenticates
// after the revoke answers. An identity that is revoked already keeps its
// first time.
func (hsdb *HSDatabase) RevokeFederatedIdentity(clientID string) error {
	return hsdb.Write(func(tx *gorm.DB) error {
		res := tx.Model(&types.FederatedIdentity{}).Where("client_id = ?", clientID).
			Update("revoked", gorm.Expr("COALESCE(revoked, ?)", revokedNow()))
		if res.Error != nil {
			return res.Error
		}

		if res.RowsAffected == 0 {
			return ErrFederatedIdentityNotFound
		}

		err := tx.Where("kind = ? AND client_id = ?", types.CredentialOAuthToken, clientID).
			Delete(&types.Credential{}).
			Error
		if err != nil {
			return fmt.Errorf("deleting access tokens: %w", err)
		}

		return nil
	})
}

// ExchangeFederatedToken records the ID token issuer and jti name, valid
// until expiration, as exchanged, and mints an access token for the
// federated identity clientID, in one transaction: an ID token is exchanged
// once ([ErrFederatedTokenReused] after), and a failed mint leaves it
// unused. The identity is held while it is not revoked, as
// [HSDatabase.MintAccessToken] holds an OAuth client.
func (hsdb *HSDatabase) ExchangeFederatedToken(
	clientID, issuer, jti string,
	expiration time.Time,
	scopes, tags []string,
	tokenExpiration *time.Time,
) (string, *types.OAuthAccessToken, error) {
	type minted struct {
		secret string
		cred   *types.Credential
	}

	m, err := Write(hsdb.DB, func(tx *gorm.DB) (minted, error) {
		err := holdTokenIssuer(tx, clientID)
		if err != nil {
			return minted{}, err
		}

		res := tx.Clauses(clause.OnConflict{DoNothing: true}).
			Create(&types.FederatedTokenUse{
				Issuer:     issuer,
				JTI:        jti,
				Expiration: expiration.UTC(),
			})
		if res.Error != nil {
			return minted{}, fmt.Errorf("recording ID token: %w", res.Error)
		}

		if res.RowsAffected == 0 {
			return minted{}, ErrFederatedTokenReused
		}

		secret, cred, err := mintAccessToken(tx, clientID, scopes, tags, tokenExpiration)

		return minted{secret, cred}, err
	})
	if err != nil {
		return "", nil, err
	}

	return m.secret, credentialToOAuthAccessToken(m.cred), nil
}

// DeleteExpiredFederatedTokenUses forgets the ID tokens that expired before
// cutoff, which are refused for their expiry, and returns how many.
func (hsdb *HSDatabase) DeleteExpiredFederatedTokenUses(cutoff time.Time) (int64, error) {
	res := hsdb.DB.Where("expiration < ?", cutoff.UTC()).
		Delete(&types.FederatedTokenUse{})

	return res.RowsAffected, res.Error
}

// DestroyRevokedFederatedIdentitiesBefore removes every federated identity
// revoked before cutoff, as [HSDatabase.DestroyRevokedCredentialsBefore]
// removes revoked OAuth clients, and returns how many. Its access tokens
// went with the revoke.
func (hsdb *HSDatabase) DestroyRevokedFederatedIdentitiesBefore(
	cutoff time.Time,
) (int64, error) {
	var revoked []types.FederatedIdentity

	err := hsdb.DB.Select("id", "revoked").
		Where("revoked IS NOT NULL").
		Find(&revoked).Error
	if err != nil {
		return 0, err
	}

	// Compared here as instants, as the credentials are: SQLite compares
	// stored times as text.
	var ids []uint64

	for _, fi := range revoked {
		if fi.Revoked.Before(cutoff) {
			ids = append(ids, fi.ID)
		}
	}

	if len(ids) == 0 {
		return 0, nil
	}

	res := hsdb.DB.Delete(&types.FederatedIdentity{}, ids)

	return res.RowsAffected, res.Error
}

// holdTokenIssuer holds the issuer of the access tokens with clientID, an
// OAuth client or a federated identity, while it is not revoked, or returns
// why it cannot: the issuer is revoked, or there is none. Their client IDs
// never coincide (see [types.FederatedClientIDPrefix]), so clientID names
// one row of one table.
func holdTokenIssuer(tx *gorm.DB, clientID string) error {
	if !strings.HasPrefix(clientID, types.FederatedClientIDPrefix) {
		err := holdRow(
			tx,
			"kind = ? AND identifier = ?",
			types.CredentialOAuthClient,
			clientID,
		)
		if !errors.Is(err, ErrCredentialEnded) {
			return err
		}

		var n int64

		err = tx.Model(&types.Credential{}).
			Where("kind = ? AND identifier = ?", types.CredentialOAuthClient, clientID).
			Count(&n).Error
		if err != nil {
			return err
		}

		if n == 0 {
			return ErrOAuthClientNotFound
		}

		return ErrOAuthClientRevoked
	}

	// As holdRow: an update that changes nothing locks the row on
	// PostgreSQL, and waits for a revoke that is open.
	res := tx.Model(&types.FederatedIdentity{}).
		Where("client_id = ? AND revoked IS NULL", clientID).
		Update("revoked", gorm.Expr("revoked"))
	if res.Error != nil {
		return fmt.Errorf("holding federated identity: %w", res.Error)
	}

	if res.RowsAffected > 0 {
		return nil
	}

	_, err := GetFederatedIdentity(tx, clientID)
	if err != nil {
		return err
	}

	return ErrFederatedIdentityRevoked
}

// tokenIssuerValid reports whether the issuer of the access tokens with
// clientID, an OAuth client or a federated identity, is there and not
// revoked: nil, or [ErrAccessTokenClientRevoked], or the error of the read.
func tokenIssuerValid(rx *gorm.DB, clientID string) error {
	var revoked *time.Time

	var err error

	if strings.HasPrefix(clientID, types.FederatedClientIDPrefix) {
		var fi *types.FederatedIdentity

		fi, err = GetFederatedIdentity(rx, clientID)
		if err == nil {
			revoked = fi.Revoked
		}
	} else {
		var client types.Credential

		err = rx.First(
			&client,
			"kind = ? AND identifier = ?",
			types.CredentialOAuthClient,
			clientID,
		).Error
		revoked = client.Revoked
	}

	if errors.Is(err, gorm.ErrRecordNotFound) || (err == nil && revoked != nil) {
		return ErrAccessTokenClientRevoked
	}

	return err
}
