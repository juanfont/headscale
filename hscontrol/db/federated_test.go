package db

import (
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

func createTestFederatedIdentity(t *testing.T, db *HSDatabase) *types.FederatedIdentity {
	t.Helper()

	fi, err := Write(db.DB, func(tx *gorm.DB) (*types.FederatedIdentity, error) {
		return CreateFederatedIdentityFrom(tx, NewFederatedIdentity{
			Issuer:           "https://token.actions.githubusercontent.com",
			Audience:         "headscale.example.com/aud",
			Subject:          "repo:org/repo:*",
			CustomClaimRules: map[string]string{"repository_id": "123"},
			Scopes:           []string{"auth_keys", "auth_keys"},
			Tags:             []string{"tag:ci", "tag:b"},
			Description:      "ci",
		})
	})
	require.NoError(t, err)

	return fi
}

func TestFederatedIdentityCreateAndGet(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	fi := createTestFederatedIdentity(t, db)
	assert.True(t, strings.HasPrefix(fi.ClientID, types.FederatedClientIDPrefix))
	assert.Len(t, fi.ClientID, len(types.FederatedClientIDPrefix)+federatedClientIDLength)
	assert.Equal(t, []string{"auth_keys"}, fi.Scopes, "scopes are folded")
	assert.Equal(t, []string{"tag:b", "tag:ci"}, fi.Tags, "tags are sorted")

	got, err := db.GetFederatedIdentity(t.Context(), fi.ClientID)
	require.NoError(t, err)
	assert.Equal(t, fi.Issuer, got.Issuer)
	assert.Equal(t, map[string]string{"repository_id": "123"}, got.CustomClaimRules)
	assert.Nil(t, got.Revoked)

	all, err := db.ListFederatedIdentities(t.Context())
	require.NoError(t, err)
	require.Len(t, all, 1)
	assert.Equal(t, fi.ClientID, all[0].ClientID)

	// An OAuth client's ID never names a federated identity, nor the
	// reverse.
	_, oauth, err := db.CreateOAuthClient(
		[]string{"auth_keys"},
		[]string{"tag:ci"},
		"",
		nil,
	)
	require.NoError(t, err)
	_, err = db.GetFederatedIdentity(t.Context(), oauth.ClientID)
	require.ErrorIs(t, err, ErrFederatedIdentityNotFound)
	_, err = db.GetOAuthClientByClientID(fi.ClientID)
	require.Error(t, err)
}

func TestFederatedIdentityCreateRejects(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	valid := NewFederatedIdentity{
		Issuer:   "https://issuer.example.com",
		Audience: "aud",
		Subject:  "sub",
		Scopes:   []string{"auth_keys"},
		Tags:     []string{"tag:ci"},
	}

	for name, mutate := range map[string]func(*NewFederatedIdentity){
		"no issuer":   func(f *NewFederatedIdentity) { f.Issuer = "" },
		"no audience": func(f *NewFederatedIdentity) { f.Audience = "" },
		"no subject":  func(f *NewFederatedIdentity) { f.Subject = "" },
		"bad tag":     func(f *NewFederatedIdentity) { f.Tags = []string{"ci"} },
		"bad scope":   func(f *NewFederatedIdentity) { f.Scopes = []string{"nope"} },
	} {
		t.Run(name, func(t *testing.T) {
			f := valid
			mutate(&f)

			_, err := Write(db.DB, func(tx *gorm.DB) (*types.FederatedIdentity, error) {
				return CreateFederatedIdentityFrom(tx, f)
			})
			require.Error(t, err)
		})
	}
}

func TestFederatedTokenExchange(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	fi := createTestFederatedIdentity(t, db)
	idTokenExpiry := time.Now().Add(5 * time.Minute)
	tokenExpiry := time.Now().Add(time.Hour)

	tokenStr, token, err := db.ExchangeFederatedToken(
		fi.ClientID,
		fi.Issuer,
		"jti-1",
		idTokenExpiry,
		fi.Scopes,
		fi.Tags,
		&tokenExpiry,
	)
	require.NoError(t, err)
	assert.Equal(t, fi.ClientID, token.ClientID)

	got, err := db.AuthenticateAccessToken(tokenStr)
	require.NoError(t, err)
	assert.Equal(t, fi.ClientID, got.ClientID)
	assert.Equal(t, fi.Tags, got.Tags)

	// The same ID token is exchanged once; another jti, or the same jti
	// from another issuer, is another token.
	_, _, err = db.ExchangeFederatedToken(
		fi.ClientID,
		fi.Issuer,
		"jti-1",
		idTokenExpiry,
		fi.Scopes,
		fi.Tags,
		&tokenExpiry,
	)
	require.ErrorIs(t, err, ErrFederatedTokenReused)

	_, _, err = db.ExchangeFederatedToken(
		fi.ClientID,
		fi.Issuer,
		"jti-2",
		idTokenExpiry,
		fi.Scopes,
		fi.Tags,
		&tokenExpiry,
	)
	require.NoError(t, err)

	_, _, err = db.ExchangeFederatedToken(
		fi.ClientID,
		"https://other.example.com",
		"jti-1",
		idTokenExpiry,
		fi.Scopes,
		fi.Tags,
		&tokenExpiry,
	)
	require.NoError(t, err)

	// An unknown identity mints nothing and records no use.
	_, _, err = db.ExchangeFederatedToken(
		types.FederatedClientIDPrefix+"000000000000",
		fi.Issuer,
		"jti-3",
		idTokenExpiry,
		nil,
		nil,
		&tokenExpiry,
	)
	require.ErrorIs(t, err, ErrFederatedIdentityNotFound)

	var uses int64

	err = db.DB.Model(&types.FederatedTokenUse{}).
		Where("jti = ?", "jti-3").
		Count(&uses).Error
	require.NoError(t, err)
	assert.Zero(t, uses)

	// Expired uses are forgotten.
	n, err := db.DeleteExpiredFederatedTokenUses(idTokenExpiry.Add(time.Second))
	require.NoError(t, err)
	assert.Equal(t, int64(3), n)
}

func TestFederatedIdentityRevoke(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	fi := createTestFederatedIdentity(t, db)
	exp := time.Now().Add(time.Hour)

	tokenStr, token, err := db.ExchangeFederatedToken(
		fi.ClientID,
		fi.Issuer,
		"jti",
		exp,
		fi.Scopes,
		fi.Tags,
		&exp,
	)
	require.NoError(t, err)

	// A key the token makes holds the identity, which is valid.
	_, err = Write(db.DB, func(tx *gorm.DB) (*types.PreAuthKey, error) {
		pak, _, err := CreatePreAuthKeyFrom(tx, NewPreAuthKey{
			Tags: []string{"tag:ci"}, ByToken: true, Maker: token.ID,
		})

		return pak, err
	})
	require.NoError(t, err)

	require.NoError(t, db.RevokeFederatedIdentity(fi.ClientID))

	// Its tokens are gone, and it exchanges nothing more.
	_, err = db.AuthenticateAccessToken(tokenStr)
	require.Error(t, err)

	_, _, err = db.ExchangeFederatedToken(
		fi.ClientID,
		fi.Issuer,
		"jti-new",
		exp,
		fi.Scopes,
		fi.Tags,
		&exp,
	)
	require.ErrorIs(t, err, ErrFederatedIdentityRevoked)

	_, _, err = db.MintAccessToken(fi.ClientID, fi.Scopes, fi.Tags, &exp)
	require.ErrorIs(t, err, ErrFederatedIdentityRevoked)

	// It stays readable as revoked, and a repeated revoke keeps the first
	// time.
	revoked, err := db.GetFederatedIdentity(t.Context(), fi.ClientID)
	require.NoError(t, err)
	require.NotNil(t, revoked.Revoked)

	require.NoError(t, db.RevokeFederatedIdentity(fi.ClientID))
	again, err := db.GetFederatedIdentity(t.Context(), fi.ClientID)
	require.NoError(t, err)
	assert.Equal(t, revoked.Revoked, again.Revoked)

	require.ErrorIs(
		t,
		db.RevokeFederatedIdentity(types.FederatedClientIDPrefix+"unknown"),
		ErrFederatedIdentityNotFound,
	)
}

// A token whose identity was revoked after it authenticated makes nothing.
func TestFederatedTokenMakerEnded(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	fi := createTestFederatedIdentity(t, db)
	exp := time.Now().Add(time.Hour)

	_, token, err := db.ExchangeFederatedToken(
		fi.ClientID,
		fi.Issuer,
		"jti",
		exp,
		fi.Scopes,
		fi.Tags,
		&exp,
	)
	require.NoError(t, err)

	// Revoke the identity without deleting the token, as a revoke that
	// races with a request that already authenticated leaves it.
	require.NoError(t, db.DB.Model(&types.FederatedIdentity{}).
		Where("client_id = ?", fi.ClientID).
		Update("revoked", time.Now()).Error)

	_, err = Write(db.DB, func(tx *gorm.DB) (*types.PreAuthKey, error) {
		pak, _, err := CreatePreAuthKeyFrom(tx, NewPreAuthKey{
			Tags: []string{"tag:ci"}, ByToken: true, Maker: token.ID,
		})

		return pak, err
	})
	require.ErrorIs(t, err, ErrCredentialEnded)
}
