package db

import (
	"strings"
	"testing"
	"time"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

func TestCreateAPIKey(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	apiKeyStr, apiKey, err := db.CreateAPIKey(nil)
	require.NoError(t, err)
	require.NotNil(t, apiKey)

	// Did we get a valid key?
	assert.NotNil(t, apiKey.Prefix)
	assert.NotNil(t, apiKey.Hash)
	assert.NotEmpty(t, apiKeyStr)

	_, err = db.ListAPIKeys()
	require.NoError(t, err)

	keys, err := db.ListAPIKeys()
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

func TestAPIKeyDoesNotExist(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	key, err := db.GetAPIKey("does-not-exist")
	require.Error(t, err)
	assert.Nil(t, key)
}

func TestValidateAPIKeyOk(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	nowPlus2 := time.Now().Add(2 * time.Hour)
	apiKeyStr, apiKey, err := db.CreateAPIKey(&nowPlus2)
	require.NoError(t, err)
	require.NotNil(t, apiKey)

	valid, err := db.ValidateAPIKey(apiKeyStr)
	require.NoError(t, err)
	assert.True(t, valid)

	// The prefix must start the key, not merely appear in it.
	for _, s := range []string{"x" + apiKeyStr, " " + apiKeyStr} {
		valid, err := db.ValidateAPIKey(s)
		require.Error(t, err, "%q", s)
		assert.False(t, valid, "%q", s)
	}
}

func TestValidateAPIKeyNotOk(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	nowMinus2 := time.Now().Add(time.Duration(-2) * time.Hour)
	apiKeyStr, apiKey, err := db.CreateAPIKey(&nowMinus2)
	require.NoError(t, err)
	require.NotNil(t, apiKey)

	valid, err := db.ValidateAPIKey(apiKeyStr)
	require.NoError(t, err)
	assert.False(t, valid)

	now := time.Now()
	apiKeyStrNow, apiKey, err := db.CreateAPIKey(&now)
	require.NoError(t, err)
	require.NotNil(t, apiKey)

	validNow, err := db.ValidateAPIKey(apiKeyStrNow)
	require.NoError(t, err)
	assert.False(t, validNow)

	validSilly, err := db.ValidateAPIKey("nota.validkey")
	require.Error(t, err)
	assert.False(t, validSilly)

	validWithErr, err := db.ValidateAPIKey("produceerrorkey")
	require.Error(t, err)
	assert.False(t, validWithErr)
}

func TestExpireAPIKey(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	nowPlus2 := time.Now().Add(2 * time.Hour)
	apiKeyStr, apiKey, err := db.CreateAPIKey(&nowPlus2)
	require.NoError(t, err)
	require.NotNil(t, apiKey)

	valid, err := db.ValidateAPIKey(apiKeyStr)
	require.NoError(t, err)
	assert.True(t, valid)

	err = db.ExpireAPIKey(apiKey)
	require.NoError(t, err)
	assert.NotNil(t, apiKey.Expiration)

	notValid, err := db.ValidateAPIKey(apiKeyStr)
	require.NoError(t, err)
	assert.False(t, notValid)
}

func TestAPIKeyWithPrefix(t *testing.T) {
	tests := []struct {
		name string
		test func(*testing.T, *HSDatabase)
	}{
		{
			name: "new_key_with_prefix",
			test: func(t *testing.T, db *HSDatabase) {
				t.Helper()

				keyStr, apiKey, err := db.CreateAPIKey(nil)
				require.NoError(t, err)

				// Verify format: hskey-api-{12-char-prefix}-{64-char-secret}
				assert.True(t, strings.HasPrefix(keyStr, "hskey-api-"))

				_, prefixAndSecret, found := strings.Cut(keyStr, "hskey-api-")
				assert.True(t, found)
				assert.GreaterOrEqual(t, len(prefixAndSecret), 12+1+64)

				prefix := prefixAndSecret[:12]
				assert.Len(t, prefix, 12)
				assert.Equal(t, byte('-'), prefixAndSecret[12])
				secret := prefixAndSecret[13:]
				assert.Len(t, secret, 64)

				// Verify stored fields
				assert.Len(t, apiKey.Prefix, types.NewAPIKeyPrefixLength)
				assert.NotNil(t, apiKey.Hash)
			},
		},
		{
			name: "new_key_can_be_retrieved",
			test: func(t *testing.T, db *HSDatabase) {
				t.Helper()

				keyStr, createdKey, err := db.CreateAPIKey(nil)
				require.NoError(t, err)

				// Validate the created key
				valid, err := db.ValidateAPIKey(keyStr)
				require.NoError(t, err)
				assert.True(t, valid)

				// Verify prefix is correct length
				assert.Len(t, createdKey.Prefix, types.NewAPIKeyPrefixLength)
			},
		},
		{
			name: "invalid_key_format_rejected",
			test: func(t *testing.T, db *HSDatabase) {
				t.Helper()

				invalidKeys := []string{
					"",
					"hskey-api-short",
					"hskey-api-ABCDEFGHIJKL-tooshort",
					"hskey-api-ABC$EFGHIJKL-" + strings.Repeat("a", 64),
					// missing separator
					"hskey-api-ABCDEFGHIJKL" + strings.Repeat("a", 64),
				}

				for _, invalidKey := range invalidKeys {
					valid, err := db.ValidateAPIKey(invalidKey)
					require.Error(t, err, "key should be rejected: %s", invalidKey)
					assert.False(t, valid)
				}
			},
		},
		{
			// TODO(kradalby): remove in 0.32 with legacy key formats (announced).
			name: "legacy_key_still_works",
			test: func(t *testing.T, db *HSDatabase) {
				t.Helper()

				// Insert legacy API key directly (7-char prefix + 32-char secret)
				legacyPrefix := "abcdefg"
				legacySecret := strings.Repeat("x", 32)
				legacyKey := legacyPrefix + "." + legacySecret
				hash, err := bcrypt.GenerateFromPassword(
					[]byte(legacySecret),
					bcrypt.MinCost,
				)
				require.NoError(t, err)

				now := time.Now()
				err = db.DB.Exec(
					`
					INSERT INTO credentials (kind, identifier, hash, created_at)
					VALUES (?, ?, ?, ?)
				`,
					types.CredentialAPIKey,
					legacyPrefix,
					hash,
					now,
				).Error
				require.NoError(t, err)

				// Validate legacy key through the v2 path, which must also
				// upgrade the stored hash.
				key, err := db.AuthenticateAPIKey(legacyKey)
				require.NoError(t, err)
				assert.True(t, strings.HasPrefix(string(key.Hash), hashPrefixSHA256))

				stored, err := db.GetAPIKey(legacyPrefix)
				require.NoError(t, err)
				assert.True(
					t,
					strings.HasPrefix(string(stored.Hash), hashPrefixSHA256),
					"legacy key must be rehashed on first auth",
				)

				valid, err := db.ValidateAPIKey(legacyKey)
				require.NoError(t, err)
				assert.True(t, valid)
			},
		},
		{
			name: "wrong_secret_rejected",
			test: func(t *testing.T, db *HSDatabase) {
				t.Helper()

				keyStr, _, err := db.CreateAPIKey(nil)
				require.NoError(t, err)

				// Tamper with the secret
				_, prefixAndSecret, _ := strings.Cut(keyStr, "hskey-api-")
				prefix := prefixAndSecret[:12]
				tamperedKey := "hskey-api-" + prefix + "-" + strings.Repeat("x", 64)

				valid, err := db.ValidateAPIKey(tamperedKey)
				require.Error(t, err)
				assert.False(t, valid)
			},
		},
		{
			name: "expired_key_rejected",
			test: func(t *testing.T, db *HSDatabase) {
				t.Helper()

				// Create expired key
				expired := time.Now().Add(-1 * time.Hour)
				keyStr, _, err := db.CreateAPIKey(&expired)
				require.NoError(t, err)

				// Should fail validation
				valid, err := db.ValidateAPIKey(keyStr)
				require.NoError(t, err)
				assert.False(t, valid)
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			db, err := newSQLiteTestDB(t)
			require.NoError(t, err)

			tt.test(t, db)
		})
	}
}

func TestGetAPIKeyByID(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	// Create an API key
	_, apiKey, err := db.CreateAPIKey(nil)
	require.NoError(t, err)
	require.NotNil(t, apiKey)

	// Retrieve by ID
	retrievedKey, err := db.GetAPIKeyByID(apiKey.ID)
	require.NoError(t, err)
	require.NotNil(t, retrievedKey)
	assert.Equal(t, apiKey.ID, retrievedKey.ID)
	assert.Equal(t, apiKey.Prefix, retrievedKey.Prefix)
}

func TestGetAPIKeyByIDNotFound(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	// Try to get a non-existent key by ID
	key, err := db.GetAPIKeyByID(99999)
	require.Error(t, err)
	assert.Nil(t, key)
}

// TestAPIKeyLazyRehashesBcrypt seeds a new-format key whose secret is stored as
// a legacy bcrypt hash and asserts that authenticating it upgrades the stored
// hash to SHA-256, while continuing to authenticate.
//
// TODO(kradalby): remove in 0.32 with bcrypt/Argon2id support.
func TestAPIKeyLazyRehashesBcrypt(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	prefix := "abcdefghijkl"
	secret := strings.Repeat("a", 64)
	keyStr := "hskey-api-" + prefix + "-" + secret

	hash, err := bcrypt.GenerateFromPassword([]byte(secret), bcrypt.MinCost)
	require.NoError(t, err)

	err = db.DB.Exec(
		`INSERT INTO credentials (kind, identifier, hash, created_at) VALUES (?, ?, ?, ?)`,
		types.CredentialAPIKey,
		prefix,
		hash,
		time.Now(),
	).Error
	require.NoError(t, err)

	valid, err := db.ValidateAPIKey(keyStr)
	require.NoError(t, err)
	assert.True(t, valid)

	stored, err := db.GetAPIKey(prefix)
	require.NoError(t, err)
	assert.True(
		t,
		strings.HasPrefix(string(stored.Hash), hashPrefixSHA256),
		"a bcrypt-stored key must be rehashed to SHA-256 on first auth",
	)

	valid, err = db.ValidateAPIKey(keyStr)
	require.NoError(t, err)
	assert.True(t, valid, "key must still authenticate against the upgraded hash")
}

// TestCredentialKindsAreIsolated asserts that ids and identifiers, which now
// share one table, never let an operation or secret of one kind reach another.
func TestCredentialKindsAreIsolated(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	apiKeyStr, apiKey, err := db.CreateAPIKey(nil)
	require.NoError(t, err)

	pakNew, err := db.CreatePreAuthKey(nil, true, false, nil, []string{"tag:x"})
	require.NoError(t, err)

	// A pre-auth key id is not an API key and vice versa.
	_, err = db.GetAPIKeyByID(pakNew.ID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)
	require.ErrorIs(t, db.DestroyAPIKey(types.APIKey{ID: pakNew.ID}), ErrAPIKeyNotFound)
	require.ErrorIs(t, db.ExpireAPIKey(&types.APIKey{ID: pakNew.ID}), ErrAPIKeyNotFound)
	require.ErrorIs(t, db.SetAPIKeyUser(pakNew.ID, 1), ErrAPIKeyNotFound)

	_, err = db.GetPreAuthKeyByID(apiKey.ID)
	require.ErrorIs(t, err, gorm.ErrRecordNotFound)

	// Both rows survived the cross-kind attempts.
	_, err = db.GetPreAuthKeyByID(pakNew.ID)
	require.NoError(t, err)

	_, err = db.GetAPIKeyByID(apiKey.ID)
	require.NoError(t, err)

	// A secret presented under another kind's prefix is rejected.
	_, apiRest, _ := strings.Cut(apiKeyStr, apiKeyPrefix)
	_, err = db.GetPreAuthKey(authKeyPrefix + apiRest)
	require.ErrorIs(t, err, ErrPreAuthKeyNotFound)

	_, pakRest, _ := strings.Cut(pakNew.Key, authKeyPrefix)
	_, err = db.AuthenticateAPIKey(apiKeyPrefix + pakRest)
	require.ErrorIs(t, err, ErrAPIKeyNotFound)
}

// TestAPIKeyLastSeen: a use is recorded, in UTC to the microsecond, and at
// most once in apiKeyLastSeenEvery, so a busy key does not write each
// request. A refused key records nothing.
func TestAPIKeyLastSeen(t *testing.T) {
	db, err := newSQLiteTestDB(t)
	require.NoError(t, err)

	secret, key, err := db.CreateAPIKey(nil)
	require.NoError(t, err)

	seen := func() *time.Time {
		c, err := db.GetAPIKeyCredential(key.ID)
		require.NoError(t, err)

		return c.LastSeen
	}

	setSeen := func(at time.Time) {
		require.NoError(
			t,
			db.DB.Model(&types.Credential{}).
				Where("id = ?", key.ID).
				Update("last_seen", at).
				Error,
		)
	}

	require.Nil(t, seen(), "never used")

	before := time.Now()
	_, err = db.AuthenticateAPIKey(secret)
	require.NoError(t, err)

	first := seen()
	require.NotNil(t, first)
	require.False(t, first.Before(before.Truncate(time.Microsecond)))
	require.Zero(t, first.Nanosecond()%int(time.Microsecond))

	recent := time.Now().Add(-apiKeyLastSeenEvery / 2).UTC().Truncate(time.Microsecond)
	setSeen(recent)

	ok, err := db.ValidateAPIKey(secret)
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, recent.Equal(*seen()), "a use within the interval writes nothing")

	setSeen(time.Now().Add(-2 * apiKeyLastSeenEvery).UTC())

	_, err = db.AuthenticateAPIKey(secret)
	require.NoError(t, err)
	require.True(t, seen().After(recent), "an older use is written again")

	stale := time.Now().Add(-2 * apiKeyLastSeenEvery).UTC().Truncate(time.Microsecond)
	setSeen(stale)
	require.NoError(t, db.RevokeAPIKey(key.ID))

	_, err = db.AuthenticateAPIKey(secret)
	require.ErrorIs(t, err, ErrAPIKeyRevoked)
	require.True(t, stale.Equal(*seen()), "a refused key is not a use")
}

// TestAPIKeyLastSeenFromTheRow: requests that read the key before either
// records its use decide from the stored last use, not from what they read:
// a late earlier use does not move it back, and a second use inside the
// interval writes nothing.
func TestAPIKeyLastSeenFromTheRow(t *testing.T) {
	test := func(t *testing.T, db *HSDatabase) {
		t.Helper()

		_, key, err := db.CreateAPIKey(nil)
		require.NoError(t, err)

		read := func() *types.Credential {
			c, err := db.GetAPIKeyCredential(key.ID)
			require.NoError(t, err)

			return c
		}

		early, late, again := read(), read(), read()

		t0 := time.Now()
		later := t0.Add(apiKeyLastSeenEvery / 2)

		require.NoError(t, recordAPIKeyUse(db.DB, late, later))
		require.NoError(t, recordAPIKeyUse(db.DB, early, t0))
		require.True(
			t,
			later.UTC().Truncate(time.Microsecond).Equal(*read().LastSeen),
			"a late earlier use moved it back",
		)

		require.NoError(t, recordAPIKeyUse(db.DB, again, later.Add(time.Second)))
		require.True(
			t,
			later.UTC().Truncate(time.Microsecond).Equal(*read().LastSeen),
			"a second write inside the interval",
		)
	}

	t.Run("sqlite", func(t *testing.T) {
		db, err := newSQLiteTestDB(t)
		require.NoError(t, err)
		test(t, db)
	})
	t.Run("postgres", func(t *testing.T) { test(t, newPostgresTestDB(t)) })
}

// TestAPIKeyUseWaitsForAnEnd: a revoke or an expiry of a key that has not
// committed holds the write of the key's use, which then refuses the key: no
// request comes out of authentication valid after the end answered.
func TestAPIKeyUseWaitsForAnEnd(t *testing.T) {
	test := func(t *testing.T, db *HSDatabase) {
		t.Helper()

		for _, end := range []struct {
			name string
			hold func(tx *gorm.DB, id uint64) error
			want error
		}{
			{
				"revoke",
				func(tx *gorm.DB, id uint64) error {
					return revokeCredential(tx, types.CredentialAPIKey, "id = ?", id, ErrAPIKeyNotFound)
				},
				ErrAPIKeyRevoked,
			},
			{
				"expire",
				func(tx *gorm.DB, id uint64) error {
					return tx.Model(&types.Credential{}).Where("id = ?", id).Update("expiration", time.Now().Add(-time.Second)).Error
				},
				ErrAPIKeyExpired,
			},
		} {
			secret, key, err := db.CreateAPIKey(new(time.Now().Add(time.Hour)))
			require.NoError(t, err)

			err = whileHeld(t, db,
				func(tx *gorm.DB) error { return end.hold(tx, key.ID) },
				func() error {
					_, err := db.AuthenticateAPIKey(secret)

					return err
				})
			require.ErrorIs(t, err, end.want, end.name)
		}
	}

	t.Run("sqlite", func(t *testing.T) {
		db, err := newSQLiteTestDB(t)
		require.NoError(t, err)
		test(t, db)
	})
	t.Run("postgres", func(t *testing.T) { test(t, newPostgresTestDB(t)) })
}

// TestCredentialTimesInAnyZone: a key near its expiry authenticates as its
// instant says, and the removal takes what was revoked before its cutoff,
// whatever the server's zone and whatever offset a time was stored with.
// SQLite compares stored times as text, so a time compared in SQL with
// another offset is off by the difference.
func TestCredentialTimesInAnyZone(t *testing.T) {
	zones := map[string]*time.Location{
		"UTC":   time.UTC,
		"east":  time.FixedZone("east", 9*60*60),
		"west":  time.FixedZone("west", -5*60*60),
		"south": time.FixedZone("south", -(3*60+30)*60),
	}

	test := func(t *testing.T, db *HSDatabase) {
		t.Helper()

		//nolint:gosmopolitan // the server's zone is what the test varies
		local := time.Local

		//nolint:gosmopolitan // the server's zone is what the test varies
		t.Cleanup(func() { time.Local = local })

		for serverName, server := range zones {
			for storedName, stored := range zones {
				//nolint:gosmopolitan // the server's zone is what the test varies
				time.Local = server
				name := "server " + serverName + ", stored " + storedName

				soon, _, err := db.CreateAPIKey(
					new(time.Now().Add(30 * time.Minute).In(stored)),
				)
				require.NoError(t, err)

				_, err = db.AuthenticateAPIKey(soon)
				require.NoError(t, err, "%s: expires in 30 minutes", name)

				gone, _, err := db.CreateAPIKey(
					new(time.Now().Add(-30 * time.Minute).In(stored)),
				)
				require.NoError(t, err)

				_, err = db.AuthenticateAPIKey(gone)
				require.ErrorIs(
					t,
					err,
					ErrAPIKeyExpired,
					"%s: expired 30 minutes ago",
					name,
				)
			}

			//nolint:gosmopolitan // the server's zone is what the test varies
			time.Local = server

			_, key, err := db.CreateAPIKey(nil)
			require.NoError(t, err)
			require.NoError(t, db.RevokeAPIKey(key.ID))

			removed, err := db.DestroyRevokedCredentialsBefore(
				time.Now().Add(-30 * time.Minute),
			)
			require.NoError(t, err)
			require.Zero(t, removed, "server %s: revoked after the cutoff", serverName)

			removed, err = db.DestroyRevokedCredentialsBefore(
				time.Now().Add(30 * time.Minute),
			)
			require.NoError(t, err)
			require.Equal(
				t,
				int64(1),
				removed,
				"server %s: revoked before the cutoff",
				serverName,
			)
		}
	}

	t.Run("sqlite", func(t *testing.T) {
		db, err := newSQLiteTestDB(t)
		require.NoError(t, err)
		test(t, db)
	})
	t.Run("postgres", func(t *testing.T) { test(t, newPostgresTestDB(t)) })
}
