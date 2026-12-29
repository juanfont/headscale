package db

import (
	"database/sql"
	"path/filepath"
	"testing"

	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"gorm.io/gorm"
)

// TestSQLiteCommitUnderAReader: another program that reads the file, such as a
// backup, makes the COMMIT of a rollback journal fail. Only that write is lost.
func TestSQLiteCommitUnderAReader(t *testing.T) {
	create := func(tx *gorm.DB, name string) error {
		return tx.Create(&types.User{Name: name}).Error
	}

	writes := map[string]func(db *HSDatabase, name string) error{
		"write": func(db *HSDatabase, name string) error {
			return db.Write(func(tx *gorm.DB) error { return create(tx, name) })
		},
		"transaction": func(db *HSDatabase, name string) error {
			return db.DB.Transaction(func(tx *gorm.DB) error { return create(tx, name) })
		},
		"statement": func(db *HSDatabase, name string) error {
			return create(db.DB, name)
		},
	}

	for journal, wal := range map[string]bool{"delete": false, "wal": true} {
		for name, write := range writes {
			t.Run(journal+"/"+name, func(t *testing.T) {
				cfg := sqliteTestConfig(filepath.Join(t.TempDir(), "headscale.db"))
				cfg.Database.Sqlite.WriteAheadLog = wal

				db, err := NewHeadscaleDatabase(t.Context(), cfg)
				require.NoError(t, err)

				defer db.Close()

				require.NoError(t, write(db, "before"))
				require.NoError(t, db.DB.Exec("PRAGMA busy_timeout = 50").Error)

				other, err := sql.Open("sqlite", cfg.Database.Sqlite.Path)
				require.NoError(t, err)

				defer other.Close()

				reader, err := other.BeginTx(t.Context(), nil)
				require.NoError(t, err)

				var count int
				require.NoError(
					t,
					reader.QueryRowContext(t.Context(), "SELECT count(*) FROM users").
						Scan(&count),
				)

				err = write(db, "during")
				want := []string{"before", "after"}

				if wal {
					require.NoError(t, err)

					want = []string{"before", "during", "after"}
				} else {
					require.ErrorContains(t, err, "SQLITE_BUSY")
				}

				require.NoError(t, reader.Rollback())
				require.NoError(t, write(db, "after"))

				rows, err := other.QueryContext(
					t.Context(),
					"SELECT name FROM users ORDER BY id",
				)
				require.NoError(t, err)

				defer rows.Close()

				var stored []string

				for rows.Next() {
					var name string
					require.NoError(t, rows.Scan(&name))

					stored = append(stored, name)
				}

				require.NoError(t, rows.Err())
				assert.Equal(t, want, stored)
			})
		}
	}
}
