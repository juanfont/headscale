package ha

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"gorm.io/gorm"
)

const (
	fencingPluginName = "headscale:ha_fencing"

	postgresFenceSQL = `SELECT 1 FROM ha_leases WHERE name = $1 AND holder_id = $2 AND epoch = $3 AND expires_at > now() FOR SHARE`
	genericFenceSQL  = `SELECT 1 FROM ha_leases WHERE name = ? AND holder_id = ? AND epoch = ? AND expires_at > CURRENT_TIMESTAMP`
)

// FencingPlugin is a GORM plugin that enforces transactional lease fencing on
// every database mutation (Create, Update, Delete, and mutating Raw/Exec
// statements). Because Headscale runs with SkipDefaultTransaction=false,
// single-statement GORM writes run inside a transaction; registering after
// gorm:begin_transaction executes SELECT ... FOR SHARE on the exact *sql.Tx
// connection so the fence check and the write commit atomically.
type FencingPlugin struct {
	fencer Fencer
}

// NewFencingPlugin creates a GORM plugin enforcing fencing for fencer.
func NewFencingPlugin(fencer Fencer) *FencingPlugin {
	return &FencingPlugin{fencer: fencer}
}

func (p *FencingPlugin) Name() string {
	return fencingPluginName
}

func (p *FencingPlugin) Initialize(db *gorm.DB) error {
	if p.fencer == nil {
		return nil
	}

	if err := db.Callback().Create().
		After("gorm:begin_transaction").
		Before("gorm:before_create").
		Register("ha:fence_create", p.fenceMutation); err != nil {
		return fmt.Errorf("ha: registering create fence callback: %w", err)
	}

	if err := db.Callback().Update().
		After("gorm:begin_transaction").
		Before("gorm:before_update").
		Register("ha:fence_update", p.fenceMutation); err != nil {
		return fmt.Errorf("ha: registering update fence callback: %w", err)
	}

	if err := db.Callback().Delete().
		After("gorm:begin_transaction").
		Before("gorm:before_delete").
		Register("ha:fence_delete", p.fenceMutation); err != nil {
		return fmt.Errorf("ha: registering delete fence callback: %w", err)
	}

	if err := db.Callback().Raw().
		Before("gorm:raw").
		Register("ha:fence_raw", p.fenceRaw); err != nil {
		return fmt.Errorf("ha: registering raw fence callback: %w", err)
	}

	return nil
}

func (p *FencingPlugin) fenceMutation(tx *gorm.DB) {
	if tx.Error != nil || tx.DryRun {
		return
	}

	if tx.Statement != nil && strings.EqualFold(tx.Statement.Table, "ha_leases") {
		return
	}

	p.verifyFence(tx)
}

func (p *FencingPlugin) fenceRaw(tx *gorm.DB) {
	if tx.Error != nil || tx.DryRun || tx.Statement == nil {
		return
	}

	rawSQL := tx.Statement.SQL.String()
	if isReadOnlySQL(rawSQL) {
		return
	}

	p.verifyFence(tx)
}

func (p *FencingPlugin) verifyFence(tx *gorm.DB) {
	// 1. Fast in-memory monotonic watchdog check before hitting the DB.
	if err := p.fencer.CheckLocal(); err != nil {
		recordFencedWrite()
		_ = tx.AddError(fmt.Errorf("%w: %w", ErrFenced, err))
		return
	}

	if tx.Statement == nil || tx.Statement.ConnPool == nil {
		recordFencedWrite()
		_ = tx.AddError(fmt.Errorf("%w: missing database connection pool", ErrFenced))
		return
	}

	// 2. Transactional database-side verification on the exact ConnPool (*sql.Tx).
	ctx := tx.Statement.Context
	if ctx == nil {
		ctx = context.Background()
	}

	var cancel context.CancelFunc
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}

	query := genericFenceSQL
	if tx.Dialector != nil && tx.Dialector.Name() == "postgres" {
		query = postgresFenceSQL
	}

	var one int
	err := tx.Statement.ConnPool.QueryRowContext(
		ctx,
		query,
		p.fencer.Name(),
		p.fencer.HolderID(),
		p.fencer.Epoch(),
	).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		recordFencedWrite()

		fenceErr := fmt.Errorf(
			"%w: lease (name=%q holder=%q epoch=%d) is not active",
			ErrFenced,
			p.fencer.Name(),
			p.fencer.HolderID(),
			p.fencer.Epoch(),
		)
		p.fencer.OnFenceViolation(fenceErr)
		_ = tx.AddError(fenceErr)

		return
	}

	if err != nil {
		_ = tx.AddError(fmt.Errorf("%w: checking lease: %w", ErrFenced, err))
	}
}

// isReadOnlySQL reports whether rawSQL begins with a read-only keyword after
// stripping leading whitespace and SQL comments. CTEs starting with WITH are
// conservatively treated as potentially mutating and therefore fenced.
func isReadOnlySQL(rawSQL string) bool {
	s := stripLeadingSQLComments(rawSQL)
	if s == "" {
		return true
	}

	// Extract first SQL token.
	end := 0
	for end < len(s) && ((s[end] >= 'a' && s[end] <= 'z') || (s[end] >= 'A' && s[end] <= 'Z') || s[end] == '_') {
		end++
	}

	switch strings.ToUpper(s[:end]) {
	case "SELECT", "SHOW", "EXPLAIN", "PRAGMA":
		return true
	default:
		return false
	}
}

func stripLeadingSQLComments(s string) string {
	for {
		s = strings.TrimLeft(s, " \t\r\n")
		switch {
		case strings.HasPrefix(s, "--"):
			if nl := strings.IndexByte(s, '\n'); nl >= 0 {
				s = s[nl+1:]
			} else {
				return ""
			}
		case strings.HasPrefix(s, "/*"):
			if end := strings.Index(s[2:], "*/"); end >= 0 {
				s = s[2+end+2:]
			} else {
				return ""
			}
		default:
			return s
		}
	}
}
