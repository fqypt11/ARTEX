package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

var ErrSharedRetestCooldown = errors.New("请等待至少一分钟后再次发起复测")
var ErrFindingShareUnavailable = errors.New("分享链接无效、已过期或已撤销")

type FindingShare struct {
	ID        int64      `json:"id"`
	FindingID int64      `json:"finding_id"`
	CreatedAt time.Time  `json:"created_at"`
	ExpiresAt *time.Time `json:"expires_at"`
	RevokedAt *time.Time `json:"revoked_at"`
}

const findingShareCols = `id,finding_id,created_at,expires_at,revoked_at`

func scanFindingShare(row interface{ Scan(...any) error }) (*FindingShare, error) {
	s := &FindingShare{}
	err := row.Scan(&s.ID, &s.FindingID, &s.CreatedAt, &s.ExpiresAt, &s.RevokedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return s, err
}

func (d *DB) CreateFindingShare(ctx context.Context, findingID int64, hash []byte, expires time.Time) (*FindingShare, error) {
	var expiresAt *time.Time
	if !expires.IsZero() {
		expiresAt = &expires
	}
	return scanFindingShare(d.QueryRowContext(ctx, `INSERT INTO finding_shares(finding_id,token_hash,expires_at)
	SELECT id,$2,$3 FROM findings WHERE id=$1 RETURNING `+findingShareCols, findingID, hash, expiresAt))
}

func (d *DB) FindFindingShare(ctx context.Context, findingID int64, hash []byte) (*FindingShare, error) {
	return scanFindingShare(d.QueryRowContext(ctx, `SELECT `+findingShareCols+` FROM finding_shares
	WHERE finding_id=$1 AND token_hash=$2 AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at>now())`, findingID, hash))
}

func (d *DB) ListFindingShares(ctx context.Context, findingID int64) ([]FindingShare, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+findingShareCols+` FROM finding_shares WHERE finding_id=$1 ORDER BY id DESC`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []FindingShare{}
	for rows.Next() {
		s, err := scanFindingShare(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, *s)
	}
	return items, rows.Err()
}

func (d *DB) RevokeFindingShare(ctx context.Context, findingID, shareID int64) (bool, error) {
	r, err := d.ExecContext(ctx, `UPDATE finding_shares SET revoked_at=COALESCE(revoked_at,now()) WHERE finding_id=$1 AND id=$2`, findingID, shareID)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}
