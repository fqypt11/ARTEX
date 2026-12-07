package db

import (
	"context"
	"database/sql"
	"errors"
	"time"
)

type AuthUser struct {
	ID           int64     `json:"id"`
	Issuer       string    `json:"issuer"`
	Subject      string    `json:"subject"`
	Username     string    `json:"username"`
	Name         string    `json:"name"`
	Email        string    `json:"email"`
	Role         string    `json:"role"`
	RoleOverride *string   `json:"role_override"`
	LastLogin    time.Time `json:"last_login"`
}

const authUserColumns = `id,issuer,subject,username,display_name,email,COALESCE(role_override,mapped_role),role_override,last_login`

type authScanner interface{ Scan(...any) error }

func scanAuthUser(row authScanner) (*AuthUser, error) {
	u := &AuthUser{}
	err := row.Scan(&u.ID, &u.Issuer, &u.Subject, &u.Username, &u.Name, &u.Email, &u.Role, &u.RoleOverride, &u.LastLogin)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return u, err
}

// Identity is bound only by the verified issuer + subject, never by email/name.
func (d *DB) UpsertAuthUser(ctx context.Context, issuer, subject, username, name, email, mappedRole string) (*AuthUser, error) {
	return scanAuthUser(d.QueryRowContext(ctx, `INSERT INTO auth_users(issuer,subject,username,display_name,email,mapped_role) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT(issuer,subject) DO UPDATE SET username=EXCLUDED.username,display_name=EXCLUDED.display_name,email=EXCLUDED.email,mapped_role=EXCLUDED.mapped_role,last_login=now() RETURNING `+authUserColumns, issuer, subject, username, name, email, mappedRole))
}

func (d *DB) ListAuthUsers(ctx context.Context) ([]*AuthUser, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+authUserColumns+` FROM auth_users ORDER BY last_login DESC,id DESC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	users := []*AuthUser{}
	for rows.Next() {
		u, err := scanAuthUser(rows)
		if err != nil {
			return nil, err
		}
		users = append(users, u)
	}
	return users, rows.Err()
}

func (d *DB) SetAuthUserRole(ctx context.Context, id int64, role *string) (bool, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	r, err := tx.ExecContext(ctx, `UPDATE auth_users SET role_override=$2 WHERE id=$1`, id, role)
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	if err != nil || n == 0 {
		return false, err
	}
	// All browser sessions must reauthenticate after an authorization change.
	if _, err = tx.ExecContext(ctx, `DELETE FROM auth_sessions WHERE user_id=$1`, id); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

func (d *DB) CreateAuthSession(ctx context.Context, hash []byte, userID int64, csrf string, expires time.Time) error {
	_, err := d.ExecContext(ctx, `INSERT INTO auth_sessions(token_hash,user_id,csrf_token,expires_at) VALUES($1,$2,$3,$4)`, hash, userID, csrf, expires)
	if err == nil {
		_, _ = d.ExecContext(ctx, `DELETE FROM auth_sessions WHERE expires_at<now()`)
	}
	return err
}

func (d *DB) AuthSession(ctx context.Context, hash []byte) (*AuthUser, string, error) {
	var id int64
	var csrf string
	err := d.QueryRowContext(ctx, `SELECT user_id,csrf_token FROM auth_sessions WHERE token_hash=$1 AND expires_at>now()`, hash).Scan(&id, &csrf)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	u, err := scanAuthUser(d.QueryRowContext(ctx, `SELECT `+authUserColumns+` FROM auth_users WHERE id=$1`, id))
	return u, csrf, err
}

func (d *DB) DeleteAuthSession(ctx context.Context, hash []byte) error {
	_, err := d.ExecContext(ctx, `DELETE FROM auth_sessions WHERE token_hash=$1`, hash)
	return err
}
