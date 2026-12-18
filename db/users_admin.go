package db

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// User management for the Users page: every signed-in user may list, create,
// enable, disable and reset the password of local users (one team, equal
// rights).

// DisplayNameMaxChars caps a display name.
const DisplayNameMaxChars = 128

// ListUsers returns every user, enabled first, then by username.
func (d *DB) ListUsers() ([]*User, error) {
	rows, err := d.Query(`SELECT ` + userCols + ` FROM users ORDER BY disabled_at IS NOT NULL, lower(username)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// NormalizeDisplayName trims a display name and checks its length.
func NormalizeDisplayName(name string) (string, error) {
	name = strings.Join(strings.Fields(name), " ")
	if utf8.RuneCountInString(name) > DisplayNameMaxChars {
		return "", fmt.Errorf("%w: display name is longer than %d characters", ErrUserInvalid, DisplayNameMaxChars)
	}
	return name, nil
}

// SetUserDisplayName changes a user's display name. ok is false when the user
// does not exist.
func (d *DB) SetUserDisplayName(id int64, name string) (ok bool, err error) {
	name, err = NormalizeDisplayName(name)
	if err != nil {
		return false, err
	}
	res, err := d.Exec(`UPDATE users SET display_name=$2, updated_at=now() WHERE id=$1`, id, name)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// EnableUser clears disabled_at. ok is false when the user does not exist.
func (d *DB) EnableUser(id int64) (ok bool, err error) {
	res, err := d.Exec(`UPDATE users SET disabled_at=NULL, updated_at=now() WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// ResetUserPassword stores a new bcrypt hash for a local user and revokes all
// of the user's sessions in the same transaction, so only that user is signed
// out. It does not bump the shared password version: every token of a user
// other than the break-glass account has a session row, so revoking the rows
// is enough (the break-glass account keeps using RotatePassword, which also
// invalidates its tokens from before session rows). ErrUserInvalid: no such
// local user.
func (d *DB) ResetUserPassword(id int64, hash string) error {
	if hash == "" {
		return fmt.Errorf("%w: password is required", ErrUserInvalid)
	}
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck // no-op after Commit
	res, err := tx.Exec(`UPDATE users SET password_hash=$2, updated_at=now() WHERE id=$1 AND source='local'`, id, hash)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return fmt.Errorf("%w: no local user %d", ErrUserInvalid, id)
	}
	if err := revokeSessionsOf(tx, id); err != nil {
		return err
	}
	return tx.Commit()
}
