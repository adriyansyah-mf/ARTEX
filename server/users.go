package server

import (
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/bcrypt"

	"github.com/Autumn-27/artex/db"
)

// User management (System > Users). The deployment is one team with shared
// data and equal rights: every signed-in user may list users, add users,
// enable or disable them and reset their passwords. Changes that grant or
// take access (adding a user, setting someone's password) re-check the
// caller's own password, so a stolen or unattended session cannot quietly add
// an account. A user cannot disable themselves, and the last enabled
// break-glass account cannot be disabled (db.DisableUser).

type userView struct {
	*db.User
	HasPassword bool `json:"has_password"`
	Self        bool `json:"self"`
}

func viewUser(u *db.User, self int64) userView {
	return userView{User: u, HasPassword: u.PasswordHash != "", Self: u.ID == self}
}

func writeUserErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrUsernameTaken):
		writeErr(w, http.StatusConflict, "A user with this username already exists")
	case errors.Is(err, db.ErrLastBreakGlass):
		writeErr(w, http.StatusConflict, "The last enabled break-glass account cannot be disabled")
	case errors.Is(err, db.ErrUserInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	default:
		log.Printf("[users] %v", err)
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
	}
}

// confirmCaller checks the caller's own current password. It answers the
// request and returns false when the check fails. 403, not 401: the console
// treats a 401 as an expired session.
func (s *Server) confirmCaller(w http.ResponseWriter, r *http.Request, pg *db.DB, password string) (*db.User, bool) {
	p, ok := requestPrincipal(r)
	if !ok {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return nil, false
	}
	if wait := s.passwordChangeWait(r); wait > 0 {
		secs := int((wait + time.Second - 1) / time.Second)
		w.Header().Set("Retry-After", strconv.Itoa(secs))
		writeErr(w, http.StatusTooManyRequests, fmt.Sprintf("Too many attempts, try again in %d seconds", secs))
		return nil, false
	}
	me, err := pg.GetUserByUsername(p.Username)
	if err != nil {
		writeErr(w, http.StatusServiceUnavailable, errDataSourceUnavailable)
		return nil, false
	}
	if me == nil || me.DisabledAt != nil || (p.UserID != 0 && me.ID != p.UserID) {
		writeErr(w, http.StatusUnauthorized, "Unauthorized")
		return nil, false
	}
	if me.PasswordHash == "" || bcrypt.CompareHashAndPassword([]byte(me.PasswordHash), []byte(password)) != nil {
		writeErr(w, http.StatusForbidden, "Your current password is wrong")
		return nil, false
	}
	s.passwordChangeReset(r)
	return me, true
}

func hashNewPassword(w http.ResponseWriter, pw string) (string, bool) {
	if pw == "" {
		writeErr(w, http.StatusBadRequest, "Password cannot be empty")
		return "", false
	}
	if msg := validatePassword(pw); msg != "" {
		writeErr(w, http.StatusBadRequest, msg)
		return "", false
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "Password encryption failed")
		return "", false
	}
	return string(hash), true
}

// GET /api/users
func (s *Server) listUsers(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	p, _ := requestPrincipal(r)
	users, err := pg.ListUsers()
	if err != nil {
		writeUserErr(w, err)
		return
	}
	out := make([]userView, 0, len(users))
	for _, u := range users {
		out = append(out, viewUser(u, p.UserID))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

// POST /api/users: {username, display_name, password, current_password}.
func (s *Server) createUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username        string `json:"username"`
		DisplayName     string `json:"display_name"`
		Password        string `json:"password"`
		CurrentPassword string `json:"current_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid request format")
		return
	}
	username := strings.TrimSpace(req.Username)
	if !possibleUsername(username) || strings.ContainsAny(username, " \t") {
		writeErr(w, http.StatusBadRequest, "Username is required, without spaces, at most 128 characters")
		return
	}
	name, err := db.NormalizeDisplayName(req.DisplayName)
	if err != nil {
		writeUserErr(w, err)
		return
	}
	hash, ok := hashNewPassword(w, req.Password)
	if !ok {
		return
	}
	me, ok := s.confirmCaller(w, r, pg, req.CurrentPassword)
	if !ok {
		return
	}
	u, err := pg.CreateUser(db.NewUser{Username: username, DisplayName: name, PasswordHash: hash, Source: db.UserSourceLocal})
	if err != nil {
		writeUserErr(w, err)
		return
	}
	log.Printf("[users] %s added user %s (id %d)", me.Username, u.Username, u.ID)
	writeJSON(w, http.StatusCreated, viewUser(u, me.ID))
}

// PATCH /api/users/{id}: {display_name?, disabled?, password?, current_password}.
// current_password is required to set a password.
func (s *Server) updateUser(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad user id")
		return
	}
	var req struct {
		DisplayName     *string `json:"display_name"`
		Disabled        *bool   `json:"disabled"`
		Password        *string `json:"password"`
		CurrentPassword string  `json:"current_password"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "Invalid request format")
		return
	}
	if req.DisplayName == nil && req.Disabled == nil && req.Password == nil {
		writeErr(w, http.StatusBadRequest, "Nothing to change")
		return
	}
	p, _ := requestPrincipal(r)
	target, err := pg.GetUserByID(id)
	if err != nil {
		writeUserErr(w, err)
		return
	}
	if target == nil {
		writeErr(w, http.StatusNotFound, "User not found")
		return
	}
	if req.Disabled != nil && *req.Disabled && target.ID == p.UserID {
		writeErr(w, http.StatusConflict, "You cannot disable your own account")
		return
	}
	var hash string
	if req.Password != nil {
		if target.Source != db.UserSourceLocal {
			writeErr(w, http.StatusBadRequest, "Only a local user has a password")
			return
		}
		if hash, ok = hashNewPassword(w, *req.Password); !ok {
			return
		}
		if _, ok = s.confirmCaller(w, r, pg, req.CurrentPassword); !ok {
			return
		}
	}
	if req.DisplayName != nil {
		if _, err := pg.SetUserDisplayName(id, *req.DisplayName); err != nil {
			writeUserErr(w, err)
			return
		}
	}
	if req.Disabled != nil {
		if *req.Disabled {
			_, err = pg.DisableUser(id)
		} else {
			_, err = pg.EnableUser(id)
		}
		if err != nil {
			writeUserErr(w, err)
			return
		}
		// Drop cached session checks so a disabled user is out at once.
		s.sessCache.revokedAll()
		if target.IsBreakGlass {
			s.loadPasswordVersion() // tokens without a session row follow the break-glass account's state
		}
		log.Printf("[users] %s %s user %s", p.Username, map[bool]string{true: "disabled", false: "enabled"}[*req.Disabled], target.Username)
	}
	if req.Password != nil {
		if target.IsBreakGlass {
			// The break-glass account may still hold tokens from before
			// session rows: bump the shared version to end them (this signs
			// every user out, as a password change of that account always did).
			version, err := pg.RotatePassword(id, hash, s.passwordVersionKey())
			if err != nil {
				writeUserErr(w, err)
				return
			}
			s.applyPasswordVersion(version)
		} else if err := pg.ResetUserPassword(id, hash); err != nil {
			writeUserErr(w, err)
			return
		}
		s.sessCache.revokedAll()
		log.Printf("[users] %s set the password of user %s", p.Username, target.Username)
	}
	u, err := pg.GetUserByID(id)
	if err != nil || u == nil {
		writeUserErr(w, fmt.Errorf("reload user %d: %v", id, err))
		return
	}
	writeJSON(w, http.StatusOK, viewUser(u, p.UserID))
}
