package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// userCall runs a user-management handler behind requireAuth, as the router does.
func userCall(s *Server, h http.HandlerFunc, method, path, token, body string, id int64) *httptest.ResponseRecorder {
	r := requestWithToken(method, path, token)
	if body != "" {
		r = httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+token)
	}
	if id > 0 {
		r.SetPathValue("id", strconv.FormatInt(id, 10))
	}
	w := httptest.NewRecorder()
	s.requireAuth(h).ServeHTTP(w, r)
	return w
}

func loginUser(t *testing.T, s *Server, user, password string) (string, int) {
	t.Helper()
	r := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)))
	r.RemoteAddr = "192.0.2.9:1234"
	w := httptest.NewRecorder()
	s.authLogin(w, r)
	var out struct {
		Token string `json:"token"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return out.Token, w.Code
}

func TestUserManagement(t *testing.T) {
	s, login := sessionTestServer(t)
	admin := login()
	name := fmt.Sprintf("alice%d", time.Now().UnixNano())
	t.Cleanup(func() { _, _ = s.m.pg.Exec(`DELETE FROM users WHERE lower(username)=lower($1)`, name) })

	body := func(pw, current string) string {
		return fmt.Sprintf(`{"username":%q,"display_name":"  Alice   A ","password":%q,"current_password":%q}`, name, pw, current)
	}
	if w := userCall(s, s.createUser, "POST", "/api/users", admin, body("alice-pass-123", "wrong-password"), 0); w.Code != 403 {
		t.Fatalf("create with a wrong current password: %d %s", w.Code, w.Body.String())
	}
	if w := userCall(s, s.createUser, "POST", "/api/users", admin, body("short", "correct-horse-1"), 0); w.Code != 400 {
		t.Fatalf("create with a weak password: %d %s", w.Code, w.Body.String())
	}
	w := userCall(s, s.createUser, "POST", "/api/users", admin, body("alice-pass-123", "correct-horse-1"), 0)
	if w.Code != 201 {
		t.Fatalf("create: %d %s", w.Code, w.Body.String())
	}
	var created struct {
		ID          int64  `json:"id"`
		DisplayName string `json:"display_name"`
		HasPassword bool   `json:"has_password"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &created)
	if created.ID == 0 || created.DisplayName != "Alice A" || !created.HasPassword || strings.Contains(w.Body.String(), "$2a$") {
		t.Fatalf("created = %s", w.Body.String())
	}
	if w := userCall(s, s.createUser, "POST", "/api/users", admin, strings.Replace(body("alice-pass-123", "correct-horse-1"), name, strings.ToUpper(name), 1), 0); w.Code != 409 {
		t.Fatalf("duplicate username: %d %s", w.Code, w.Body.String())
	}

	alice, code := loginUser(t, s, name, "alice-pass-123")
	if code != 200 {
		t.Fatalf("alice login: %d", code)
	}
	if u, _ := s.m.pg.GetUserByID(created.ID); u == nil || u.LastLoginAt == nil {
		t.Fatalf("last_login_at not stamped: %+v", u)
	}

	// Alice changing her own password signs out only Alice.
	r := httptest.NewRequest("POST", "/api/auth/change-password", strings.NewReader(`{"old_password":"alice-pass-123","new_password":"alice-pass-456"}`))
	r.Header.Set("Authorization", "Bearer "+alice)
	cw := httptest.NewRecorder()
	s.authChangePassword(cw, r)
	if cw.Code != 200 {
		t.Fatalf("alice change password: %d %s", cw.Code, cw.Body.String())
	}
	if got := protectedStatus(s, alice); got != 401 {
		t.Errorf("alice's old session after her password change: %d, want 401", got)
	}
	if got := protectedStatus(s, admin); got != 200 {
		t.Errorf("another user's session after alice's password change: %d, want 200", got)
	}

	// Resetting Alice's password needs the caller's password and signs out only Alice.
	alice, _ = loginUser(t, s, name, "alice-pass-456")
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{"password":"alice-pass-789","current_password":"nope"}`, created.ID); w.Code != 403 {
		t.Fatalf("reset with a wrong current password: %d", w.Code)
	}
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{"password":"alice-pass-789","current_password":"correct-horse-1"}`, created.ID); w.Code != 200 {
		t.Fatalf("reset: %d %s", w.Code, w.Body.String())
	}
	if got := protectedStatus(s, alice); got != 401 {
		t.Errorf("alice after a reset: %d, want 401", got)
	}
	if got := protectedStatus(s, admin); got != 200 {
		t.Errorf("caller after resetting alice: %d, want 200", got)
	}

	// Disable / enable, never yourself.
	me := artexUser(t, s)
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{"disabled":true}`, me.ID); w.Code != 409 {
		t.Fatalf("disabling yourself: %d", w.Code)
	}
	alice, _ = loginUser(t, s, name, "alice-pass-789")
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{"disabled":true,"display_name":"Alice B"}`, created.ID); w.Code != 200 {
		t.Fatalf("disable: %d %s", w.Code, w.Body.String())
	}
	if got := protectedStatus(s, alice); got != 401 {
		t.Errorf("disabled alice's session: %d, want 401", got)
	}
	if _, code := loginUser(t, s, name, "alice-pass-789"); code != 403 {
		t.Errorf("disabled alice login: %d, want 403", code)
	}
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{"disabled":false}`, created.ID); w.Code != 200 {
		t.Fatalf("enable: %d", w.Code)
	}
	if _, code := loginUser(t, s, name, "alice-pass-789"); code != 200 {
		t.Errorf("re-enabled alice login: %d, want 200", code)
	}

	w = userCall(s, s.listUsers, "GET", "/api/users", admin, "", 0)
	var list struct {
		Users []struct {
			Username    string `json:"username"`
			DisplayName string `json:"display_name"`
			Self        bool   `json:"self"`
		} `json:"users"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || w.Code != 200 {
		t.Fatalf("list: %d %v", w.Code, err)
	}
	var sawSelf, sawAlice bool
	for _, u := range list.Users {
		sawSelf = sawSelf || (u.Self && strings.EqualFold(u.Username, artexUsername))
		sawAlice = sawAlice || (u.Username == name && u.DisplayName == "Alice B" && !u.Self)
	}
	if !sawSelf || !sawAlice || strings.Contains(w.Body.String(), "password_hash") {
		t.Fatalf("list = %s", w.Body.String())
	}
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{}`, created.ID); w.Code != 400 {
		t.Errorf("empty patch: %d", w.Code)
	}
	if w := userCall(s, s.updateUser, "PATCH", "/api/users/x", admin, `{"disabled":true}`, 1<<50); w.Code != 404 {
		t.Errorf("unknown user: %d", w.Code)
	}
}
