// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"testing"

	"go.mondoo.com/mql/llx"
)

// The roles of the sweep fixture (system_auth.roles on Cassandra 5.0.9):
// db3_subsuper is granted db3_super, db3_app is granted db3_group.
func TestEffectiveSuperusers(t *testing.T) {
	direct := map[string]bool{
		"cassandra":    true,
		"db3_super":    true,
		"db3_subsuper": false,
		"db3_group":    false,
		"db3_app":      false,
		"db3_plain":    false,
		"chain_a":      false,
		"chain_b":      false,
		"loop_a":       false,
		"loop_b":       false,
	}
	grantedTo := map[string][]string{
		"db3_subsuper": {"db3_super"},
		"db3_app":      {"db3_group"},
		// two levels down
		"chain_a": {"chain_b"},
		"chain_b": {"db3_subsuper"},
		// a grant cycle with no superuser in it
		"loop_a": {"loop_b"},
		"loop_b": {"loop_a"},
	}
	got := effectiveSuperusers(direct, grantedTo)
	want := map[string]bool{
		"cassandra": true, "db3_super": true, "db3_subsuper": true,
		"chain_a": true, "chain_b": true,
		"db3_group": false, "db3_app": false, "db3_plain": false,
		"loop_a": false, "loop_b": false,
	}
	for name, w := range want {
		if got[name] != w {
			t.Errorf("%s: effective superuser = %v, want %v", name, got[name], w)
		}
	}
}

func TestEffectiveSuperusersCycleThroughSuperuser(t *testing.T) {
	// A cycle that contains a superuser makes every member a superuser, in
	// whichever order the walk visits them.
	direct := map[string]bool{"a": false, "b": false, "s": true}
	grantedTo := map[string][]string{"a": {"b"}, "b": {"a", "s"}}
	for i := range 20 {
		got := effectiveSuperusers(direct, grantedTo)
		if !got["a"] || !got["b"] || !got["s"] {
			t.Fatalf("run %d: got %v", i, got)
		}
	}
}

func TestRefusedIsForbidden(t *testing.T) {
	err := refused(errors.New("User db3_plain has no SELECT permission on <table system_auth.roles> or any of its parents"), "SELECT ON system_auth.roles")
	if !errors.Is(err, llx.ErrForbidden) {
		t.Fatalf("want forbidden, got %v", llx.KindOf(err))
	}
	var le *llx.Error
	if !errors.As(err, &le) || len(le.Permissions) != 1 || le.Permissions[0] != "SELECT ON system_auth.roles" {
		t.Errorf("permission not named: %+v", le)
	}
}

// Hashes Cassandra 5.0.9 wrote to system_auth.roles for the "cassandra" role:
// the factory default on a new cluster, and after ALTER ROLE changed it.
func TestIsDefaultPassword(t *testing.T) {
	for _, tc := range []struct {
		name  string
		hash  string
		want  bool
		known bool
	}{
		{"default", "$2a$10$V7jQpHoilVfIYHQ5YOUHpeAvfjfArxysI7Yf4lxiYFdtVQDkLkbG2", true, true},
		{"changed", "$2a$10$2pRE5OctL.UDsR26s4R9EOWgNmvtpHJYQQiQh6CZOz.1pcgHwGG/i", false, true},
		{"no password", "", false, true},
		{"not a bcrypt hash", "cassandra", false, true},
		// Generated with openssl passwd -6 for "cassandra" and "changed".
		{"SHA-512-crypt default", "$6$abcdefgh12345678$hRRQ0SWCe0Xy3UBwXC8RWtOKSu47utJWtpChxdc28VTBmbhwf3HHp4Q4vUEMK3ZPtNOWIobTNapoF0.ZBNlFJ1", true, true},
		{"SHA-512-crypt changed", "$6$abcdefgh12345678$YLxx4i4AfcKfn3VYxQDZqGqEO4.H.IP3A9XsAxjSj.CuUu/Q8OpPsIVUpF4/eNsGbZGaxiqwh9TWEUNcI0HIG0", false, true},
		{"SHA-256-crypt", "$5$abcdefgh$x", false, false},
		{"MD5-crypt", "$1$abcdefgh$x", false, false},
	} {
		if got, known := isDefaultPassword(tc.hash); got != tc.want || known != tc.known {
			t.Errorf("%s: isDefaultPassword(%q) = %v, %v, want %v, %v", tc.name, tc.hash, got, known, tc.want, tc.known)
		}
	}
}
