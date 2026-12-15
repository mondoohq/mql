// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/aix"
	"go.mondoo.com/mql/types"
)

const (
	aixSecurityPasswdFile = "/etc/security/passwd"
	aixEtcPasswdFile      = "/etc/passwd"
)

type mqlAixSecurityPasswdInternal struct {
	loadOnce sync.Once
	records  *aix.Stanzas
	// passwdFields maps each /etc/passwd user to its password field
	passwdFields map[string]string
	loadErr      error
}

func (p *mqlAixSecurityPasswd) id() (string, error) {
	return "aix.security.passwd", nil
}

// load reads /etc/security/passwd and /etc/passwd once.
func (p *mqlAixSecurityPasswd) load() (*aix.Stanzas, map[string]string, error) {
	p.loadOnce.Do(func() {
		if err := requireAix(p.MqlRuntime, "aix.security.passwd"); err != nil {
			p.loadErr = err
			return
		}
		p.records, p.loadErr = readAixStanzas(p.MqlRuntime, aixSecurityPasswdFile)
		if p.loadErr != nil {
			return
		}
		content, err := readAixFile(p.MqlRuntime, aixEtcPasswdFile)
		if err != nil {
			p.loadErr = err
			return
		}
		p.passwdFields, p.loadErr = aix.ParsePasswdFields(strings.NewReader(content))
	})
	return p.records, p.passwdFields, p.loadErr
}

// list reads every record of /etc/security/passwd. The password hash is
// classified and dropped; no field carries it.
func (p *mqlAixSecurityPasswd) list() ([]any, error) {
	st, _, err := p.load()
	if err != nil {
		return nil, err
	}

	now := time.Now()
	res := make([]any, 0, len(st.List))
	for _, s := range st.List {
		pw, set := s.Get("password")
		state, algo := aix.PasswordState(pw, set)

		lastUpdate := llx.NilData
		if v, ok := s.Get("lastupdate"); ok {
			if sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				t := time.Unix(sec, 0).UTC()
				lastUpdate = llx.TimeData(t)
			}
		}

		flags := []any{}
		if v, ok := s.Get("flags"); ok {
			for _, f := range aix.SplitList(v) {
				flags = append(flags, f)
			}
		}

		invalid := []any{}
		for _, a := range aix.InvalidPasswdAttributes(s, now) {
			invalid = append(invalid, a)
		}

		r, err := CreateResource(p.MqlRuntime, "aix.security.passwd.entry", map[string]*llx.RawData{
			"__id":              llx.StringData("aix.security.passwd.entry/" + s.Name),
			"name":              llx.StringData(s.Name),
			"state":             llx.StringData(state),
			"hashAlgorithm":     llx.StringData(algo),
			"lastUpdate":        lastUpdate,
			"flags":             llx.ArrayData(flags, types.String),
			"invalidAttributes": llx.ArrayData(invalid, types.String),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

func (e *mqlAixSecurityPasswdEntry) user() (*mqlUser, error) {
	usr, err := aixLocalUser(e.MqlRuntime, e.Name.Data)
	if err != nil {
		return nil, err
	}
	if usr == nil {
		e.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return usr, nil
}

// missing returns the users whose /etc/passwd password field is `!` but who
// have no record in /etc/security/passwd.
func (p *mqlAixSecurityPasswd) missing() ([]any, error) {
	st, fields, err := p.load()
	if err != nil {
		return nil, err
	}
	missing, _, _ := aix.PasswdMismatch(st, fields)
	return p.localUsers(missing)
}

// unshadowed returns the users whose /etc/passwd password field is not `!`.
func (p *mqlAixSecurityPasswd) unshadowed() ([]any, error) {
	st, fields, err := p.load()
	if err != nil {
		return nil, err
	}
	_, _, unshadowed := aix.PasswdMismatch(st, fields)
	return p.localUsers(unshadowed)
}

// orphaned returns the records for names that /etc/passwd does not list.
func (p *mqlAixSecurityPasswd) orphaned() ([]any, error) {
	st, fields, err := p.load()
	if err != nil {
		return nil, err
	}
	_, orphaned, _ := aix.PasswdMismatch(st, fields)
	want := map[string]bool{}
	for _, name := range orphaned {
		want[name] = true
	}
	list := p.GetList()
	if list.Error != nil {
		return nil, list.Error
	}
	res := []any{}
	for _, x := range list.Data {
		if e := x.(*mqlAixSecurityPasswdEntry); want[e.Name.Data] {
			res = append(res, e)
		}
	}
	return res, nil
}

// localUsers returns the user resources of the given /etc/passwd names. A
// name the users resource does not list, because it rejects the line (a
// uid that is not a number, too few fields), is an error: dropping it would
// let missing == empty pass on an account pwdck reports.
func (p *mqlAixSecurityPasswd) localUsers(names []string) ([]any, error) {
	res := make([]any, 0, len(names))
	unresolved := []string{}
	for _, name := range names {
		usr, err := aixLocalUser(p.MqlRuntime, name)
		if err != nil {
			return nil, err
		}
		if usr == nil {
			unresolved = append(unresolved, name)
			continue
		}
		res = append(res, usr)
	}
	if len(unresolved) > 0 {
		return nil, fmt.Errorf("aix.security.passwd: /etc/passwd lists %s, but no user resource exists for it (malformed /etc/passwd line?)", strings.Join(unresolved, ", "))
	}
	return res, nil
}
