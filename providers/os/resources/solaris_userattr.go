// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/solarisadmin"
	"go.mondoo.com/mql/types"
)

const (
	solarisUserAttrFile = "/etc/user_attr"
	solarisUserAttrDir  = "/etc/user_attr.d"
)

// solaris.userAttributes

type mqlSolarisUserAttributesInternal struct {
	once      sync.Once
	entries   []any
	malformed int
	err       error
}

func (u *mqlSolarisUserAttributes) id() (string, error) {
	return "solaris.userAttributes", nil
}

func (u *mqlSolarisUserAttributes) list() ([]any, error) {
	u.load()
	return u.entries, u.err
}

func (u *mqlSolarisUserAttributes) malformedEntries() (int64, error) {
	u.load()
	return int64(u.malformed), u.err
}

func (u *mqlSolarisUserAttributes) load() {
	u.once.Do(func() {
		u.entries, u.malformed, u.err = loadSolarisUserAttributes(u.MqlRuntime)
	})
}

// loadSolarisUserAttributes reads /etc/user_attr and then the files of
// /etc/user_attr.d in name order, and merges them. user_attr(5) gives
// /etc/user_attr precedence and leaves the order of the fragments
// unspecified. Solaris 11.4 ships /etc/user_attr.d/local-entries as a
// symbolic link to ../user_attr, so a fragment whose content equals a file
// already read is skipped: it is that file again, and even two distinct
// files with the same content would add nothing to the merge.
func loadSolarisUserAttributes(runtime *plugin.Runtime) ([]any, int, error) {
	if err := requireSolaris(runtime, "solaris.userAttributes"); err != nil {
		return nil, 0, err
	}

	paths := []string{solarisUserAttrFile}
	fragments, err := solarisUserAttrFragments(runtime)
	if err != nil {
		return nil, 0, err
	}
	paths = append(paths, fragments...)

	sources := []solarisadmin.UserAttrSource{}
	files := map[string]*mqlFile{}
	readContents := map[string]struct{}{}
	malformed := 0
	for _, p := range paths {
		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, 0, err
		}
		file := f.(*mqlFile)
		exists := file.GetExists()
		if exists.Error != nil {
			return nil, 0, exists.Error
		}
		if !exists.Data {
			continue
		}
		content := file.GetContent()
		if content.Error != nil {
			return nil, 0, content.Error
		}
		if _, dup := readContents[content.Data]; dup {
			continue
		}
		readContents[content.Data] = struct{}{}
		parsed := solarisadmin.ParseUserAttr(content.Data)
		malformed += parsed.Malformed
		sources = append(sources, solarisadmin.UserAttrSource{Path: p, File: parsed})
		files[p] = file
	}

	merged := solarisadmin.MergeUserAttr(sources)
	res := make([]any, 0, len(merged))
	for _, ua := range merged {
		r, err := newSolarisUserAttribute(runtime, ua, files)
		if err != nil {
			return nil, 0, err
		}
		res = append(res, r)
	}
	return res, malformed, nil
}

// solarisUserAttrFragments lists the files directly inside /etc/user_attr.d
// in name order, through files.find, which runs find on connections whose
// file system cannot list a directory (scp on Solaris). A missing directory
// holds no fragments.
func solarisUserAttrFragments(runtime *plugin.Runtime) ([]string, error) {
	d, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(solarisUserAttrDir),
	})
	if err != nil {
		return nil, err
	}
	exists := d.(*mqlFile).GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	if !exists.Data {
		return nil, nil
	}

	// CreateResource skips initFilesFind, so its permissions default is set here.
	found, err := CreateResource(runtime, "files.find", map[string]*llx.RawData{
		"from":        llx.StringData(solarisUserAttrDir),
		"type":        llx.StringData("file"),
		"depth":       llx.IntData(1),
		"permissions": llx.IntData(0o777),
	})
	if err != nil {
		return nil, err
	}
	list := found.(*mqlFilesFind).GetList()
	if list.Error != nil {
		return nil, fmt.Errorf("cannot list %s: %w", solarisUserAttrDir, list.Error)
	}
	res := make([]string, 0, len(list.Data))
	for _, f := range list.Data {
		p := f.(*mqlFile).Path.Data
		if path.Dir(p) == solarisUserAttrDir {
			res = append(res, p)
		}
	}
	sort.Strings(res)
	return res, nil
}

func newSolarisUserAttribute(runtime *plugin.Runtime, ua *solarisadmin.UserAttr, files map[string]*mqlFile) (*mqlSolarisUserAttribute, error) {
	attrs := make(map[string]any, len(ua.Attributes))
	for k, v := range ua.Attributes {
		attrs[k] = v
	}
	srcFiles := make([]any, 0, len(ua.Paths))
	for _, p := range ua.Paths {
		srcFiles = append(srcFiles, files[p])
	}

	typ := "normal"
	if v, ok := ua.Attributes["type"]; ok {
		typ = v
	}

	r, err := CreateResource(runtime, "solaris.userAttribute", map[string]*llx.RawData{
		"__id":              llx.StringData("solaris.userAttribute/" + ua.Name),
		"name":              llx.StringData(ua.Name),
		"type":              llx.StringData(typ),
		"roles":             userAttrList(ua, "roles", false),
		"profiles":          userAttrList(ua, "profiles", false),
		"authProfiles":      userAttrList(ua, "auth_profiles", false),
		"authorizations":    userAttrList(ua, "auths", false),
		"defaultPrivileges": userAttrList(ua, "defaultpriv", true),
		"limitPrivileges":   userAttrList(ua, "limitpriv", true),
		"lockAfterRetries":  userAttrString(ua, "lock_after_retries"),
		"auditFlags":        userAttrString(ua, "audit_flags"),
		"project":           userAttrString(ua, "project"),
		"attributes":        llx.MapData(attrs, types.String),
		"files":             llx.ArrayData(srcFiles, types.Resource("file")),
	})
	if err != nil {
		return nil, err
	}
	return r.(*mqlSolarisUserAttribute), nil
}

// userAttrString is the value of key, null when the entry does not set it.
func userAttrString(ua *solarisadmin.UserAttr, key string) *llx.RawData {
	v, ok := ua.Attributes[key]
	if !ok {
		return llx.NilData
	}
	return llx.StringData(v)
}

// userAttrList is the comma-separated value of key. When the entry does not
// set it the list is null with nullWhenUnset, else empty.
func userAttrList(ua *solarisadmin.UserAttr, key string, nullWhenUnset bool) *llx.RawData {
	v, ok := ua.Attributes[key]
	if !ok && nullWhenUnset {
		return llx.NilData
	}
	return llx.ArrayData(stringsToAny(solarisadmin.SplitList(v)), types.String)
}

// solaris.userAttribute

func initSolarisUserAttribute(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	nameRaw := args["name"]
	if nameRaw == nil {
		return nil, nil, errors.New("solaris.userAttribute requires a name")
	}
	name, ok := nameRaw.Value.(string)
	if !ok {
		return nil, nil, errors.New("solaris.userAttribute name must be a string")
	}

	obj, err := CreateResource(runtime, "solaris.userAttributes", map[string]*llx.RawData{})
	if err != nil {
		return nil, nil, err
	}
	list := obj.(*mqlSolarisUserAttributes).GetList()
	if list.Error != nil {
		return nil, nil, list.Error
	}
	for _, r := range list.Data {
		if ua := r.(*mqlSolarisUserAttribute); ua.Name.Data == name {
			return nil, ua, nil
		}
	}
	return nil, nil, fmt.Errorf("solaris.userAttribute with name %q not found", name)
}

func (u *mqlSolarisUserAttribute) id() (string, error) {
	return "solaris.userAttribute/" + u.Name.Data, nil
}

func (u *mqlSolarisUserAttribute) user() (*mqlUser, error) {
	raw, err := CreateResource(u.MqlRuntime, "users", nil)
	if err != nil {
		return nil, err
	}
	users := raw.(*mqlUsers)
	if err := users.refreshCache(nil); err != nil {
		return nil, err
	}
	if usr, ok := users.usersByName[u.Name.Data]; ok {
		return usr, nil
	}
	u.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
