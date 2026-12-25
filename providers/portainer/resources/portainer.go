// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"net/http"
	"sort"
	"time"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/portainer/connection"
)

// unixTimePtr converts a Portainer Unix-seconds timestamp into a *time.Time,
// returning nil when the value is 0 so the field resolves to null ("unset")
// instead of the 1970 epoch.
func unixTimePtr(sec int64) *time.Time {
	if sec == 0 {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

// refusalError classifies a failed Portainer API read (ADR 046). A 403 means
// the token may not make the call, which says nothing about what the instance
// holds, so it is Forbidden, not an empty list or a null. A 401 means the
// server did not accept the token at all, which is Unauthenticated. Portainer
// gates these calls on the administrator role rather than on a named
// permission, so none is attached. Anything else is returned as it came.
func refusalError(err error) error {
	code, ok := connection.StatusCode(err)
	switch {
	case !ok:
		return err
	case code == http.StatusForbidden:
		return llx.Forbidden(err)
	case code == http.StatusUnauthorized:
		return llx.Unauthenticated(err)
	default:
		return err
	}
}

// edgeError classifies a failed read of an Edge Compute endpoint. Portainer
// answers these with 503 when Edge Compute is switched off on the instance,
// which is NotApplicable rather than "there are none". A refusal is classified
// as by refusalError.
func edgeError(err error) error {
	if connection.IsFeatureDisabled(err) {
		return llx.NotApplicable(err)
	}
	return refusalError(err)
}

// licensesError classifies a failed read of the instance's licenses. Licensing
// is a Business Edition feature: Community Edition has no such route and
// answers 404, which is NotApplicable rather than "there are no licenses". A
// refusal is classified as by refusalError.
func licensesError(err error) error {
	if code, ok := connection.StatusCode(err); ok && code == http.StatusNotFound {
		return llx.NotApplicable(err)
	}
	return refusalError(err)
}

func (r *mqlPortainer) id() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)
	if id := conn.InstanceID(); id != "" {
		return "portainer/" + id, nil
	}
	return "portainer", nil
}

func (r *mqlPortainer) version() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)
	return conn.Version(), nil
}

func (r *mqlPortainer) instanceId() (string, error) {
	conn := r.MqlRuntime.Connection.(*connection.PortainerConnection)
	return conn.InstanceID(), nil
}

// resolvePortainerEnvironment resolves an environment (endpoint) id to its
// resource through the connection's cached environment list, so a reference
// costs no extra API call. The field state is set to null when the id is unset
// or names an environment the token cannot see, which is what the caller's
// nil result means.
func resolvePortainerEnvironment(runtime *plugin.Runtime, conn *connection.PortainerConnection, id int64, field *plugin.TValue[*mqlPortainerEnvironment]) (*mqlPortainerEnvironment, error) {
	// Portainer environment ids start at 1; 0 means unset.
	if id == 0 {
		field.State = plugin.StateIsNull | plugin.StateIsSet
		return nil, nil
	}
	endpoints, err := conn.Endpoints()
	if err != nil {
		return nil, err
	}
	for _, e := range endpoints {
		if e.ID == id {
			return newMqlPortainerEnvironment(runtime, e)
		}
	}
	field.State = plugin.StateIsNull | plugin.StateIsSet
	return nil, nil
}

// grantedAuthorizations returns the names of the authorizations set to true, in
// ascending order. Portainer reports an authorization map that carries both
// granted and revoked entries, so the false ones must be dropped rather than
// counted as grants.
//
// A nil map means the instance computed no authorizations at all, which is not
// the same as an account holding none, so it is reported as null by returning
// nil with ok false.
func grantedAuthorizations(auths map[string]bool) ([]any, bool) {
	if auths == nil {
		return nil, false
	}
	names := make([]string, 0, len(auths))
	for name, granted := range auths {
		if granted {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	res := make([]any, 0, len(names))
	for _, name := range names {
		res = append(res, name)
	}
	return res, true
}

func (r *mqlPortainer) address() (string, error) {
	return r.MqlRuntime.Connection.(*connection.PortainerConnection).Address(), nil
}

func (r *mqlPortainer) edition() (string, error) {
	return r.versionString(&r.Edition, func(v *connection.VersionInfo) string { return v.Edition })
}

func (r *mqlPortainer) releaseLine() (string, error) {
	return r.versionString(&r.ReleaseLine, func(v *connection.VersionInfo) string { return v.Support })
}

// versionString reads one value of the version details. A value the server
// left out is null.
func (r *mqlPortainer) versionString(field *plugin.TValue[string], read func(*connection.VersionInfo) string) (string, error) {
	info, err := r.MqlRuntime.Connection.(*connection.PortainerConnection).VersionInfo()
	if err != nil {
		return "", refusalError(err)
	}
	v := read(info)
	if v == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}
