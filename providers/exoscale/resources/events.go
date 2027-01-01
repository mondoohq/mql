// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"slices"
	"strconv"
	"strings"
	"time"

	v3 "github.com/exoscale/egoscale/v3"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
)

const (
	// eventWindow bounds how far back events are read.
	eventWindow = 7 * 24 * time.Hour
	// maxEvents bounds how many events are kept, newest first.
	maxEvents = 10000
)

// eventsWindow returns the period events are read for: the eventWindow that
// ends at now, in UTC.
func eventsWindow(now time.Time) (from, to time.Time) {
	to = now.UTC()
	return to.Add(-eventWindow), to
}

type mqlExoscaleEventInternal struct {
	cacheUserID string
	cacheAPIKey string
	cacheRoleID string
}

// events reads the organization's events once. The endpoint takes a period
// and has no paging, so the whole window arrives in one answer.
func (r *mqlExoscale) events() ([]any, error) {
	from, to := eventsWindow(time.Now())
	events, err := conn(r.MqlRuntime).Client().ListEvents(ctx(), v3.ListEventsWithFrom(from), v3.ListEventsWithTo(to))
	if err != nil {
		return nil, classifyError(err, "list-events")
	}
	events = newestEvents(events, maxEvents)
	keys := eventKeys(events)
	out := make([]any, 0, len(events))
	for i := range events {
		e := events[i]
		args := eventArgs(e)
		args["__id"] = llx.StringData("exoscale.event/" + keys[i])
		res, err := CreateResource(r.MqlRuntime, "exoscale.event", args)
		if err != nil {
			return nil, err
		}
		m := res.(*mqlExoscaleEvent)
		if e.IAMUser != nil {
			m.cacheUserID = string(e.IAMUser.ID)
		}
		if e.IAMAPIKey != nil {
			m.cacheAPIKey = e.IAMAPIKey.Key
		}
		if e.IAMRole != nil {
			m.cacheRoleID = string(e.IAMRole.ID)
		}
		out = append(out, m)
	}
	return out, nil
}

// newestEvents orders the events newest first and keeps at most limit of
// them. When the window holds more, the oldest are left out and a warning
// says so.
func newestEvents(events []v3.Event, limit int) []v3.Event {
	out := slices.Clone(events)
	slices.SortStableFunc(out, func(a, b v3.Event) int {
		return b.Timestamp.Compare(a.Timestamp)
	})
	if len(out) > limit {
		log.Warn().Int("events", len(out)).Int("kept", limit).Dur("window", eventWindow).
			Msg("exoscale> the event window holds more events than one scan keeps; older events are left out")
		out = out[:limit]
	}
	return out
}

// eventKeys returns one cache key per event. The key is the time and the
// request id; events that share both (or carry neither) get a counter, so no
// two events of a list resolve to the same cached resource.
func eventKeys(events []v3.Event) []string {
	keys := make([]string, len(events))
	seen := make(map[string]int, len(events))
	for i, e := range events {
		key := e.Timestamp.UTC().Format(time.RFC3339Nano) + "/" + e.RequestID
		n := seen[key]
		seen[key] = n + 1
		if n > 0 {
			key += "#" + strconv.Itoa(n)
		}
		keys[i] = key
	}
	return keys
}

// eventArgs maps one event record. The free-form body, query string and path
// parameter maps are left out: they repeat what a caller sent, which can
// include secrets.
func eventArgs(e v3.Event) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"requestId":           llx.StringData(e.RequestID),
		"createdAt":           timeData(e.Timestamp),
		"handler":             llx.StringData(e.Handler),
		"message":             llx.StringData(e.Message),
		"statusCode":          positiveIntData(e.Status),
		"path":                llx.StringData(uriPath(e.URI)),
		"sourceIp":            llx.StringData(e.SourceIP),
		"zone":                llx.StringData(e.Zone),
		"elapsedMilliseconds": positiveIntData(e.ElapsedMS),
		"userEmail":           llx.StringData(""),
		"apiKeyName":          llx.StringData(""),
		"roleName":            llx.StringData(""),
	}
	if e.IAMUser != nil {
		args["userEmail"] = llx.StringData(e.IAMUser.Email)
	}
	if e.IAMAPIKey != nil {
		args["apiKeyName"] = llx.StringData(e.IAMAPIKey.Name)
	}
	if e.IAMRole != nil {
		args["roleName"] = llx.StringData(e.IAMRole.Name)
	}
	return args
}

// positiveIntData maps a number the API only sends when it is above zero: an
// absent one decodes as 0 and reads as null.
func positiveIntData(v int64) *llx.RawData {
	if v <= 0 {
		return llx.NilData
	}
	return llx.IntData(v)
}

// uriPath drops the query string (and fragment) of a request URI: query
// parameters can carry what a caller sent.
func uriPath(uri string) string {
	if i := strings.IndexAny(uri, "?#"); i >= 0 {
		return uri[:i]
	}
	return uri
}

// user resolves the event's user through the listed organization users. An
// event without a user, or by a user removed since, is null.
func (r *mqlExoscaleEvent) user() (*mqlExoscaleIamUser, error) {
	if r.cacheUserID == "" {
		nullResource(&r.User)
		return nil, nil
	}
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := ns.GetIamUsers()
	if list.Error != nil {
		return nil, list.Error
	}
	if u, ok := pickOneByID(list.Data, r.cacheUserID, func(u *mqlExoscaleIamUser) string { return u.Id.Data }); ok {
		return u, nil
	}
	nullResource(&r.User)
	return nil, nil
}

// apiKey resolves the event's API key through the listed API keys. An event
// without a key, or signed by a key deleted since, is null.
func (r *mqlExoscaleEvent) apiKey() (*mqlExoscaleIamApiKey, error) {
	if r.cacheAPIKey == "" {
		nullResource(&r.ApiKey)
		return nil, nil
	}
	ns, err := root(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	list := ns.GetIamApiKeys()
	if list.Error != nil {
		return nil, list.Error
	}
	if k, ok := pickOneByID(list.Data, r.cacheAPIKey, func(k *mqlExoscaleIamApiKey) string { return k.Key.Data }); ok {
		return k, nil
	}
	nullResource(&r.ApiKey)
	return nil, nil
}

func (r *mqlExoscaleEvent) role() (*mqlExoscaleIamRole, error) {
	return roleByID(r.MqlRuntime, r.cacheRoleID, &r.Role)
}
