// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/duo/connection"
)

const (
	// logWindow is how far back both logs are read.
	logWindow = 7 * 24 * time.Hour
	// authLogDelay keeps maxtime clear of the two minutes the Admin API
	// needs before an authentication event can be read.
	authLogDelay = 2 * time.Minute
	// logLimit is the most entries read from each log: one page, the
	// maximum the two endpoints return per request. Both endpoints allow two
	// requests per minute, so the provider reads exactly one.
	logLimit = 1000
	// adminLogPageSize is the number of events the administrator log returns
	// per request: the oldest 1000 at or after mintime.
	adminLogPageSize = 1000
	// maxAdminLogPages bounds how many pages of the administrator log are
	// read. The endpoint allows two requests per minute and the Duo client
	// backs off on 429, so each page past the first costs up to a minute.
	maxAdminLogPages = 10
)

// now is the clock of the log windows; tests replace it.
var now = time.Now

// authLogParams returns the query of the authentication log request: the
// last logWindow, newest first, one page of logLimit entries. The Admin API
// takes both bounds in milliseconds.
func authLogParams(t time.Time) url.Values {
	maxtime := t.Add(-authLogDelay)
	mintime := t.Add(-logWindow)
	return url.Values{
		"mintime": []string{strconv.FormatInt(mintime.UnixMilli(), 10)},
		"maxtime": []string{strconv.FormatInt(maxtime.UnixMilli(), 10)},
		"limit":   []string{strconv.Itoa(logLimit)},
		"sort":    []string{"ts:desc"},
	}
}

// adminLogParams returns the query of an administrator log request. The
// Admin API takes mintime in seconds and returns the oldest 1000 events at or
// after it.
func adminLogParams(mintime int64) url.Values {
	return url.Values{
		"mintime": []string{strconv.FormatInt(mintime, 10)},
	}
}

// adminLogPager is how the administrator log is read: get returns the
// events at or after mintime, oldest first.
type adminLogPager func(mintime int64) ([]apiAdminLog, error)

// readAdminLogs pages forward through the administrator log from start. A
// full page ends with the newest second it reached, and that second may go on
// in the next page, so its events are dropped and the next page starts at that
// second, reading them again in full. A full page that holds a single second
// cannot be split that way; it is kept and the next page starts one second
// later. truncated reports that maxAdminLogPages were read and more remain.
func readAdminLogs(start int64, get adminLogPager) (logs []apiAdminLog, truncated bool, err error) {
	mintime := start
	for page := 0; page < maxAdminLogPages; page++ {
		events, err := get(mintime)
		if err != nil {
			return nil, false, err
		}
		if len(events) < adminLogPageSize {
			return append(logs, events...), false, nil
		}
		last := adminLogSecond(events[len(events)-1])
		keep := len(events)
		for keep > 0 && adminLogSecond(events[keep-1]) == last {
			keep--
		}
		if keep == 0 || last < mintime {
			// One second fills the page, or the timestamps do not move
			// forward: take the page and step past it.
			logs = append(logs, events...)
			next := last + 1
			if next <= mintime {
				next = mintime + 1
			}
			mintime = next
			continue
		}
		logs = append(logs, events[:keep]...)
		mintime = last
	}
	return logs, true, nil
}

func adminLogSecond(l apiAdminLog) int64 {
	if t := l.Timestamp.Ptr(); t != nil {
		return t.Unix()
	}
	return 0
}

func (r *mqlDuo) authenticationLogs() ([]any, error) {
	conn := duoConn(r.MqlRuntime)
	raw, _, err := conn.Client().Get(endpointAuthLogs, authLogParams(now()), connection.PermReadLog)
	if err != nil {
		return nil, err
	}
	var page apiAuthLogPage
	if err := json.Unmarshal(raw, &page); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("cannot decode the answer of the Duo Admin API for %s: %w", endpointAuthLogs, err))
	}
	if page.Metadata.Truncated(len(page.Authlogs), logLimit) {
		log.Warn().Int("events", len(page.Authlogs)).Str("total", page.Metadata.Total()).
			Msg("duo> authentication log has more events in the window than the provider reads; the oldest are left out")
	}
	out := make([]any, 0, len(page.Authlogs))
	for _, l := range page.Authlogs {
		res, err := newMqlDuoAuthenticationLog(r.MqlRuntime, l)
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

type mqlDuoAuthenticationLogInternal struct {
	cacheUserKey        string
	cacheIntegrationKey string
}

func newMqlDuoAuthenticationLog(runtime *plugin.Runtime, l apiAuthLog) (*mqlDuoAuthenticationLog, error) {
	accessDevice := l.AccessDevice
	if accessDevice == nil {
		accessDevice = map[string]any{}
	}
	authDevice := l.AuthDevice
	if authDevice == nil {
		authDevice = map[string]any{}
	}
	res, err := CreateResource(runtime, "duo.authenticationLog", map[string]*llx.RawData{
		"__id":                  llx.StringData(authLogID(l)),
		"txid":                  llx.StringData(l.Txid),
		"createdAt":             llx.TimeDataPtr(l.Timestamp.Ptr()),
		"eventType":             llx.StringData(l.EventType),
		"result":                llx.StringData(l.Result),
		"reason":                llx.StringDataPtr(l.Reason),
		"factor":                llx.StringData(l.Factor),
		"alias":                 llx.StringData(l.Alias),
		"email":                 llx.StringData(l.Email),
		"trustedEndpointStatus": llx.StringDataPtr(l.TrustedEndpointStatus),
		"accessDevice":          llx.DictData(accessDevice),
		"authDevice":            llx.DictData(authDevice),
	})
	if err != nil {
		return nil, err
	}
	mqlLog := res.(*mqlDuoAuthenticationLog)
	if l.User != nil {
		mqlLog.cacheUserKey = l.User.Key
	}
	if l.Application != nil {
		mqlLog.cacheIntegrationKey = l.Application.Key
	}
	return mqlLog, nil
}

// authLogID identifies an authentication event. A transaction can log more
// than one event (an enrollment and the authentication that follows it), so
// the ID carries the event type as well as the txid.
func authLogID(l apiAuthLog) string {
	return l.Txid + "/" + l.EventType
}

func (r *mqlDuoAuthenticationLog) id() (string, error) {
	return r.__id, nil
}

func (r *mqlDuoAuthenticationLog) user() (*mqlDuoUser, error) {
	u, err := findUser(r.MqlRuntime, r.cacheUserKey)
	if err != nil {
		return nil, err
	}
	if u == nil {
		r.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, nil
}

func (r *mqlDuoAuthenticationLog) integration() (*mqlDuoIntegration, error) {
	if r.cacheIntegrationKey == "" {
		r.Integration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	list, err := resolveIntegrations(r.MqlRuntime, []string{r.cacheIntegrationKey})
	if err != nil {
		return nil, err
	}
	if len(list) == 0 {
		r.Integration.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return list[0].(*mqlDuoIntegration), nil
}

func (r *mqlDuo) administratorLogs() ([]any, error) {
	conn := duoConn(r.MqlRuntime)
	logs, truncated, err := readAdminLogs(now().Add(-logWindow).Unix(), func(mintime int64) ([]apiAdminLog, error) {
		raw, _, err := conn.Client().Get(endpointAdminLogs, adminLogParams(mintime), connection.PermReadLog)
		if err != nil {
			return nil, err
		}
		var page []apiAdminLog
		if err := json.Unmarshal(raw, &page); err != nil {
			return nil, llx.MalformedData(fmt.Errorf("cannot decode the answer of the Duo Admin API for %s: %w", endpointAdminLogs, err))
		}
		return page, nil
	})
	if err != nil {
		return nil, err
	}
	if truncated {
		log.Warn().Int("events", len(logs)).Msg("duo> administrator log has more events in the window than the provider reads; the newest are left out")
	}
	ids := adminLogIDs(logs)
	out := make([]any, 0, len(logs))
	for i, l := range logs {
		res, err := CreateResource(r.MqlRuntime, "duo.administratorLog", map[string]*llx.RawData{
			"__id":        llx.StringData(ids[i]),
			"createdAt":   llx.TimeDataPtr(l.Timestamp.Ptr()),
			"adminName":   llx.StringData(l.Username),
			"action":      llx.StringData(l.Action),
			"object":      llx.StringDataPtr(l.Object),
			"description": llx.StringDataPtr(l.Description),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// adminLogIDs identifies administrator log entries, which carry no ID of
// their own, by a hash of their content. Two entries with the same content
// (one administrator doing the same thing twice in one second) get a
// running number, so the second is not reported as the first.
func adminLogIDs(logs []apiAdminLog) []string {
	ids := make([]string, len(logs))
	seen := map[string]int{}
	for i, l := range logs {
		h := sha256.New()
		var ts int64
		if t := l.Timestamp.Ptr(); t != nil {
			ts = t.Unix()
		}
		object, description := "", ""
		if l.Object != nil {
			object = *l.Object
		}
		if l.Description != nil {
			description = *l.Description
		}
		fmt.Fprintf(h, "%d\x00%s\x00%s\x00%s\x00%s", ts, l.Username, l.Action, object, description)
		sum := hex.EncodeToString(h.Sum(nil))[:32]
		n := seen[sum]
		seen[sum] = n + 1
		if n > 0 {
			sum += "/" + strconv.Itoa(n)
		}
		ids[i] = "duo.administratorLog/" + sum
	}
	return ids
}

func (r *mqlDuoAdministratorLog) id() (string, error) {
	return r.__id, nil
}

// admin resolves the administrator by the name the log records. A name that
// no administrator or more than one administrator has resolves to null: a
// deleted administrator, or one the name cannot tell apart.
func (r *mqlDuoAdministratorLog) admin() (*mqlDuoAdmin, error) {
	if r.AdminName.Data == "" {
		r.Admin.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	byName, err := adminsByName(r.MqlRuntime)
	if err != nil {
		return nil, err
	}
	admins := byName.get(r.AdminName.Data)
	if len(admins) != 1 {
		r.Admin.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlDuoAdmin(r.MqlRuntime, admins[0])
}
