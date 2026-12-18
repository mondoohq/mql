// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/linode/linodego"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

const (
	// eventWindow bounds how far back events are read.
	eventWindow = 30 * 24 * time.Hour
	// maxEvents bounds how many events are read: one page, newest first.
	maxEvents = 500
)

// eventsFilter builds the X-Filter that reads the events created since the
// window start, newest first.
func eventsFilter(now time.Time) (string, error) {
	f := map[string]any{
		"created":   map[string]string{"+gte": now.Add(-eventWindow).UTC().Format("2006-01-02T15:04:05")},
		"+order_by": "created",
		"+order":    "desc",
	}
	b, err := json.Marshal(f)
	return string(b), err
}

func (r *mqlLinode) events() ([]any, error) {
	filter, err := eventsFilter(time.Now())
	if err != nil {
		return nil, err
	}
	opts := &linodego.ListOptions{
		// Setting the page reads that one page only.
		PageOptions: &linodego.PageOptions{Page: 1},
		PageSize:    maxEvents,
		Filter:      filter,
	}
	events, err := conn(r.MqlRuntime).Client().ListEvents(ctx(), opts)
	if err != nil {
		return nil, classifyError(err, scopeEvents)
	}
	warnEventsTruncated(len(events))
	out := make([]any, 0, len(events))
	for i := range events {
		e := events[i]
		res, err := CreateResource(r.MqlRuntime, "linode.event", map[string]*llx.RawData{
			"__id":            llx.StringData(fmt.Sprintf("linode.event/%d", e.ID)),
			"id":              llx.IntData(e.ID),
			"action":          llx.StringData(string(e.Action)),
			"status":          llx.StringData(string(e.Status)),
			"username":        optString(e.Username),
			"createdAt":       llx.TimeDataPtr(e.Created),
			"message":         llx.StringData(e.Message),
			"duration":        llx.FloatData(e.Duration),
			"read":            llx.BoolData(e.Read),
			"seen":            llx.BoolData(e.Seen),
			"entity":          eventEntityData(e.Entity),
			"secondaryEntity": eventEntityData(e.SecondaryEntity),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// warnEventsTruncated logs when the one page read is full: the window may
// hold more events than were read, and the oldest of them are left out. It
// reports whether it warned.
func warnEventsTruncated(n int) bool {
	if n < maxEvents {
		return false
	}
	log.Warn().Int("events", n).Dur("window", eventWindow).
		Msg("linode> the event window holds more events than one scan reads; older events are left out")
	return true
}

// user resolves the event's username against the account's user list, which
// the runtime reads once. A system event, or a user deleted since, is null.
func (r *mqlLinodeEvent) user() (*mqlLinodeUser, error) {
	if !r.Username.IsNull() && r.Username.Data != "" {
		rt, err := root(r.MqlRuntime)
		if err != nil {
			return nil, err
		}
		idx, err := rt.userIndex()
		if err != nil {
			return nil, err
		}
		if u, ok := idx[r.Username.Data]; ok {
			return u, nil
		}
	}
	r.User.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

func (r *mqlLinodeEvent) id() (string, error) {
	return fmt.Sprintf("linode.event/%d", r.Id.Data), nil
}

func eventEntityData(e *linodego.EventEntity) *llx.RawData {
	d := eventEntityDict(e)
	if d == nil {
		return llx.NilData
	}
	return llx.DictData(d)
}

// eventEntityDict renders an event entity. Its id is a number for most
// entity types and a string for some (a username, a bucket name); JSON
// decodes the number as float64, which is turned back into an integer.
func eventEntityDict(e *linodego.EventEntity) map[string]any {
	if e == nil {
		return nil
	}
	var id any
	switch v := e.ID.(type) {
	case float64:
		if v == math.Trunc(v) {
			id = int64(v)
		} else {
			id = v
		}
	case string:
		id = v
	case nil:
		id = nil
	default:
		id = fmt.Sprint(v)
	}
	return map[string]any{
		"id":    id,
		"label": e.Label,
		"type":  string(e.Type),
		"url":   e.URL,
	}
}
