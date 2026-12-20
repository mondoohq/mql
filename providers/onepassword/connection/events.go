// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
)

const (
	// eventsPageSize is the page size requested from the Events API (max 1000).
	eventsPageSize = 1000

	CategorySignIn         = "sign-in"
	CategoryItemUsage      = "vault-item-usage"
	ActionSignInEvaluate   = "sign-in.evaluate"
	OutcomeSuccess         = "success"
	TargetTypeSignIn       = "sign-in"
	TargetTypeVault        = "vault"
	TargetTypeVaultItem    = "vault-item"
	TargetTypeUser         = "user"
	ActorTypeUser          = "user"
	eventsDefaultAccountID = "-"
)

// AuditEvent is one event of the Events API v3, as decoded from a page.
// Only the compact Event made from it is kept. Sign-in attempts are events
// in the sign-in category, item usage events are in vault-item-usage.
// https://www.1password.dev/events-api/v3/reference/retrieve-audit-events
//
// The diff of an event is not decoded: it records old and new values of what
// changed, which this provider does not read.
type AuditEvent struct {
	ID         string     `json:"id"`
	CreateTime *time.Time `json:"create_time"`
	InsertTime *time.Time `json:"insert_time"`
	Context    struct {
		Origin  string `json:"origin"`
		Account struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"account"`
		Session *struct {
			ID        string     `json:"id"`
			LoginTime *time.Time `json:"login_time"`
		} `json:"session"`
		Location *struct {
			IPAddress  string `json:"ip_address"`
			RegionCode string `json:"region_code"`
			City       string `json:"city"`
		} `json:"location"`
		Device *struct {
			ID    string `json:"id"`
			Model string `json:"model"`
			Name  string `json:"name"`
		} `json:"device"`
		Client *struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"client"`
		OS *struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"os"`
		UserAgent string `json:"user_agent"`
	} `json:"context"`
	Actor struct {
		Type  string `json:"type"`
		ID    string `json:"id"`
		Name  string `json:"name"`
		Email string `json:"email"`
	} `json:"actor"`
	Category string          `json:"category"`
	Action   string          `json:"action"`
	Targets  json.RawMessage `json:"targets"`
	Outcome  struct {
		Result string `json:"result"`
		Reason string `json:"reason"`
	} `json:"outcome"`
	CorrelationID string `json:"correlation_id"`
}

// Event is the part of an audit event this provider reads, kept for the
// scan. The targets stay in their JSON form and are decoded only when asked
// for; the IDs of the vault and item targets are pulled out up front.
type Event struct {
	ID            string
	CreateTime    *time.Time
	InsertTime    *time.Time
	Category      string
	Action        string
	Origin        string
	ActorType     string
	ActorID       string
	ActorName     string
	ActorEmail    string
	OutcomeResult string
	OutcomeReason string
	SignInStage   string
	IPAddress     string
	RegionCode    string
	City          string
	ClientName    string
	ClientVersion string
	OSName        string
	OSVersion     string
	DeviceName    string
	UserAgent     string
	VaultID       string
	ItemID        string
	Targets       json.RawMessage
}

// eventTarget is the common part of every target of an audit event.
type eventTarget struct {
	Type   string `json:"type"`
	ID     string `json:"id"`
	SignIn *struct {
		Stage string `json:"stage"`
	} `json:"sign_in"`
}

// Compact keeps what this provider reads of an event.
func (e AuditEvent) Compact() Event {
	ev := Event{
		ID:            e.ID,
		CreateTime:    e.CreateTime,
		InsertTime:    e.InsertTime,
		Category:      e.Category,
		Action:        e.Action,
		Origin:        e.Context.Origin,
		ActorType:     e.Actor.Type,
		ActorID:       e.Actor.ID,
		ActorName:     e.Actor.Name,
		ActorEmail:    e.Actor.Email,
		OutcomeResult: e.Outcome.Result,
		OutcomeReason: e.Outcome.Reason,
		UserAgent:     e.Context.UserAgent,
	}
	if l := e.Context.Location; l != nil {
		ev.IPAddress, ev.RegionCode, ev.City = l.IPAddress, l.RegionCode, l.City
	}
	if cl := e.Context.Client; cl != nil {
		ev.ClientName, ev.ClientVersion = cl.Name, cl.Version
	}
	if o := e.Context.OS; o != nil {
		ev.OSName, ev.OSVersion = o.Name, o.Version
	}
	if d := e.Context.Device; d != nil {
		ev.DeviceName = d.Name
	}
	var targets []eventTarget
	if len(e.Targets) > 0 && json.Unmarshal(e.Targets, &targets) == nil {
		for _, t := range targets {
			switch t.Type {
			case TargetTypeVault:
				ev.VaultID = firstNonEmpty(ev.VaultID, t.ID)
			case TargetTypeVaultItem:
				ev.ItemID = firstNonEmpty(ev.ItemID, t.ID)
			case TargetTypeSignIn:
				if t.SignIn != nil {
					ev.SignInStage = firstNonEmpty(ev.SignInStage, t.SignIn.Stage)
				}
			}
		}
		if len(targets) > 0 {
			ev.Targets = e.Targets
		}
	}
	return ev
}

// DecodedTargets returns the targets of the event as JSON objects.
func (e Event) DecodedTargets() ([]map[string]any, error) {
	if len(e.Targets) == 0 {
		return nil, nil
	}
	var res []map[string]any
	if err := json.Unmarshal(e.Targets, &res); err != nil {
		return nil, llx.MalformedData(fmt.Errorf("1password audit event %s: decode targets: %w", e.ID, err))
	}
	return res, nil
}

// IsUserActor reports whether a user performed the action.
func (e Event) IsUserActor() bool {
	return e.ActorType == "" || e.ActorType == ActorTypeUser
}

// IsSignIn reports whether the event is a sign-in attempt.
func (e Event) IsSignIn() bool {
	return e.Category == CategorySignIn
}

// IsSuccessfulSignIn reports whether the event is a sign-in that succeeded.
func (e Event) IsSuccessfulSignIn() bool {
	return e.Category == CategorySignIn && e.Action == ActionSignInEvaluate && e.OutcomeResult == OutcomeSuccess
}

// EventLog is the audit event window of a scan, with the indexes the
// reverse lookups need. Event indexes point into Events.
type EventLog struct {
	Events []Event
	// Total counts every event of the window, including those not kept
	// because the window held more than maxKeptEvents.
	Total int
	// SignIns is computed over every event of the window, kept or not.
	SignIns SignIns

	signInsByActorID map[string][]int
	signInsByEmail   map[string][]int
	usageByItemID    map[string][]int
}

func newEventLog() *EventLog {
	return &EventLog{
		SignIns:          SignIns{ByID: map[string]time.Time{}, ByEmail: map[string]time.Time{}},
		signInsByActorID: map[string][]int{},
		signInsByEmail:   map[string][]int{},
		usageByItemID:    map[string][]int{},
	}
}

// add records one event. Past maxKept events it updates only the count and
// the last sign-ins.
func (l *EventLog) add(e Event, maxKept int) {
	l.Total++
	l.SignIns.add(e)
	if len(l.Events) >= maxKept {
		return
	}
	i := len(l.Events)
	l.Events = append(l.Events, e)
	if e.IsSignIn() && e.IsUserActor() {
		if e.ActorID != "" {
			l.signInsByActorID[e.ActorID] = append(l.signInsByActorID[e.ActorID], i)
		}
		if email := strings.ToLower(e.ActorEmail); email != "" {
			l.signInsByEmail[email] = append(l.signInsByEmail[email], i)
		}
	}
	if e.Category == CategoryItemUsage && e.ItemID != "" {
		l.usageByItemID[e.ItemID] = append(l.usageByItemID[e.ItemID], i)
	}
}

// Truncated reports whether events of the window were left out.
func (l *EventLog) Truncated() bool { return l.Total > len(l.Events) }

// OfCategory returns the events of one category, or every event for "".
func (l *EventLog) OfCategory(category string) []Event {
	if category == "" {
		return l.Events
	}
	var out []Event
	for _, e := range l.Events {
		if e.Category == category {
			out = append(out, e)
		}
	}
	return out
}

// SignInAttemptsOf returns the sign-in attempts of a user, matched by
// 1Password UUID first and by email address second.
func (l *EventLog) SignInAttemptsOf(id, email string) []Event {
	idx, ok := l.signInsByActorID[id]
	if !ok || id == "" {
		idx = l.signInsByEmail[strings.ToLower(email)]
		if email == "" {
			idx = nil
		}
	}
	return l.pick(idx)
}

// UsageOf returns the item usage events of an item.
func (l *EventLog) UsageOf(itemID string) []Event {
	if itemID == "" {
		return nil
	}
	return l.pick(l.usageByItemID[itemID])
}

func (l *EventLog) pick(idx []int) []Event {
	out := make([]Event, 0, len(idx))
	for _, i := range idx {
		out = append(out, l.Events[i])
	}
	return out
}

type listAuditEventsResponse struct {
	Results       []AuditEvent `json:"results"`
	NextPageToken string       `json:"next_page_token"`
}

// HasEvents reports whether the Events API is configured.
func (c *OnepasswordConnection) HasEvents() bool { return c.api != nil }

// EventsWindow returns the start and end of the audit event window, fixed
// the first time it is asked for, so that the events and eventsWindowStart
// describe the same window.
func (c *OnepasswordConnection) EventsWindow() (time.Time, time.Time) {
	c.windowOnce.Do(func() {
		c.windowEnd = c.now().UTC().Truncate(time.Second)
		c.windowStart = c.windowEnd.AddDate(0, 0, -c.eventsDays)
	})
	return c.windowStart, c.windowEnd
}

// maxKeptEvents caps the events kept for a scan. A busy account can log
// hundreds of thousands of events in the 120-day retention; past the cap
// only the count and the last sign-ins are updated, and a warning names how
// many events were left out.
const maxKeptEvents = 100000

// ListAuditEvents returns the audit events of the window, read once per
// scan.
func (c *OnepasswordConnection) ListAuditEvents(ctx context.Context) ([]Event, error) {
	l, err := c.AuditEvents(ctx)
	if err != nil {
		return nil, err
	}
	return l.Events, nil
}

// AuditEvents returns the audit event window and its indexes, read once per
// scan.
func (c *OnepasswordConnection) AuditEvents(ctx context.Context) (*EventLog, error) {
	if c.api == nil {
		return nil, &ErrNotConfigured{
			What:  "audit events",
			Flags: "an OAuth application with the audit-events.view scope (--client-id and --client-secret)",
		}
	}
	return c.events.get(func() (*EventLog, error) {
		start, end := c.EventsWindow()
		account := c.accountID
		if account == "" {
			account = eventsDefaultAccountID
		}
		l, err := listAuditEvents(ctx, c.api, account, start, end, maxKeptEvents)
		if err != nil {
			return nil, err
		}
		if l.Truncated() {
			log.Warn().Int("events", l.Total).Int("kept", len(l.Events)).Int("days", c.eventsDays).
				Msg("1password: the audit event window holds more events than are kept; auditEvents, signInAttempts, itemUsageEvents and the per-user and per-item event lists are incomplete (lastSignInAt is not). Lower --events-days to read the whole window")
		}
		return l, nil
	})
}

func listAuditEvents(ctx context.Context, api *APIClient, account string, start, end time.Time, maxKept int) (*EventLog, error) {
	path := "/v3/accounts/" + url.PathEscape(account) + "/audit-events"
	// The time bounds go only on the first request: the API rejects them
	// together with a page token.
	q := url.Values{
		"max_page_size": []string{strconv.Itoa(eventsPageSize)},
		"start_time":    []string{start.Format(time.RFC3339)},
		"end_time":      []string{end.Format(time.RFC3339)},
	}
	l := newEventLog()
	seen := map[string]bool{}
	for range maxPages {
		// Each page is decoded on its own and only the compact events are
		// kept, so the full page goes once the next one is read.
		var resp listAuditEventsResponse
		if err := api.Get(ctx, path, q, &resp); err != nil {
			return nil, Classify(err, "audit-events.view")
		}
		for _, e := range resp.Results {
			l.add(e.Compact(), maxKept)
		}
		if resp.NextPageToken == "" {
			return l, nil
		}
		if seen[resp.NextPageToken] {
			return nil, errRepeatedPageToken("api", path, l.Total)
		}
		seen[resp.NextPageToken] = true
		q = url.Values{"page_token": []string{resp.NextPageToken}}
	}
	return nil, errTooManyPages("api", path, l.Total)
}

// SignIns holds the most recent successful sign-in of each user actor, keyed
// by actor ID and by lower-cased email address.
type SignIns struct {
	ByID    map[string]time.Time
	ByEmail map[string]time.Time
}

// add counts a successful sign-in of a user actor.
func (s SignIns) add(e Event) {
	if !e.IsSuccessfulSignIn() || e.CreateTime == nil || !e.IsUserActor() {
		return
	}
	keep(s.ByID, e.ActorID, *e.CreateTime)
	keep(s.ByEmail, strings.ToLower(e.ActorEmail), *e.CreateTime)
}

// For returns the user's last successful sign-in, matched by ID first and by
// email address second.
func (s SignIns) For(id, email string) *time.Time {
	if t, ok := s.ByID[id]; ok && id != "" {
		return &t
	}
	if t, ok := s.ByEmail[strings.ToLower(email)]; ok && email != "" {
		return &t
	}
	return nil
}

func keep(m map[string]time.Time, key string, t time.Time) {
	if key == "" {
		return
	}
	if cur, ok := m[key]; !ok || t.After(cur) {
		m[key] = t
	}
}
