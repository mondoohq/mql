// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/google-workspace/connection"
	"golang.org/x/oauth2"
	reports "google.golang.org/api/admin/reports/v1"
	"google.golang.org/api/googleapi"
)

const (
	// samlLoginSuccess is the SAML audit event for a successful sign-in to a
	// service provider with Google as the identity provider. The other direction
	// (signing in to Google with an external identity provider) is logged under
	// the `login` application, with login_type `saml`, and never reaches this log.
	// https://developers.google.com/workspace/admin/reports/v1/appendix/activity/saml
	samlLoginSuccess = "login_success"
	// samlParamApplicationName holds the service provider's name. The event has
	// no parameter with an identifier of the application.
	samlParamApplicationName = "application_name"

	// samlAppsPeriod is documented in the .lr; change both together. Google keeps
	// the log for 6 months.
	samlAppsPeriod = 30 * 24 * time.Hour
	// samlAppsPageSize is the API's maximum.
	samlAppsPageSize = 1000
	// samlAppsMaxPages bounds the walk to 200,000 sign-ins, documented in the
	// .lr. It also keeps one walk below the 250 filter queries per minute that
	// activities.list allows.
	samlAppsMaxPages = 200

	// placeholderProfileID is what the API reports as the profile ID of an actor
	// it cannot name, so it does not identify a person.
	placeholderProfileID = "105250506097979753968"

	// samlAppsFields limits the response to what is counted. IP addresses,
	// networks, devices and org units are never requested.
	samlAppsFields = "nextPageToken,items(id/time,actor(profileId,email),events(name,parameters(name,value)))"
)

func (g *mqlGoogleworkspace) samlApps() ([]any, error) {
	conn := g.MqlRuntime.Connection.(*connection.GoogleWorkspaceConnection)
	service, err := reportsService(conn)
	if err != nil {
		return nil, classifyAuditError(err)
	}

	usage, err := fetchSamlAppUsage(service, conn.CustomerID(), time.Now())
	if err != nil {
		return nil, classifyAuditError(err)
	}

	res := make([]any, 0, len(usage.apps))
	for name, app := range usage.apps {
		r, err := CreateResource(g.MqlRuntime, "googleworkspace.samlApp", samlAppArgs(name, app, usage.truncated))
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// samlAppUsage accumulates the sign-ins to one application. people exists only
// to count distinct actors and never leaves this file.
type samlAppUsage struct {
	people    map[string]struct{}
	logins    int64
	lastLogin *time.Time
}

type samlUsage struct {
	apps map[string]*samlAppUsage
	// unnamed counts sign-ins the log attributes to no application.
	unnamed   int64
	truncated bool
}

// fetchSamlAppUsage walks the successful SAML sign-ins of the period ending at
// now and folds each page into per-application counts, so no event outlives its
// page.
func fetchSamlAppUsage(service *reports.Service, customerID string, now time.Time) (*samlUsage, error) {
	usage := &samlUsage{apps: map[string]*samlAppUsage{}}
	start := now.Add(-samlAppsPeriod).UTC().Format(time.RFC3339)
	// A fixed end keeps every page on the same window.
	end := now.UTC().Format(time.RFC3339)

	pageToken := ""
	for page := 1; ; page++ {
		call := service.Activities.List("all", appSaml).
			CustomerId(customerID).
			EventName(samlLoginSuccess).
			StartTime(start).
			EndTime(end).
			MaxResults(samlAppsPageSize).
			Fields(samlAppsFields)
		if pageToken != "" {
			call = call.PageToken(pageToken)
		}
		resp, err := call.Do()
		if err != nil {
			return nil, err
		}
		usage.add(resp.Items)

		if resp.NextPageToken == "" {
			break
		}
		// A repeated token never ends, and the rest of the log stays unread.
		if resp.NextPageToken == pageToken || page == samlAppsMaxPages {
			usage.truncated = true
			break
		}
		pageToken = resp.NextPageToken
	}

	if usage.unnamed > 0 {
		log.Warn().Int64("signIns", usage.unnamed).Msg("google-workspace> SAML sign-ins without an application name are not counted")
	}
	// `truncated` is reported on the applications, so without one an empty list
	// would claim that nobody signed in.
	if usage.truncated && len(usage.apps) == 0 {
		return nil, errors.New("could not read the whole SAML audit log, and the part that was read names no application")
	}
	return usage, nil
}

func (u *samlUsage) add(items []*reports.Activity) {
	for _, item := range items {
		if item == nil {
			continue
		}
		for _, event := range item.Events {
			if event == nil || event.Name != samlLoginSuccess {
				continue
			}
			name := samlApplicationName(event)
			if name == "" {
				u.unnamed++
				continue
			}
			app, ok := u.apps[name]
			if !ok {
				app = &samlAppUsage{people: map[string]struct{}{}}
				u.apps[name] = app
			}
			app.logins++
			if person := samlPersonKey(item.Actor); person != "" {
				app.people[person] = struct{}{}
			}
			if item.Id == nil {
				continue
			}
			if at := parseRFC3339(item.Id.Time); at != nil && (app.lastLogin == nil || at.After(*app.lastLogin)) {
				app.lastLogin = at
			}
		}
	}
}

func samlApplicationName(event *reports.ActivityEvents) string {
	for _, p := range event.Parameters {
		if p != nil && p.Name == samlParamApplicationName {
			return p.Value
		}
	}
	return ""
}

// samlPersonKey tells people apart by profile ID, which survives an address
// change, and by address only when the log has no usable profile ID.
func samlPersonKey(actor *reports.ActivityActor) string {
	if actor == nil {
		return ""
	}
	if actor.ProfileId != "" && actor.ProfileId != placeholderProfileID {
		return "id/" + actor.ProfileId
	}
	if actor.Email != "" {
		return "email/" + strings.ToLower(actor.Email)
	}
	return ""
}

func samlAppArgs(name string, app *samlAppUsage, truncated bool) map[string]*llx.RawData {
	return map[string]*llx.RawData{
		"__id":        llx.StringData("googleworkspace.samlApp/" + name),
		"name":        llx.StringData(name),
		"userCount":   llx.IntData(int64(len(app.people))),
		"loginCount":  llx.IntData(app.logins),
		"lastLoginAt": llx.TimeDataPtr(app.lastLogin),
		"truncated":   llx.BoolData(truncated),
	}
}

// classifyAuditError gives a refused audit log request its error kind. Anything
// that is not a clear refusal is returned as is.
func classifyAuditError(err error) error {
	if err == nil {
		return nil
	}
	scope := llx.WithPermissions(reports.AdminReportsAuditReadonlyScope)

	var rerr *oauth2.RetrieveError
	if errors.As(err, &rerr) && rerr.ErrorCode == "unauthorized_client" {
		return llx.Forbidden(err, scope)
	}

	var gerr *googleapi.Error
	if !errors.As(err, &gerr) {
		return err
	}
	switch {
	case gerr.Code == http.StatusUnauthorized:
		// An account without the Reports privilege is answered with a 401
		// "Access denied. You are not authorized to read activity records.",
		// although its credential is valid.
		if strings.Contains(strings.ToLower(gerr.Message), "not authorized to read") {
			return llx.Forbidden(err, scope)
		}
		return llx.Unauthenticated(err)
	case gerr.Code == http.StatusTooManyRequests, gerr.Code == http.StatusForbidden && saysRateLimited(gerr):
		return llx.TooManyRequests(err)
	case gerr.Code == http.StatusForbidden && saysAPIDisabled(gerr):
		return llx.NotApplicable(err)
	case gerr.Code == http.StatusForbidden:
		return llx.Forbidden(err, scope)
	case gerr.Code >= http.StatusInternalServerError:
		return llx.Unavailable(err)
	}
	return err
}

// saysRateLimited matches the reasons Google APIs put on a 403 that means an
// exhausted quota rather than a missing permission.
func saysRateLimited(gerr *googleapi.Error) bool {
	for _, item := range gerr.Errors {
		switch item.Reason {
		case "rateLimitExceeded", "userRateLimitExceeded", "quotaExceeded", "dailyLimitExceeded":
			return true
		}
	}
	return false
}
