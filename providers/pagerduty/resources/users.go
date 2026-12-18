// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/pagerduty/connection"
	"go.mondoo.com/mql/types"
)

// userRecord is a user as GET /users returns it. Contact methods and
// notification rules arrive as references, which is all the counts need; the
// addresses behind them are never requested.
type userRecord struct {
	ID                string  `json:"id"`
	Name              string  `json:"name"`
	Email             string  `json:"email"`
	Role              string  `json:"role"`
	JobTitle          *string `json:"job_title"`
	TimeZone          *string `json:"time_zone"`
	Description       *string `json:"description"`
	HTMLURL           string  `json:"html_url"`
	InvitationSent    *bool   `json:"invitation_sent"`
	ContactMethods    []ref   `json:"contact_methods"`
	NotificationRules []ref   `json:"notification_rules"`
	Teams             []ref   `json:"teams"`
}

type mqlPagerdutyUserInternal struct {
	teamIDs []string
}

// contactMethodKind reduces a contact method type to its kind:
// email_contact_method_reference and email_contact_method both give email.
func contactMethodKind(t string) string {
	t = strings.TrimSuffix(t, "_reference")
	return strings.TrimSuffix(t, "_contact_method")
}

func newUser(runtime *plugin.Runtime, rec userRecord) (*mqlPagerdutyUser, error) {
	kinds := make([]any, 0, len(rec.ContactMethods))
	for _, cm := range rec.ContactMethods {
		kinds = append(kinds, contactMethodKind(cm.Type))
	}
	res, err := CreateResource(runtime, "pagerduty.user", map[string]*llx.RawData{
		"__id":                  llx.StringData(rec.ID),
		"id":                    llx.StringData(rec.ID),
		"name":                  llx.StringData(rec.Name),
		"email":                 llx.StringData(rec.Email),
		"role":                  llx.StringData(rec.Role),
		"jobTitle":              llx.StringDataPtr(rec.JobTitle),
		"timeZone":              llx.StringDataPtr(rec.TimeZone),
		"description":           llx.StringDataPtr(rec.Description),
		"invitationSent":        llx.BoolDataPtr(rec.InvitationSent),
		"htmlUrl":               llx.StringData(rec.HTMLURL),
		"contactMethodCount":    llx.IntData(len(rec.ContactMethods)),
		"contactMethodTypes":    llx.ArrayData(kinds, types.String),
		"notificationRuleCount": llx.IntData(len(rec.NotificationRules)),
	})
	if err != nil {
		return nil, err
	}
	u := res.(*mqlPagerdutyUser)
	u.teamIDs = refIDs(rec.Teams)
	return u, nil
}

func (r *mqlPagerduty) users() ([]any, error) {
	recs, err := connection.ListAll[userRecord](context.Background(), client(r.MqlRuntime), "/users", "users", nil)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(recs))
	for _, rec := range recs {
		u, err := newUser(r.MqlRuntime, rec)
		if err != nil {
			return nil, err
		}
		res = append(res, u)
	}
	return res, nil
}

func (u *mqlPagerdutyUser) teams() ([]any, error) {
	return teamsByID(u.MqlRuntime, u.teamIDs)
}

func (u *mqlPagerdutyUser) schedules() ([]any, error) {
	return reverse(u.MqlRuntime, u.Id.Data, (*mqlPagerduty).schedulesByUser)
}

func (u *mqlPagerdutyUser) escalationPolicies() ([]any, error) {
	return reverse(u.MqlRuntime, u.Id.Data, (*mqlPagerduty).policiesByUser)
}
