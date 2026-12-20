// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/onepassword/connection"
)

type mqlOnepasswordAuditEventInternal struct {
	cacheEvent connection.Event
}

func newMqlOnepasswordAuditEvent(runtime *plugin.Runtime, e connection.Event) (*mqlOnepasswordAuditEvent, error) {
	res, err := CreateResource(runtime, "onepassword.auditEvent", map[string]*llx.RawData{
		"__id":          llx.StringData(e.ID),
		"id":            llx.StringData(e.ID),
		"createdAt":     llx.TimeDataPtr(e.CreateTime),
		"insertedAt":    llx.TimeDataPtr(e.InsertTime),
		"category":      llx.StringData(e.Category),
		"action":        llx.StringData(e.Action),
		"origin":        llx.StringData(e.Origin),
		"actorType":     llx.StringData(e.ActorType),
		"actorName":     llx.StringData(e.ActorName),
		"actorEmail":    llx.StringData(e.ActorEmail),
		"outcome":       llx.StringData(e.OutcomeResult),
		"outcomeReason": llx.StringData(e.OutcomeReason),
		"signInStage":   llx.StringData(e.SignInStage),
		"ipAddress":     llx.StringData(e.IPAddress),
		"regionCode":    llx.StringData(e.RegionCode),
		"city":          llx.StringData(e.City),
		"clientName":    llx.StringData(e.ClientName),
		"clientVersion": llx.StringData(e.ClientVersion),
		"osName":        llx.StringData(e.OSName),
		"osVersion":     llx.StringData(e.OSVersion),
		"deviceName":    llx.StringData(e.DeviceName),
		"userAgent":     llx.StringData(e.UserAgent),
	})
	if err != nil {
		return nil, err
	}
	me := res.(*mqlOnepasswordAuditEvent)
	me.cacheEvent = e
	return me, nil
}

// newMqlOnepasswordAuditEvents turns events into resources.
func newMqlOnepasswordAuditEvents(runtime *plugin.Runtime, events []connection.Event) ([]any, error) {
	res := make([]any, 0, len(events))
	for _, e := range events {
		me, err := newMqlOnepasswordAuditEvent(runtime, e)
		if err != nil {
			return nil, err
		}
		res = append(res, me)
	}
	return res, nil
}

// targets decodes the event's targets, kept in their JSON form until asked
// for.
func (e *mqlOnepasswordAuditEvent) targets() ([]any, error) {
	targets, err := e.cacheEvent.DecodedTargets()
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(targets))
	for _, t := range targets {
		res = append(res, t)
	}
	return res, nil
}

func (e *mqlOnepasswordAuditEvent) actor() (*mqlOnepasswordUser, error) {
	var u *mqlOnepasswordUser
	if e.cacheEvent.IsUserActor() {
		var err error
		u, err = findUser(e.MqlRuntime, e.cacheEvent.ActorID, e.cacheEvent.ActorEmail)
		if err != nil {
			return nil, err
		}
	}
	if u == nil {
		e.Actor.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return u, nil
}

func (e *mqlOnepasswordAuditEvent) vault() (*mqlOnepasswordVault, error) {
	v, err := findVault(e.MqlRuntime, e.cacheEvent.VaultID)
	if err != nil {
		return nil, err
	}
	if v == nil {
		e.Vault.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return v, nil
}

func (e *mqlOnepasswordAuditEvent) item() (*mqlOnepasswordItem, error) {
	it, err := findItem(e.MqlRuntime, e.cacheEvent.ItemID)
	if err != nil {
		return nil, err
	}
	if it == nil {
		e.Item.State = plugin.StateIsSet | plugin.StateIsNull
	}
	return it, nil
}
