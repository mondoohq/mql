// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strconv"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/doppler/connection"
)

// --- API records ----------------------------------------------------------

type syncRecord struct {
	Slug         string          `json:"slug"`
	Enabled      bool            `json:"enabled"`
	LastSyncedAt connection.Time `json:"lastSyncedAt"`
	Project      string          `json:"project"`
	Config       string          `json:"config"`
	Integration  string          `json:"integration"`
}

type integrationRecord struct {
	Slug    string       `json:"slug"`
	Name    string       `json:"name"`
	Type    string       `json:"type"`
	Kind    string       `json:"kind"`
	Enabled bool         `json:"enabled"`
	Syncs   []syncRecord `json:"syncs"`
}

type activityLogRecord struct {
	ID          string          `json:"id"`
	Text        string          `json:"text"`
	CreatedAt   connection.Time `json:"created_at"`
	Config      string          `json:"config"`
	Environment string          `json:"environment"`
	Project     string          `json:"project"`
	User        struct {
		Email string `json:"email"`
		Name  string `json:"name"`
	} `json:"user"`
}

// activityLogLimit bounds the activity log window to the most recent
// entries, read in one page.
const activityLogLimit = 100

// --- integrations ---------------------------------------------------------

func (r *mqlDoppler) integrations() ([]any, error) {
	var resp struct {
		Integrations []integrationRecord `json:"integrations"`
	}
	if err := dopplerConn(r.MqlRuntime).Get(context.Background(), "/v3/integrations", nil, &resp); err != nil {
		return nil, err
	}
	res := make([]any, 0, len(resp.Integrations))
	for i := range resp.Integrations {
		rec := resp.Integrations[i]
		obj, err := CreateResource(r.MqlRuntime, "doppler.integration", map[string]*llx.RawData{
			"__id":    llx.StringData("doppler.integration/" + rec.Slug),
			"slug":    llx.StringData(rec.Slug),
			"name":    llx.StringData(rec.Name),
			"type":    llx.StringData(rec.Type),
			"kind":    llx.StringData(rec.Kind),
			"enabled": llx.BoolData(rec.Enabled),
		})
		if err != nil {
			return nil, err
		}
		integration := obj.(*mqlDopplerIntegration)
		integration.syncRecords = rec.Syncs
		res = append(res, integration)
	}
	return res, nil
}

func initDopplerIntegration(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 2 {
		return args, nil, nil
	}
	slug := argString(args, "slug")
	if slug == "" {
		return nil, nil, errors.New("doppler.integration requires a slug")
	}
	i, err := findIntegration(runtime, slug)
	if errors.Is(err, errNotFound) {
		return nil, nil, fmt.Errorf("doppler.integration with slug %q not found", slug)
	}
	if err != nil {
		return nil, nil, err
	}
	return nil, i, nil
}

func findIntegration(runtime *plugin.Runtime, slug string) (*mqlDopplerIntegration, error) {
	root, err := rootOf(runtime)
	if err != nil {
		return nil, err
	}
	return root.integrationsBySlug.find(root.GetIntegrations, func(i *mqlDopplerIntegration) []string {
		return []string{i.Slug.Data}
	}, slug)
}

type mqlDopplerIntegrationInternal struct {
	syncRecords []syncRecord
}

func (i *mqlDopplerIntegration) id() (string, error) {
	return i.__id, nil
}

func (i *mqlDopplerIntegration) syncs() ([]any, error) {
	res := make([]any, 0, len(i.syncRecords))
	for _, s := range i.syncRecords {
		obj, err := CreateResource(i.MqlRuntime, "doppler.secretsSync", map[string]*llx.RawData{
			"__id":         llx.StringData("doppler.secretsSync/" + s.Slug),
			"slug":         llx.StringData(s.Slug),
			"enabled":      llx.BoolData(s.Enabled),
			"lastSyncedAt": llx.TimeDataPtr(s.LastSyncedAt.Ptr()),
		})
		if err != nil {
			return nil, err
		}
		sync := obj.(*mqlDopplerSecretsSync)
		sync.parent = i
		sync.projectRef = s.Project
		sync.configRef = s.Config
		res = append(res, sync)
	}
	return res, nil
}

// --- secrets syncs --------------------------------------------------------

type mqlDopplerSecretsSyncInternal struct {
	parent     *mqlDopplerIntegration
	projectRef string
	configRef  string
}

func (s *mqlDopplerSecretsSync) id() (string, error) {
	return s.__id, nil
}

func (s *mqlDopplerSecretsSync) integration() (*mqlDopplerIntegration, error) {
	return s.parent, nil
}

func (s *mqlDopplerSecretsSync) config() (*mqlDopplerConfig, error) {
	c, err := findConfigByRef(s.MqlRuntime, s.projectRef, s.configRef)
	if errors.Is(err, errNotFound) {
		s.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, err
}

// --- activity logs --------------------------------------------------------

func (r *mqlDoppler) activityLogs() ([]any, error) {
	conn := dopplerConn(r.MqlRuntime)
	q := url.Values{"per_page": {strconv.Itoa(activityLogLimit)}}
	records, err := connection.GetPages[activityLogRecord](context.Background(), conn, "/v3/logs", q, "logs", 1)
	if err != nil {
		return nil, err
	}
	if len(records) >= activityLogLimit {
		log.Warn().Int("entries", len(records)).Msg("doppler> activity log: read the most recent entries only, older entries are not reported")
	}
	res := make([]any, 0, len(records))
	for i := range records {
		rec := records[i]
		obj, err := CreateResource(r.MqlRuntime, "doppler.activityLogEntry", map[string]*llx.RawData{
			"__id":       llx.StringData("doppler.activityLogEntry/" + rec.ID),
			"id":         llx.StringData(rec.ID),
			"text":       llx.StringData(rec.Text),
			"createdAt":  llx.TimeDataPtr(rec.CreatedAt.Ptr()),
			"actorEmail": llx.StringData(rec.User.Email),
			"actorName":  llx.StringData(rec.User.Name),
		})
		if err != nil {
			return nil, err
		}
		entry := obj.(*mqlDopplerActivityLogEntry)
		entry.projectRef = rec.Project
		entry.envRef = rec.Environment
		entry.configRef = rec.Config
		res = append(res, entry)
	}
	return res, nil
}

type mqlDopplerActivityLogEntryInternal struct {
	projectRef string
	envRef     string
	configRef  string
}

func (a *mqlDopplerActivityLogEntry) actor() (*mqlDopplerWorkplaceUser, error) {
	if a.ActorEmail.Data == "" {
		a.Actor.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	u, err := findUserByEmail(a.MqlRuntime, a.ActorEmail.Data)
	if errors.Is(err, errNotFound) {
		a.Actor.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return u, err
}

func (a *mqlDopplerActivityLogEntry) project() (*mqlDopplerProject, error) {
	if a.projectRef == "" {
		a.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, err := findProject(a.MqlRuntime, a.projectRef)
	if errors.Is(err, errNotFound) {
		a.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return p, err
}

func (a *mqlDopplerActivityLogEntry) environment() (*mqlDopplerEnvironment, error) {
	if a.projectRef == "" || a.envRef == "" {
		a.Environment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	p, err := findProject(a.MqlRuntime, a.projectRef)
	if err == nil {
		var env *mqlDopplerEnvironment
		env, err = p.findEnvironment(a.envRef)
		if err == nil {
			return env, nil
		}
	}
	if errors.Is(err, errNotFound) {
		a.Environment.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return nil, err
}

func (a *mqlDopplerActivityLogEntry) config() (*mqlDopplerConfig, error) {
	c, err := findConfigByRef(a.MqlRuntime, a.projectRef, a.configRef)
	if errors.Is(err, errNotFound) {
		a.Config.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return c, err
}
