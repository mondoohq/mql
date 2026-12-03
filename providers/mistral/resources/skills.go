// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/types"
)

func (r *mqlMistral) skills() ([]any, error) {
	skills, err := mistralConn(r.MqlRuntime).Client().ListSkills(context.Background())
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(skills))
	for _, s := range skills {
		mqlSkill, err := CreateResource(r.MqlRuntime, "mistral.skill", map[string]*llx.RawData{
			"__id":          llx.StringData(s.ID),
			"id":            llx.StringData(s.ID),
			"name":          llx.StringData(s.Name),
			"description":   llx.StringDataPtr(s.DefinitionDescription()),
			"sharingScope":  llx.StringDataPtr(s.SharingScope),
			"latestVersion": llx.IntDataPtr(s.LatestVersion),
			"createdAt":     llx.TimeDataPtr(s.CreatedAt),
			"updatedAt":     llx.TimeDataPtr(s.UpdatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlSkill)
	}
	return res, nil
}

func (r *mqlMistralSkill) id() (string, error) {
	return r.Id.Data, nil
}

// skillVersionID keys a version inside its skill; version numbers repeat
// across skills.
func skillVersionID(skillID string, version int64) string {
	return skillID + "/versions/" + strconv.FormatInt(version, 10)
}

func (r *mqlMistralSkill) versions() ([]any, error) {
	versions, err := mistralConn(r.MqlRuntime).Client().ListSkillVersions(context.Background(), r.Id.Data)
	if err != nil {
		return refusedList(err)
	}

	res := make([]any, 0, len(versions))
	for _, v := range versions {
		mqlVersion, err := CreateResource(r.MqlRuntime, "mistral.skill.version", map[string]*llx.RawData{
			"__id":      llx.StringData(skillVersionID(r.Id.Data, v.Version)),
			"version":   llx.IntData(v.Version),
			"notes":     llx.StringDataPtr(v.Notes),
			"aliases":   llx.ArrayData(stringsToAny(v.Aliases), types.String),
			"createdAt": llx.TimeDataPtr(v.CreatedAt),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, mqlVersion)
	}
	return res, nil
}
