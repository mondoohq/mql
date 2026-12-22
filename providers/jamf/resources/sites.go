// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
)

// siteRecord is a site in the Classic API, both in the site list and on the
// records that belong to one.
type siteRecord struct {
	ID   int64  `xml:"id"`
	Name string `xml:"name"`
}

func (r *mqlJamf) sites() ([]any, error) {
	var body struct {
		Sites []siteRecord `xml:"site"`
	}
	if err := apiGet(r.MqlRuntime)("/JSSResource/sites", &body); err != nil {
		return nil, classifyError(err, "Read Sites")
	}
	return newMqlJamfSites(r.MqlRuntime, body.Sites)
}

// newMqlJamfSites maps site records, leaving out the "None" placeholder Jamf
// Pro uses for no site.
func newMqlJamfSites(runtime *plugin.Runtime, sites []siteRecord) ([]any, error) {
	res := []any{}
	for _, s := range sites {
		if s.ID <= 0 {
			continue
		}
		item, err := CreateResource(runtime, "jamf.site", map[string]*llx.RawData{
			"id":   llx.IntData(s.ID),
			"name": llx.StringData(s.Name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, item)
	}
	return res, nil
}

func (s *mqlJamfSite) id() (string, error) {
	return "jamf.site/" + strconv.FormatInt(s.Id.Data, 10), nil
}

// siteByID resolves a site through the cached site list, marking the field
// null when the id names no site.
func siteByID(runtime *plugin.Runtime, field *plugin.TValue[*mqlJamfSite], ref jamfID) (*mqlJamfSite, error) {
	if id, ok := ref.ref(); ok {
		root, err := jamfRoot(runtime)
		if err != nil {
			return nil, err
		}
		sites := root.GetSites()
		if sites.Error != nil {
			return nil, sites.Error
		}
		for _, s := range sites.Data {
			if site := s.(*mqlJamfSite); site.Id.Data == id {
				return site, nil
			}
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}
