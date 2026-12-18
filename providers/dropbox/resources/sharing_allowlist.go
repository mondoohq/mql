// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"sync"

	"github.com/dropbox/dropbox-sdk-go-unofficial/v6/dropbox/team"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/dropbox/connection"
)

// sharingAllowlistScope is the OAuth scope team/sharing_allowlist/list and
// its continuation route require.
const sharingAllowlistScope = "team_info.read"

// mqlDropboxTeamInternal caches the sharing approve list, so the domains and
// emails fields share one paginated walk of team/sharing_allowlist/list.
type mqlDropboxTeamInternal struct {
	allowlistLock    sync.Mutex
	allowlistFetched bool
	allowlistDomains []string
	allowlistEmails  []string
	allowlistErr     error
}

func (r *mqlDropboxTeam) sharingAllowlistDomains() ([]any, error) {
	domains, _, err := r.sharingAllowlist()
	if err != nil {
		return nil, err
	}
	return llx.TArr2Raw(domains), nil
}

func (r *mqlDropboxTeam) sharingAllowlistEmails() ([]any, error) {
	_, emails, err := r.sharingAllowlist()
	if err != nil {
		return nil, err
	}
	return llx.TArr2Raw(emails), nil
}

// sharingAllowlist fetches the team's approve list once per resource.
func (r *mqlDropboxTeam) sharingAllowlist() ([]string, []string, error) {
	r.allowlistLock.Lock()
	defer r.allowlistLock.Unlock()
	if r.allowlistFetched {
		return r.allowlistDomains, r.allowlistEmails, r.allowlistErr
	}

	client := r.MqlRuntime.Connection.(*connection.DropboxConnection).Client()
	domains, emails, err := fetchSharingAllowlist(client.SharingAllowlistList, client.SharingAllowlistListContinue)
	r.allowlistDomains, r.allowlistEmails, r.allowlistErr = domains, emails, classifyDropboxError(err, sharingAllowlistScope)
	r.allowlistFetched = true
	return r.allowlistDomains, r.allowlistEmails, r.allowlistErr
}

// fetchSharingAllowlist walks every page of the approve list and returns the
// domains and emails in the order Dropbox lists them (newest first). Both
// slices are non-nil on success, so an empty list reads as empty, not null.
func fetchSharingAllowlist(
	list func(*team.SharingAllowlistListArg) (*team.SharingAllowlistListResponse, error),
	listContinue func(*team.SharingAllowlistListContinueArg) (*team.SharingAllowlistListResponse, error),
) ([]string, []string, error) {
	page := func(res *team.SharingAllowlistListResponse, err error) ([]*team.SharingAllowlistListResponse, string, bool, error) {
		if err != nil {
			return nil, "", false, err
		}
		if res == nil {
			return nil, "", false, nil
		}
		return []*team.SharingAllowlistListResponse{res}, res.Cursor, res.HasMore, nil
	}

	pages, err := pagedFetch(
		func() ([]*team.SharingAllowlistListResponse, string, bool, error) {
			return page(list(team.NewSharingAllowlistListArg()))
		},
		func(cursor string) ([]*team.SharingAllowlistListResponse, string, bool, error) {
			return page(listContinue(team.NewSharingAllowlistListContinueArg(cursor)))
		},
	)
	if err != nil {
		return nil, nil, err
	}

	domains := []string{}
	emails := []string{}
	for _, p := range pages {
		domains = append(domains, p.Domains...)
		emails = append(emails, p.Emails...)
	}
	return domains, emails, nil
}
