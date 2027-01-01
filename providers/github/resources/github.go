// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/google/go-github/v94/github"
	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/memoize"
	"go.mondoo.com/mql/providers/github/connection"
)

// We use a global MQL resource for the connection to store the memoizer.
// In this way we can cache requests for things that aren't directly attached to an MQL resource.
// For example, we don't want to fetch the same users multiple times, for that we can use the memoizer.
type mqlGithubInternal struct {
	memoize memoize.Memoizer
}

var (
	cacheExpirationTime = 24 * time.Hour
	cacheCleanupTime    = 48 * time.Hour
)

func getUser(ctx context.Context, runtime *plugin.Runtime, conn *connection.GithubConnection, user string) (*github.User, error) {
	obj, err := CreateResource(runtime, "github", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	g := obj.(*mqlGithub)
	if g.memoize == nil {
		g.memoize = memoize.New(cacheExpirationTime, cacheCleanupTime)
	}

	res, _, err := g.memoize.Memoize("user-"+user, func() (any, error) {
		log.Debug().Msgf("fetching user %s", user)
		user, _, err := conn.Client().Users.Get(ctx, user)
		return user, err
	})
	if err != nil {
		return nil, err
	}
	return res.(*github.User), nil
}

func getOrg(ctx context.Context, runtime *plugin.Runtime, conn *connection.GithubConnection, name string) (*github.Organization, error) {
	obj, err := CreateResource(runtime, "github", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	g := obj.(*mqlGithub)
	if g.memoize == nil {
		g.memoize = memoize.New(cacheExpirationTime, cacheCleanupTime)
	}
	res, _, err := g.memoize.Memoize("org-"+name, func() (any, error) {
		log.Debug().Msgf("fetching organization %s", name)
		org, _, err := conn.Client().Organizations.Get(ctx, name)
		return org, err
	})
	if err != nil {
		return nil, err
	}
	return res.(*github.Organization), nil
}

func githubTimestamp(ts *github.Timestamp) *time.Time {
	if ts == nil {
		return nil
	}
	return &ts.Time
}

// githubTime returns the timestamp as a time pointer, or nil when it is absent
// or zero. GitHub omits a timestamp it holds no value for, which decodes to the
// zero time; reporting that verbatim puts 1 January year 1 into an audit as
// though it were a real date.
func githubTime(ts *github.Timestamp) *time.Time {
	if ts == nil || ts.IsZero() {
		return nil
	}
	return &ts.Time
}

// githubTimeValue is githubTime for the timestamps go-github models by value
// rather than by pointer, where an omitted timestamp is indistinguishable from
// a zero one.
func githubTimeValue(ts github.Timestamp) *time.Time {
	return githubTime(&ts)
}

// githubNotAvailable reports whether the error is GitHub saying the endpoint
// does not apply here: 404 for a feature the repository or organization does
// not have, 409 for a setting that only exists in another mode. It excludes
// 403, which means the read was refused rather than that the feature is off,
// and it never matches a transport error, which has to stay a failure instead
// of degrading into a posture verdict.
func githubNotAvailable(err error) bool {
	switch githubResponseStatus(err) {
	case http.StatusNotFound, http.StatusConflict:
		return true
	}
	return false
}

// githubForbidden reports whether GitHub refused the read for lack of
// permission. What such a read would have returned is unknown, never a
// negative posture.
func githubForbidden(err error) bool {
	return githubResponseStatus(err) == http.StatusForbidden
}

const (
	paginationPerPage = 100
)

// nextPage returns the page to request after the one just read, or 0 when the
// walk is done. A next page that is not ahead of the page just read ends the
// walk: GitHub numbers pages upward, so a link pointing at the current page or
// behind it is a broken cursor, and following it re-reads the same page until
// the process runs out of memory.
func nextPage(current int, resp *github.Response) int {
	if resp == nil || resp.NextPage == 0 || resp.NextPage <= current {
		return 0
	}
	return resp.NextPage
}

// collectPages walks a page-numbered GitHub listing to completion. Reading only
// the first page is the quiet version of this bug: the caller gets a short list
// and no indication that anything was left behind.
func collectPages[T any](fetch func(opts *github.ListOptions) ([]T, *github.Response, error)) ([]T, error) {
	opts := &github.ListOptions{PerPage: paginationPerPage}
	var all []T
	for {
		items, resp, err := fetch(opts)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		next := nextPage(opts.Page, resp)
		if next == 0 {
			return all, nil
		}
		opts.Page = next
	}
}

// classifyReadErr decides what a failed read of an optional GitHub feature
// reports. A refusal is a Forbidden error under structured errors and an
// unknown (null) value otherwise. A 404, 409 or 422, which GitHub returns for
// a feature the plan or the scope does not have, is an unknown value either
// way. Anything else, including a transport failure, stays an error. A nil
// return means the caller reports null.
func classifyReadErr(err error, what, scope string) error {
	switch {
	case githubForbidden(err):
		if plugin.StructuredErrors() {
			return llx.Forbidden(err)
		}
		log.Warn().Err(err).Str("scope", scope).Str("read", what).
			Msg("permission denied; reporting the value as unknown")
		return nil
	case githubNotAvailable(err), githubResponseStatus(err) == http.StatusUnprocessableEntity:
		log.Debug().Err(err).Str("scope", scope).Str("read", what).
			Msg("not available for this scope")
		return nil
	}
	return err
}

// unreadList decides what a listing GitHub would not hand out reports. The list
// is null when it may not be read or does not exist for the scope, never empty:
// GitHub answers 404 as well as 403 to a token without the access an endpoint
// needs, so no entries were seen, which is not the same as there being none.
// classifyReadErr says which failures stay errors.
func unreadList(err error, field *plugin.TValue[[]any], what, scope string) ([]any, error) {
	if err := classifyReadErr(err, what, scope); err != nil {
		return nil, err
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return nil, nil
}

// collectCursorPages walks a cursor-paginated GitHub listing, which hands out
// an opaque `after` cursor in the Link header instead of a page number. A
// cursor seen before ends the walk, so a server that hands back the same
// cursor cannot loop the walk forever.
func collectCursorPages[T any](fetch func(after string) ([]T, *github.Response, error)) ([]T, error) {
	var all []T
	after := ""
	seen := map[string]struct{}{}
	for {
		items, resp, err := fetch(after)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if resp == nil || resp.After == "" {
			return all, nil
		}
		if _, ok := seen[resp.After]; ok {
			return all, nil
		}
		seen[resp.After] = struct{}{}
		after = resp.After
	}
}

// memoized runs fetch once per key for the whole scan, through the memoizer the
// github root resource holds. It is for responses that several resources read,
// such as an organization's default code security configurations.
func memoized(runtime *plugin.Runtime, key string, fetch func() (any, error)) (any, error) {
	obj, err := CreateResource(runtime, "github", map[string]*llx.RawData{})
	if err != nil {
		return nil, err
	}
	g := obj.(*mqlGithub)
	if g.memoize == nil {
		g.memoize = memoize.New(cacheExpirationTime, cacheCleanupTime)
	}
	res, _, err := g.memoize.Memoize(key, fetch)
	return res, err
}

// githubUserRef builds a github.user from an account embedded in another
// response. The user's own init fills in the rest on first use.
func githubUserRef(runtime *plugin.Runtime, user *github.User) (plugin.Resource, error) {
	if user == nil || user.Login == nil {
		return nil, nil
	}
	return NewResource(runtime, "github.user", map[string]*llx.RawData{
		"id":    llx.IntDataDefault(user.ID, 0),
		"login": llx.StringDataPtr(user.Login),
	})
}

// githubUserRefs builds a github.user for every account of a list.
func githubUserRefs(runtime *plugin.Runtime, users []*github.User) ([]any, error) {
	res := make([]any, 0, len(users))
	for _, u := range users {
		r, err := githubUserRef(runtime, u)
		if err != nil {
			return nil, err
		}
		if r != nil {
			res = append(res, r)
		}
	}
	return res, nil
}

// githubTeamRefs builds a github.team for every team embedded in another
// response of the organization.
func githubTeamRefs(runtime *plugin.Runtime, orgLogin string, teams []*github.Team) ([]any, error) {
	res := make([]any, 0, len(teams))
	org := llx.NilData
	if len(teams) > 0 {
		org = organizationResource(runtime, orgLogin)
	}
	for _, t := range teams {
		if t == nil || t.ID == nil {
			continue
		}
		r, err := newMqlGithubTeam(runtime, t, org, false)
		if err != nil {
			return nil, err
		}
		res = append(res, r)
	}
	return res, nil
}

// repositoryByID resolves a repository another response names only by its id.
// The field is null without an id and when the repository is not readable.
func repositoryByID(runtime *plugin.Runtime, id *int64, field *plugin.TValue[*mqlGithubRepository]) (*mqlGithubRepository, error) {
	if id == nil || *id == 0 {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	repo, err := memoized(runtime, "repo-id-"+strconv.FormatInt(*id, 10), func() (any, error) {
		conn := runtime.Connection.(*connection.GithubConnection)
		repo, _, err := conn.Client().Repositories.GetByID(conn.Context(), *id)
		return repo, err
	})
	if err != nil {
		if err := classifyReadErr(err, "repository", strconv.FormatInt(*id, 10)); err != nil {
			return nil, err
		}
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlGithubRepositoryFromGet(runtime, repo.(*github.Repository))
}
