// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"encoding/json"
	"errors"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	gitlab "gitlab.com/gitlab-org/api/client-go/v3"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/gitlab/connection"
	"go.mondoo.com/mql/types"
)

// gitlabUserScopeWarn logs once per session when fetching /users/:id is
// denied, so operators running with a non-admin token are alerted that the
// admin-scoped accessors (isAdmin, isAuditor, lastSignInAt, ...) are null
// rather than reflecting actual user state.
var gitlabUserScopeWarn sync.Once

// mqlGitlabUserInternal caches a fetched *gitlab.User so that multiple computed
// methods (externalIdentities, etc.) only trigger a single GetUser API call.
//
// cacheIdentities lets producers (e.g. group/project members()) seed identities
// from the *gitlab.User they already have, so externalIdentities() doesn't need
// to call GetUser at all - eliminating an N+1 across N members.
type mqlGitlabUserInternal struct {
	// fetched is atomic because the unlocked fast-path read below races the
	// locked writes otherwise: llx resolves fields in separate goroutines, so
	// the nineteen accessors that funnel through fetchUser can run
	// concurrently on the same resource.
	fetched         atomic.Bool
	user            *userRecord
	fetchErr        error
	cacheIdentities []*gitlab.UserIdentity
	lock            sync.Mutex
}

// initGitlabUser supports `gitlab.user(id: <int>)` lookups so typed back-references
// from sshKey/externalIdentity resolve to the typed user via NewResource.
//
// When called with just an id (or empty args), we lazily fetch the full user
// from the API. If callers already supplied populated args (e.g. from members())
// we leave them alone.
func initGitlabUser(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	// Only auto-fetch if just id was provided (avoids re-fetching when members()
	// or other producers already populated all fields). Other init functions in
	// this provider use the same > 2 threshold to account for an implicit __id arg.
	if len(args) > 2 {
		return args, nil, nil
	}
	idArg, ok := args["id"]
	if !ok || idArg == nil || idArg.Error != nil {
		return args, nil, nil
	}

	conn := runtime.Connection.(*connection.GitLabConnection)
	var raw json.RawMessage
	resp, err := getRawJSON(conn.Client(), "users/"+strconv.FormatInt(idArg.Value.(int64), 10), nil, &raw)
	if err != nil {
		// Non-admin tokens get 403/404 from /users/:id. Let the resource exist
		// with whatever id was passed in so typed back-refs (sshKey.user, etc.)
		// don't blow up the whole resource graph.
		if resp != nil && (resp.StatusCode == 403 || resp.StatusCode == 404) {
			return args, nil, nil
		}
		return nil, nil, err
	}

	mqlUser, user, err := newMqlGitlabUser(runtime, raw)
	if err != nil {
		return nil, nil, err
	}
	// Seed the Internal cache from the response we already have so the lazy
	// accessors (isAdmin, isAuditor, lastSignInAt, ...) reuse it instead of
	// issuing another GetUser per access.
	mqlUser.user = user
	mqlUser.fetched.Store(true)
	return args, mqlUser, nil
}

// userPosture is the pointer-typed view of the user attributes GitLab reports
// only to an administrator or to the user themselves, or only on a paid tier.
// The SDK types them as plain values, so for any other token they would read as
// "not an administrator" or "no second factor".
type userPosture struct {
	TwoFactorEnabled          *bool   `json:"two_factor_enabled"`
	IsAdmin                   *bool   `json:"is_admin"`
	IsAuditor                 *bool   `json:"is_auditor"`
	External                  *bool   `json:"external"`
	PrivateProfile            *bool   `json:"private_profile"`
	UsingLicenseSeat          *bool   `json:"using_license_seat"`
	CanCreateGroup            *bool   `json:"can_create_group"`
	CanCreateProject          *bool   `json:"can_create_project"`
	CanCreateOrganization     *bool   `json:"can_create_organization"`
	Note                      *string `json:"note"`
	ProjectsLimit             *int64  `json:"projects_limit"`
	SharedRunnersMinutesLimit *int64  `json:"shared_runners_minutes_limit"`
}

// userRecord is a user as /users/:id returns it, with the attributes that may
// be left out in posture.
type userRecord struct {
	*gitlab.User
	posture userPosture
}

func decodeUserRecord(raw json.RawMessage) (*userRecord, error) {
	record := &userRecord{User: &gitlab.User{}}
	if err := json.Unmarshal(raw, record.User); err != nil {
		return nil, err
	}
	if err := json.Unmarshal(raw, &record.posture); err != nil {
		return nil, err
	}
	return record, nil
}

// errAdministratorsNotReadable reports a token that may list users but not see
// who is an administrator.
var errAdministratorsNotReadable = errors.New("listing administrators requires an administrator token")

// listAdministrators returns the user records of every administrator.
//
// GitLab does not apply the admins filter for a token that is not an
// administrator's: it answers with every user and leaves is_admin out. Such an
// answer is a refusal, and it ends the walk on the first page.
func listAdministrators(client *gitlab.Client) ([]json.RawMessage, error) {
	return collectPages(func(page int64) ([]json.RawMessage, *gitlab.Response, error) {
		var raw []json.RawMessage
		resp, err := getRawJSON(client, "users", &gitlab.ListUsersOptions{
			ListOptions: gitlab.ListOptions{Page: page, PerPage: 100},
			Admins:      new(true),
		}, &raw)
		if err != nil {
			return nil, nil, err
		}
		admins := make([]json.RawMessage, 0, len(raw))
		for _, item := range raw {
			posture := userPosture{}
			if err := json.Unmarshal(item, &posture); err != nil {
				return nil, nil, err
			}
			if posture.IsAdmin == nil {
				return nil, nil, errAdministratorsNotReadable
			}
			if *posture.IsAdmin {
				admins = append(admins, item)
			}
		}
		return admins, resp, nil
	})
}

// administrators lists the instance administrators, or null when the token may
// not see who they are.
func (s *mqlGitlabSettings) administrators() ([]any, error) {
	conn := s.MqlRuntime.Connection.(*connection.GitLabConnection)

	raw, err := listAdministrators(conn.Client())
	if err != nil {
		if errors.Is(err, errAdministratorsNotReadable) {
			if plugin.StructuredErrors() {
				return nil, llx.Forbidden(err)
			}
		} else if err = tierGatedError(err); err != nil {
			return nil, err
		}
		s.Administrators.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	res := make([]any, 0, len(raw))
	for _, item := range raw {
		user, _, err := newMqlGitlabUser(s.MqlRuntime, item)
		if err != nil {
			return nil, err
		}
		// The record is not complete enough to seed the user cache: the listing
		// leaves out the sign-in IP addresses.
		user.IsAdmin = plugin.TValue[bool]{Data: true, State: plugin.StateIsSet}
		res = append(res, user)
	}
	return res, nil
}

// newMqlGitlabUser builds a gitlab.user from a user record as /users and
// /users/:id return it.
func newMqlGitlabUser(runtime *plugin.Runtime, raw json.RawMessage) (*mqlGitlabUser, *userRecord, error) {
	user, err := decodeUserRecord(raw)
	if err != nil {
		return nil, nil, err
	}

	res, err := CreateResource(runtime, "gitlab.user", map[string]*llx.RawData{
		"id":               llx.IntData(user.ID),
		"username":         llx.StringData(user.Username),
		"name":             llx.StringData(user.Name),
		"state":            llx.StringData(user.State),
		"email":            llx.StringData(user.Email),
		"webURL":           llx.StringData(user.WebURL),
		"avatarURL":        llx.StringData(user.AvatarURL),
		"createdAt":        llx.TimeDataPtr(user.CreatedAt),
		"jobTitle":         llx.StringData(user.JobTitle),
		"organization":     llx.StringData(user.Organization),
		"location":         llx.StringData(user.Location),
		"locked":           llx.BoolData(user.Locked),
		"bot":              llx.BoolData(user.Bot),
		"twoFactorEnabled": llx.BoolDataPtr(user.posture.TwoFactorEnabled),
	})
	if err != nil {
		return nil, nil, err
	}
	return res.(*mqlGitlabUser), user, nil
}

// fetchUser loads the full user record by ID (with double-checked locking).
// Used as a fallback when no creator seeded the user data. Returns (nil, nil)
// on 404, so the accessors report no data. A 403 is a refusal and comes
// back as llx.Forbidden when structured errors are on; without them it reads
// like a 404, and the first such case in a session emits a warning so the
// operator knows admin-scoped accessors (isAdmin, isAuditor, lastSignInAt,
// ...) are null rather than reflecting actual state. The
// refusal is cached like a record so every accessor shares one call.
func (u *mqlGitlabUser) fetchUser() (*userRecord, error) {
	if u.fetched.Load() {
		return u.user, u.fetchErr
	}
	u.lock.Lock()
	defer u.lock.Unlock()
	if u.fetched.Load() {
		return u.user, u.fetchErr
	}
	conn := u.MqlRuntime.Connection.(*connection.GitLabConnection)
	var raw json.RawMessage
	resp, err := getRawJSON(conn.Client(), "users/"+strconv.FormatInt(u.Id.Data, 10), nil, &raw)
	if err != nil {
		refused := isGitlabStatus(err, 403)
		if err = gatedError(err); err != nil {
			if refused {
				u.fetchErr = err
				u.fetched.Store(true)
			}
			return nil, err
		}
		if resp != nil {
			gitlabUserScopeWarn.Do(func() {
				log.Warn().Int("status", resp.StatusCode).
					Msg("gitlab token cannot read /users/:id; admin-scoped user fields (isAdmin, isAuditor, lastSignInAt, ...) are null")
			})
		}
		u.fetched.Store(true)
		return nil, nil
	}
	user, err := decodeUserRecord(raw)
	if err != nil {
		return nil, err
	}
	u.user = user
	u.fetched.Store(true)
	return u.user, nil
}

// The accessors below all defer to fetchUser, which is gated by the user's
// access scope.

// userAttribute reads an attribute GitLab may leave out. It is null when there
// is no record or the record does not contain it.
func userAttribute[T any](u *mqlGitlabUser, field *plugin.TValue[T], get func(*userPosture) *T) (T, error) {
	var zero T
	user, err := u.fetchUser()
	if err != nil {
		return zero, err
	}
	if user != nil {
		if v := get(&user.posture); v != nil {
			return *v, nil
		}
	}
	field.State = plugin.StateIsSet | plugin.StateIsNull
	return zero, nil
}

func (u *mqlGitlabUser) isAdmin() (bool, error) {
	return userAttribute(u, &u.IsAdmin, func(p *userPosture) *bool { return p.IsAdmin })
}

func (u *mqlGitlabUser) isAuditor() (bool, error) {
	return userAttribute(u, &u.IsAuditor, func(p *userPosture) *bool { return p.IsAuditor })
}

func (u *mqlGitlabUser) external() (bool, error) {
	return userAttribute(u, &u.External, func(p *userPosture) *bool { return p.External })
}

func (u *mqlGitlabUser) privateProfile() (bool, error) {
	return userAttribute(u, &u.PrivateProfile, func(p *userPosture) *bool { return p.PrivateProfile })
}

func (u *mqlGitlabUser) usingLicenseSeat() (bool, error) {
	return userAttribute(u, &u.UsingLicenseSeat, func(p *userPosture) *bool { return p.UsingLicenseSeat })
}

func (u *mqlGitlabUser) canCreateGroup() (bool, error) {
	return userAttribute(u, &u.CanCreateGroup, func(p *userPosture) *bool { return p.CanCreateGroup })
}

func (u *mqlGitlabUser) canCreateProject() (bool, error) {
	return userAttribute(u, &u.CanCreateProject, func(p *userPosture) *bool { return p.CanCreateProject })
}

func (u *mqlGitlabUser) lastSignInAt() (*time.Time, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil {
		return nil, err
	}
	return user.LastSignInAt, nil
}

func (u *mqlGitlabUser) currentSignInAt() (*time.Time, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil {
		return nil, err
	}
	return user.CurrentSignInAt, nil
}

func (u *mqlGitlabUser) lastActivityOn() (*time.Time, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil || user.LastActivityOn == nil {
		return nil, err
	}
	t := time.Time(*user.LastActivityOn)
	return &t, nil
}

func (u *mqlGitlabUser) confirmedAt() (*time.Time, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil {
		return nil, err
	}
	return user.ConfirmedAt, nil
}

func (u *mqlGitlabUser) note() (string, error) {
	return userAttribute(u, &u.Note, func(p *userPosture) *string { return p.Note })
}

// createdBy returns the account that created this user (admin-only), or null.
func (u *mqlGitlabUser) createdBy() (*mqlGitlabUser, error) {
	user, err := u.fetchUser()
	if err != nil {
		return nil, err
	}
	if user == nil || user.CreatedBy == nil || user.CreatedBy.ID <= 0 {
		u.CreatedBy.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(u.MqlRuntime, "gitlab.user", map[string]*llx.RawData{
		"id": llx.IntData(user.CreatedBy.ID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGitlabUser), nil
}

func (u *mqlGitlabUser) lastSignInIp() (string, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil || user.LastSignInIP == nil {
		return "", err
	}
	return user.LastSignInIP.String(), nil
}

func (u *mqlGitlabUser) currentSignInIp() (string, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil || user.CurrentSignInIP == nil {
		return "", err
	}
	return user.CurrentSignInIP.String(), nil
}

func (u *mqlGitlabUser) canCreateOrganization() (bool, error) {
	return userAttribute(u, &u.CanCreateOrganization, func(p *userPosture) *bool { return p.CanCreateOrganization })
}

func (u *mqlGitlabUser) publicEmail() (string, error) {
	user, err := u.fetchUser()
	if err != nil || user == nil {
		return "", err
	}
	return user.PublicEmail, nil
}

func (u *mqlGitlabUser) projectsLimit() (int64, error) {
	return userAttribute(u, &u.ProjectsLimit, func(p *userPosture) *int64 { return p.ProjectsLimit })
}

func (u *mqlGitlabUser) sharedRunnersMinutesLimit() (int64, error) {
	return userAttribute(u, &u.SharedRunnersMinutesLimit, func(p *userPosture) *int64 { return p.SharedRunnersMinutesLimit })
}

// commitEmail is null rather than empty when the token cannot read it: GitLab
// returns commit_email only to administrators and to the user themselves, and
// fills it with the primary address when no other is chosen.
func (u *mqlGitlabUser) commitEmail() (string, error) {
	user, err := u.fetchUser()
	if err != nil {
		return "", err
	}
	if user == nil || user.CommitEmail == "" {
		u.CommitEmail.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return user.CommitEmail, nil
}

// scimIdentities lists the group SCIM identities linked to the user. They are
// the same resources gitlab.group.scimIdentities returns, keyed the same way.
func (u *mqlGitlabUser) scimIdentities() ([]any, error) {
	user, err := u.fetchUser()
	if err != nil {
		return nil, err
	}
	if user == nil || user.SCIMIdentities == nil {
		u.ScimIdentities.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}

	out := make([]any, 0, len(user.SCIMIdentities))
	for _, identity := range user.SCIMIdentities {
		if identity == nil {
			continue
		}
		res, err := CreateResource(u.MqlRuntime, "gitlab.group.scimIdentity", map[string]*llx.RawData{
			"__id":        llx.StringData(groupScopedID("gitlab.group.scimIdentity", identity.GroupID, strconv.FormatInt(u.Id.Data, 10), identity.ExternUID)),
			"externalUid": llx.StringData(identity.ExternUID),
			"active":      llx.BoolData(identity.Active),
		})
		if err != nil {
			return nil, err
		}
		mqlIdentity := res.(*mqlGitlabGroupScimIdentity)
		mqlIdentity.groupID = identity.GroupID
		mqlIdentity.cacheUserID = u.Id.Data
		out = append(out, mqlIdentity)
	}
	return out, nil
}

// mqlGitlabUserExternalIdentityInternal carries the parent user ID so the
// `user()` accessor can resolve back to the typed gitlab.user resource.
type mqlGitlabUserExternalIdentityInternal struct {
	userID int64
}

// user returns the typed gitlab.user this external identity is linked to.
func (i *mqlGitlabUserExternalIdentity) user() (*mqlGitlabUser, error) {
	if i.userID == 0 {
		i.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	mqlUser, err := NewResource(i.MqlRuntime, "gitlab.user", map[string]*llx.RawData{
		"id": llx.IntData(i.userID),
	})
	if err != nil {
		return nil, err
	}
	return mqlUser.(*mqlGitlabUser), nil
}

// externalIdentities lists the SSO/external identities linked to this user.
//
// Uses cacheIdentities seeded by the creator (e.g. members()) to avoid an
// N+1 GetUser call per user. Falls back to fetchUser() only when a user was
// constructed via NewResource (lazy lookup), and that fall-back returns an
// empty list when fetchUser() finds no record.
func (u *mqlGitlabUser) externalIdentities() ([]any, error) {
	identities := u.cacheIdentities
	if identities == nil {
		user, err := u.fetchUser()
		if err != nil {
			return nil, err
		}
		if user != nil {
			identities = user.Identities
		}
	}

	var mqlIdentities []any
	for _, identity := range identities {
		if identity == nil {
			continue
		}
		identityInfo := map[string]*llx.RawData{
			// The owning user belongs in the key: provider+externUID alone
			// aliases whenever a provider reports an empty extern_uid, and the
			// userID assigned just below would then repoint the first user's
			// identity resource at this one.
			"__id":      llx.StringData(userScopedID("gitlab.user.externalIdentity", u.Id.Data, identity.Provider, identity.ExternUID)),
			"provider":  llx.StringData(identity.Provider),
			"externUID": llx.StringData(identity.ExternUID),
		}
		mqlIdentity, err := CreateResource(u.MqlRuntime, "gitlab.user.externalIdentity", identityInfo)
		if err != nil {
			return nil, err
		}
		mqlIdentity.(*mqlGitlabUserExternalIdentity).userID = u.Id.Data
		mqlIdentities = append(mqlIdentities, mqlIdentity)
	}

	return mqlIdentities, nil
}

// id function for gitlab.user.sshKey
func (k *mqlGitlabUserSshKey) id() (string, error) {
	return "gitlab.user.sshKey/" + strconv.FormatInt(k.Id.Data, 10), nil
}

// mqlGitlabUserSshKeyInternal carries the parent user ID for the typed user() accessor.
type mqlGitlabUserSshKeyInternal struct {
	userID int64
}

// daysOld returns the age of the SSH key in days. Returns -1 when createdAt
// isn't set so callers can distinguish "missing data" from "fresh key".
func (k *mqlGitlabUserSshKey) daysOld() (int64, error) {
	if !k.CreatedAt.IsSet() || k.CreatedAt.Data == nil || k.CreatedAt.Data.IsZero() {
		return -1, nil
	}
	return int64(time.Since(*k.CreatedAt.Data).Hours() / 24), nil
}

// user returns the typed gitlab.user that owns this SSH key.
func (k *mqlGitlabUserSshKey) user() (*mqlGitlabUser, error) {
	if k.userID == 0 {
		k.User.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	mqlUser, err := NewResource(k.MqlRuntime, "gitlab.user", map[string]*llx.RawData{
		"id": llx.IntData(k.userID),
	})
	if err != nil {
		return nil, err
	}
	return mqlUser.(*mqlGitlabUser), nil
}

// sshKeys lists SSH keys registered to this user. Requires admin or self-access.
// A 403 is a refusal (llx.Forbidden when structured errors are on), a 404 an
// empty list.
func (u *mqlGitlabUser) sshKeys() ([]any, error) {
	conn := u.MqlRuntime.Connection.(*connection.GitLabConnection)

	perPage := int64(50)
	page := int64(1)
	var allKeys []*gitlab.SSHKey

	for {
		keys, resp, err := conn.Client().Users.ListSSHKeysForUser(u.Id.Data, &gitlab.ListSSHKeysForUserOptions{
			Page:    page,
			PerPage: perPage,
		})
		if err != nil {
			if err = gatedError(err); err != nil {
				return nil, err
			}
			return []any{}, nil
		}

		allKeys = append(allKeys, keys...)

		if resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	var mqlKeys []any
	for _, key := range allKeys {
		keyInfo := map[string]*llx.RawData{
			"id":         llx.IntData(key.ID),
			"title":      llx.StringData(key.Title),
			"key":        llx.StringData(key.Key),
			"createdAt":  llx.TimeDataPtr(key.CreatedAt),
			"expiresAt":  llx.TimeDataPtr(key.ExpiresAt),
			"lastUsedAt": llx.TimeDataPtr(key.LastUsedAt),
			"usageType":  llx.StringData(key.UsageType),
		}
		keyInfo["algorithm"], keyInfo["bits"] = sshKeyArgs(key.Key)
		keyInfo["fingerprintSHA256"] = sshKeyFingerprint(key.Key)
		mqlKey, err := CreateResource(u.MqlRuntime, "gitlab.user.sshKey", keyInfo)
		if err != nil {
			return nil, err
		}
		mqlKey.(*mqlGitlabUserSshKey).userID = u.Id.Data
		mqlKeys = append(mqlKeys, mqlKey)
	}

	return mqlKeys, nil
}

func (t *mqlGitlabUserPersonalAccessToken) id() (string, error) {
	return "gitlab.user.personalAccessToken/" + strconv.FormatInt(t.Id.Data, 10), nil
}

// lastUsedIPsData maps the addresses a token was last used from. An instance
// that does not report them omits the attribute, which must not read as a
// token that was never used from any address.
func lastUsedIPsData(ips []string) *llx.RawData {
	if ips == nil {
		return llx.NilData
	}
	return llx.ArrayData(convert.SliceAnyToInterface(ips), types.String)
}

// personalAccessTokens lists the user's personal access tokens. Requires an
// admin token (to see other users' tokens) or self-access; a 404 returns an
// empty list, a 403 is a refusal.
func (u *mqlGitlabUser) personalAccessTokens() ([]any, error) {
	conn := u.MqlRuntime.Connection.(*connection.GitLabConnection)
	userID := u.Id.Data

	perPage := int64(50)
	page := int64(1)
	var all []*gitlab.PersonalAccessToken
	for {
		tokens, resp, err := conn.Client().PersonalAccessTokens.ListPersonalAccessTokens(&gitlab.ListPersonalAccessTokensOptions{
			Page: page, PerPage: perPage,
			UserID: &userID,
		})
		if err != nil {
			if err = gatedError(err); err != nil {
				return nil, err
			}
			return []any{}, nil
		}
		all = append(all, tokens...)
		if resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	out := make([]any, 0, len(all))
	for _, t := range all {
		var expiresAt *time.Time
		if t.ExpiresAt != nil {
			e := time.Time(*t.ExpiresAt)
			expiresAt = &e
		}
		granularScopes, err := granularScopesData(u.MqlRuntime, t.ID, t.GranularScopes)
		if err != nil {
			return nil, err
		}
		res, err := CreateResource(u.MqlRuntime, "gitlab.user.personalAccessToken", map[string]*llx.RawData{
			"granularScopes": granularScopes,
			"id":             llx.IntData(t.ID),
			"name":           llx.StringData(t.Name),
			"description":    llx.StringData(t.Description),
			"active":         llx.BoolData(t.Active),
			"revoked":        llx.BoolData(t.Revoked),
			"scopes":         llx.ArrayData(convert.SliceAnyToInterface(t.Scopes), types.String),
			"createdAt":      llx.TimeDataPtr(t.CreatedAt),
			"expiresAt":      llx.TimeDataPtr(expiresAt),
			"lastUsedAt":     llx.TimeDataPtr(t.LastUsedAt),
			"lastUsedIps":    lastUsedIPsData(t.LastUsedIPs),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

// impersonationTokens lists the tokens an administrator created to act as the
// user. Only administrators may list them. The token value is never modeled.
func (u *mqlGitlabUser) impersonationTokens() ([]any, error) {
	conn := u.MqlRuntime.Connection.(*connection.GitLabConnection)
	userID := u.Id.Data

	all, err := collectPages(func(page int64) ([]*gitlab.ImpersonationToken, *gitlab.Response, error) {
		return conn.Client().Users.GetAllImpersonationTokens(userID, &gitlab.GetAllImpersonationTokensOptions{
			ListOptions: gitlab.ListOptions{Page: page, PerPage: gitlabPerPage},
		})
	})
	if err != nil {
		if err = gatedError(err); err != nil {
			return nil, err
		}
		return []any{}, nil
	}

	out := make([]any, 0, len(all))
	for _, t := range all {
		if t == nil {
			continue
		}
		granularScopes, err := granularScopesData(u.MqlRuntime, t.ID, t.GranularScopes)
		if err != nil {
			return nil, err
		}
		// Token is intentionally omitted: GitLab can return the live secret here.
		res, err := CreateResource(u.MqlRuntime, "gitlab.user.impersonationToken", map[string]*llx.RawData{
			"__id":           llx.StringData(userScopedID("gitlab.user.impersonationToken", userID, strconv.FormatInt(t.ID, 10))),
			"id":             llx.IntData(t.ID),
			"name":           llx.StringData(t.Name),
			"description":    llx.StringData(t.Description),
			"active":         llx.BoolData(t.Active),
			"revoked":        llx.BoolData(t.Revoked),
			"scopes":         llx.ArrayData(convert.SliceAnyToInterface(t.Scopes), types.String),
			"granularScopes": granularScopes,
			"createdAt":      llx.TimeDataPtr(t.CreatedAt),
			"expiresAt":      llx.TimeDataPtr(isoTimePtr(t.ExpiresAt)),
			"lastUsedAt":     llx.TimeDataPtr(t.LastUsedAt),
			"lastUsedIps":    lastUsedIPsData(t.LastUsedIPs),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

func (e *mqlGitlabUserEmailAddress) id() (string, error) {
	return "gitlab.user.emailAddress/" + strconv.FormatInt(e.Id.Data, 10), nil
}

// emails lists the email addresses registered to the user. Requires an admin
// token (to see other users' emails) or self-access; a 404 returns an empty
// list, a 403 is a refusal.
func (u *mqlGitlabUser) emails() ([]any, error) {
	conn := u.MqlRuntime.Connection.(*connection.GitLabConnection)

	perPage := int64(50)
	page := int64(1)
	var all []*gitlab.Email
	for {
		emails, resp, err := conn.Client().Users.ListEmailsForUser(u.Id.Data, &gitlab.ListEmailsForUserOptions{
			Page: page, PerPage: perPage,
		})
		if err != nil {
			if err = gatedError(err); err != nil {
				return nil, err
			}
			return []any{}, nil
		}
		all = append(all, emails...)
		if resp.NextPage == 0 {
			break
		}
		page = resp.NextPage
	}

	out := make([]any, 0, len(all))
	for _, e := range all {
		res, err := CreateResource(u.MqlRuntime, "gitlab.user.emailAddress", map[string]*llx.RawData{
			"id":          llx.IntData(e.ID),
			"email":       llx.StringData(e.Email),
			"confirmedAt": llx.TimeDataPtr(e.ConfirmedAt),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}

//
// Fine-grained token scopes
//

// mqlGitlabGranularScopeInternal holds the project or group a scope is
// limited to, resolved lazily by the typed accessors.
type mqlGitlabGranularScopeInternal struct {
	cacheProjectID int64
	cacheGroupID   int64
}

func (g *mqlGitlabGranularScope) project() (*mqlGitlabProject, error) {
	if g.cacheProjectID <= 0 {
		g.Project.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gitlab.project", map[string]*llx.RawData{
		"id": llx.IntData(g.cacheProjectID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGitlabProject), nil
}

func (g *mqlGitlabGranularScope) group() (*mqlGitlabGroup, error) {
	if g.cacheGroupID <= 0 {
		g.Group.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	res, err := NewResource(g.MqlRuntime, "gitlab.group", map[string]*llx.RawData{
		"id": llx.IntData(g.cacheGroupID),
	})
	if err != nil {
		return nil, err
	}
	return res.(*mqlGitlabGroup), nil
}

// granularScopeID keys a scope on its token and position. Personal access
// token ids are unique across the instance, and a scope has no id of its own.
func granularScopeID(tokenID int64, index int) string {
	return "gitlab.granularScope/" + strconv.FormatInt(tokenID, 10) + "/" + strconv.Itoa(index)
}

// newGranularScopes builds the gitlab.granularScope resources of one token.
// It returns nil for a token without granular scopes, which GitLab reports by
// omitting the attribute.
func newGranularScopes(runtime *plugin.Runtime, tokenID int64, scopes []*gitlab.GranularScope) ([]any, error) {
	if scopes == nil {
		return nil, nil
	}
	out := make([]any, 0, len(scopes))
	for i, scope := range scopes {
		if scope == nil {
			continue
		}
		res, err := CreateResource(runtime, "gitlab.granularScope", map[string]*llx.RawData{
			"__id":        llx.StringData(granularScopeID(tokenID, i)),
			"access":      llx.StringData(string(scope.Access)),
			"permissions": llx.ArrayData(convert.SliceAnyToInterface(scope.Permissions), types.String),
		})
		if err != nil {
			return nil, err
		}
		mqlScope := res.(*mqlGitlabGranularScope)
		if scope.ProjectID != nil {
			mqlScope.cacheProjectID = *scope.ProjectID
		}
		if scope.GroupID != nil {
			mqlScope.cacheGroupID = *scope.GroupID
		}
		out = append(out, mqlScope)
	}
	return out, nil
}

// granularScopesData builds a token's granularScopes field, null when the
// token has none.
func granularScopesData(runtime *plugin.Runtime, tokenID int64, scopes []*gitlab.GranularScope) (*llx.RawData, error) {
	out, err := newGranularScopes(runtime, tokenID, scopes)
	if err != nil {
		return nil, err
	}
	if out == nil {
		return llx.NilData, nil
	}
	return llx.ArrayData(out, types.Resource("gitlab.granularScope")), nil
}
