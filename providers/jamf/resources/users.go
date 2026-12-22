// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/jamf/connection"
)

const privilegeReadUsers = "Read User"

// userRecord is a user in the Jamf Pro API, whose list carries the contact
// details the Classic API list leaves out.
type userRecord struct {
	ID             jamfID `json:"id"`
	Realname       string `json:"realname"`
	Email          string `json:"email"`
	Position       string `json:"position"`
	ManagedAppleID string `json:"managedAppleId"`
}

// userDetail is the part of a Classic API user record that no list carries.
type userDetail struct {
	LdapServer struct {
		ID   int64  `xml:"id"`
		Name string `xml:"name"`
	} `xml:"ldap_server"`
	Sites []siteRecord `xml:"sites>site"`
}

// mqlJamfInternal holds the user records shared by every jamf.user. A failed
// fetch is kept too, so a refusal is not requested again for every user.
type mqlJamfInternal struct {
	userRecordsOnce sync.Once
	userRecords     map[string]userRecord
	userRecordsErr  error
}

type mqlJamfUserInternal struct {
	detailOnce sync.Once
	detail     userDetail
	detailErr  error
}

func (r *mqlJamf) users() ([]any, error) {
	conn := r.MqlRuntime.Connection.(*connection.JamfConnection)
	client := conn.Client

	users, err := client.GetUsers()
	if err != nil {
		return nil, err
	}

	var res []any
	for _, u := range users.Users {
		item, err := CreateResource(r.MqlRuntime, "jamf.user", map[string]*llx.RawData{
			"id":   llx.IntData(u.ID),
			"name": llx.StringData(u.Name),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, item)
	}
	return res, nil
}

func (u *mqlJamfUser) id() (string, error) {
	return "jamf.user/" + strconv.FormatInt(u.Id.Data, 10), nil
}

// record returns the user's entry in the Jamf Pro API user list, which is
// fetched once for all users. ok is false when the list does not have the
// user.
func (u *mqlJamfUser) record() (rec userRecord, ok bool, err error) {
	root, err := jamfRoot(u.MqlRuntime)
	if err != nil {
		return userRecord{}, false, err
	}
	root.userRecordsOnce.Do(func() {
		records, err := listPages(apiGet(root.MqlRuntime), "/api/v1/users", privilegeReadUsers,
			func(r userRecord) string { return string(r.ID) })
		if err != nil {
			root.userRecordsErr = err
			return
		}
		root.userRecords = make(map[string]userRecord, len(records))
		for _, r := range records {
			root.userRecords[string(r.ID)] = r
		}
	})
	if root.userRecordsErr != nil {
		return userRecord{}, false, root.userRecordsErr
	}
	rec, ok = root.userRecords[strconv.FormatInt(u.Id.Data, 10)]
	return rec, ok, nil
}

// recordField reads one value from the user's record, marking the field null
// when the user has none.
func (u *mqlJamfUser) recordField(field *plugin.TValue[string], value func(userRecord) string) (string, error) {
	r, ok, err := u.record()
	if err != nil {
		return "", err
	}
	if !ok {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return "", nil
	}
	return value(r), nil
}

func (u *mqlJamfUser) fullName() (string, error) {
	return u.recordField(&u.FullName, func(r userRecord) string { return r.Realname })
}

func (u *mqlJamfUser) email() (string, error) {
	return u.recordField(&u.Email, func(r userRecord) string { return r.Email })
}

func (u *mqlJamfUser) position() (string, error) {
	return u.recordField(&u.Position, func(r userRecord) string { return r.Position })
}

func (u *mqlJamfUser) managedAppleId() (string, error) {
	return u.recordField(&u.ManagedAppleId, func(r userRecord) string { return r.ManagedAppleID })
}

// fetchDetail reads the Classic API record once for the fields that need it.
func (u *mqlJamfUser) fetchDetail() (*userDetail, error) {
	u.detailOnce.Do(func() {
		err := apiGet(u.MqlRuntime)("/JSSResource/users/id/"+strconv.FormatInt(u.Id.Data, 10), &u.detail)
		u.detailErr = classifyError(err, privilegeReadUsers)
	})
	return &u.detail, u.detailErr
}

func (u *mqlJamfUser) ldapServer() (*mqlJamfLdapServer, error) {
	detail, err := u.fetchDetail()
	if err != nil {
		return nil, err
	}
	if detail.LdapServer.ID <= 0 {
		u.LdapServer.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return newMqlJamfLdapServer(u.MqlRuntime, detail.LdapServer.ID, detail.LdapServer.Name)
}

func (u *mqlJamfUser) sites() ([]any, error) {
	detail, err := u.fetchDetail()
	if err != nil {
		return nil, err
	}
	return newMqlJamfSites(u.MqlRuntime, detail.Sites)
}
