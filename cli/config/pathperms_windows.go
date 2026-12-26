// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build windows

package config

import (
	"unsafe"

	"github.com/cockroachdb/errors"
	"golang.org/x/sys/windows"
)

const checksPathPermissions = true

// pathChangeableBy returns the SID and the name of an account that can change
// path and is neither a system account nor the current user. Both are empty if
// there is none.
func pathChangeableBy(path string) (string, string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", "", err
	}
	access, err := readPathAccess(path)
	if err != nil {
		return "", "", err
	}
	sid := access.changeableBy(user.User.Sid.String())
	return sid, accountName(sid), nil
}

// The types of conditional entries. They start like the ones without a
// condition, which follows the SID. The condition is not evaluated: an entry
// that may allow access counts as one that does.
const (
	accessAllowedCallbackACEType = 0x9
	accessDeniedCallbackACEType  = 0xA
)

func readPathAccess(path string) (pathAccess, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return pathAccess{}, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return pathAccess{}, err
	}
	access := pathAccess{owner: owner.String()}

	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) || (err == nil && dacl == nil) {
		access.unrestricted = true
		return access, nil
	}
	if err != nil {
		return pathAccess{}, err
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return pathAccess{}, err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE, accessAllowedCallbackACEType:
			access.allow = append(access.allow, accessEntry{
				sid:         (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String(),
				mask:        uint32(ace.Mask),
				inheritOnly: ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0,
			})
		case windows.ACCESS_DENIED_ACE_TYPE, accessDeniedCallbackACEType:
			// It can only take rights away.
		default:
			return pathAccess{}, errors.Newf("unsupported type %d of an access list entry", ace.Header.AceType)
		}
	}
	return access, nil
}

// accountName returns the name of an account, or the SID if it has none.
func accountName(sid string) string {
	if parsed, err := windows.StringToSid(sid); err == nil {
		if account, domain, _, err := parsed.LookupAccount(""); err == nil {
			if domain == "" {
				return account
			}
			return domain + `\` + account
		}
	}
	return sid
}
