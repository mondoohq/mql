// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package eos

import (
	"bufio"
	"strings"
)

// LocalUser is one local account, assembled from every `username <name> ...`
// line the running-config carries for it.
type LocalUser struct {
	Name string
	// Privilege is the level as rendered, "" when the config names none.
	Privilege  string
	Role       string
	NoPassword bool
	// SecretFormat is the encoding selector of the secret (0, 5, 7, sha512).
	SecretFormat string
	Secret       string
	// SSHKey is the primary key (`ssh-key <key>`). A `ssh-key secondary`
	// line does not replace it.
	SSHKey string
	// SecondarySSHKeys are the keys from `ssh-key secondary <key>` lines, in
	// config order.
	SecondarySSHKeys []string
}

var secretFormats = map[string]bool{"0": true, "5": true, "7": true, "sha512": true}

// ParseUsers reads the local accounts from a running-config with banner
// bodies already stripped.
//
// Every line is attributed to the account it names, so an SSH key is never
// credited to the account whose line happens to come before it, and the
// keywords are read in any order: EOS renders `shell <path>` between the role
// and the password, which a fixed-order pattern reads as "no secret, no
// nopassword".
func ParseUsers(runningConfig string) []LocalUser {
	byName := map[string]*LocalUser{}
	var order []string

	scanner := bufio.NewScanner(strings.NewReader(runningConfig))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		// Only top-level lines: an indented `username` belongs to a sub-mode.
		if len(fields) < 2 || fields[0] != "username" || strings.HasPrefix(scanner.Text(), " ") {
			continue
		}
		name := fields[1]
		u, ok := byName[name]
		if !ok {
			u = &LocalUser{Name: name}
			byName[name] = u
			order = append(order, name)
		}
		parseUserLine(u, fields[2:])
	}

	res := make([]LocalUser, 0, len(order))
	for _, name := range order {
		res = append(res, *byName[name])
	}
	return res
}

func parseUserLine(u *LocalUser, tokens []string) {
	if len(tokens) == 0 {
		return
	}
	switch tokens[0] {
	case "ssh-key", "sshkey":
		// The key runs to the end of the line, so every remaining token is
		// part of it and nothing after it is parsed.
		rest := tokens[1:]
		if len(rest) > 0 && rest[0] == "secondary" {
			if len(rest) > 1 {
				u.SecondarySSHKeys = append(u.SecondarySSHKeys, strings.Join(rest[1:], " "))
			}
			return
		}
		if len(rest) > 0 {
			u.SSHKey = strings.Join(rest, " ")
		}
		return
	}

	for i := 0; i < len(tokens); i++ {
		switch tokens[i] {
		case "privilege", "role", "shell":
			if i+1 >= len(tokens) {
				return
			}
			switch tokens[i] {
			case "privilege":
				u.Privilege = tokens[i+1]
			case "role":
				u.Role = tokens[i+1]
			}
			i++
		case "nopassword":
			u.NoPassword = true
		case "secret":
			rest := tokens[i+1:]
			if len(rest) >= 2 && secretFormats[rest[0]] {
				u.SecretFormat = rest[0]
				u.Secret = rest[1]
			} else if len(rest) == 1 {
				u.Secret = rest[0]
			}
			// A bare `secret` with nothing after it leaves both fields unset:
			// EOS always renders a value, and there is no hash to report.
			// `secret` is the last keyword EOS renders on a username line.
			return
		}
	}
}

type showRoles struct {
	DefaultRole string              `json:"defaultRole"`
	Roles       map[string]UserRole `json:"roles"`
}

func (s *showRoles) GetCmd() string {
	return "show users roles"
}

type UserRole struct {
	Rules []struct {
		CmdPermission  string `json:"cmdPermission"`
		CmdRegex       string `json:"cmdRegex"`
		SequenceNumber int64  `json:"sequenceNumber"`
		Mode           string `json:"mode"`
	} `json:"rules"`
}

type EosRole struct {
	UserRole
	Name    string `json:"name"`
	Default bool   `json:"default"`
}

// show users roles
func (eos *Eos) Roles() ([]EosRole, error) {
	shRsp := &showRoles{}

	handle, err := eos.node.GetHandle("json")
	if err != nil {
		return nil, err
	}
	err = handle.AddCommand(shRsp)
	if err != nil {
		return nil, err
	}

	if err := handle.Call(); err != nil {
		return nil, err
	}

	handle.Close()

	res := []EosRole{}
	for k := range shRsp.Roles {
		res = append(res, EosRole{
			UserRole: shRsp.Roles[k],
			Default:  shRsp.DefaultRole == k,
			Name:     k,
		})
	}

	return res, nil
}
