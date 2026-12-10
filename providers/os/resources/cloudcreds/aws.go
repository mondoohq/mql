// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// awsProfile is what is kept of one section of an AWS shared file.
type awsProfile struct {
	name        string
	keyID       string
	secret      bool
	roleArn     string
	account     string
	ssoStartURL string
	ssoSession  string
}

// AWSSharedFile is one parsed `~/.aws/credentials` or `~/.aws/config`.
type AWSSharedFile struct {
	profiles    []*awsProfile
	byName      map[string]*awsProfile
	ssoSessions map[string]string // sso-session name to its sso_start_url
}

// awsSectionName returns the text between the first `[` and the last `]` of
// a trimmed line, as the AWS CLI's parser takes a section header: anything
// after the closing bracket is ignored.
func awsSectionName(line string) (string, bool) {
	if !strings.HasPrefix(line, "[") {
		return "", false
	}
	end := strings.LastIndexByte(line, ']')
	if end < 2 {
		return "", false
	}
	return line[1:end], true
}

// awsConfigProfileName returns the profile a section of the config file names. A
// `[profile name]` section and `[default]` are profiles, and the name may
// be quoted. A section without the prefix is kept under its own name: the
// AWS CLI ignores it and other SDKs read it.
func awsConfigProfileName(section string) string {
	name := section
	if rest, ok := strings.CutPrefix(section, "profile"); ok && rest != "" && (rest[0] == ' ' || rest[0] == '\t') {
		name = strings.TrimSpace(rest)
	}
	if len(name) >= 2 && (name[0] == '"' || name[0] == '\'') && name[len(name)-1] == name[0] {
		name = name[1 : len(name)-1]
	}
	return name
}

// ParseAWSSharedFile scans an AWS shared credentials file, or the config
// file when config is set, with the line rules of the AWS CLI's parser:
//   - a line whose first character is `#` or `;` after trimming is a comment;
//   - a section header is `[name]`, at any indentation, with anything after
//     the closing bracket ignored;
//   - a key is separated from its value by the first `=` or `:`, and key
//     names are not case sensitive;
//   - a line indented deeper than the key before it continues that key's
//     value. Keys that are all indented alike are keys.
//
// In the config file, sections are `[profile name]` and `[default]`, with
// `[sso-session name]` for SSO sessions and `[services name]` skipped. In
// the credentials file the section name is the profile name as written.
// For aws_secret_access_key and web_identity_token_file only whether there
// is a value is evaluated. aws_session_token, credential_process and every
// other key are ignored.
func ParseAWSSharedFile(data []byte, config bool) (*AWSSharedFile, error) {
	f := &AWSSharedFile{byName: map[string]*awsProfile{}, ssoSessions: map[string]string{}}

	var cur *awsProfile
	curSession := ""
	inSection := false
	curKey := ""
	indent := 0

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		raw := sc.Text()
		if lineNo == 1 {
			raw = strings.TrimPrefix(raw, "\xef\xbb\xbf")
		}
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		lineIndent := len(raw) - len(strings.TrimLeft(raw, " \t\r\n\v\f"))
		if inSection && curKey != "" && lineIndent > indent {
			// continuation of the value of curKey, such as `s3 =` sub-keys
			if cur != nil && (curKey == "aws_secret_access_key" || curKey == "web_identity_token_file") {
				cur.secret = true
			}
			continue
		}
		indent = lineIndent

		if section, ok := awsSectionName(line); ok {
			inSection = true
			cur, curSession, curKey = nil, "", ""
			section = strings.TrimSpace(section)
			if config {
				if rest, ok := strings.CutPrefix(section, "sso-session "); ok {
					curSession = strings.TrimSpace(rest)
					continue
				}
				if strings.HasPrefix(section, "services ") {
					// endpoint configuration, no credential
					continue
				}
				section = awsConfigProfileName(section)
			}
			if section == "" {
				return nil, fmt.Errorf("%s: empty section name at line %d", KindAWSShared, lineNo)
			}
			cur = f.byName[section]
			if cur == nil {
				cur = &awsProfile{name: section}
				f.byName[section] = cur
				f.profiles = append(f.profiles, cur)
			}
			continue
		}

		if !inSection {
			return nil, fmt.Errorf("%s: key outside a section at line %d", KindAWSShared, lineNo)
		}
		i := strings.IndexAny(line, "=:")
		if i <= 0 {
			return nil, fmt.Errorf("%s: line %d is neither a section nor a key", KindAWSShared, lineNo)
		}
		curKey = strings.ToLower(strings.TrimSpace(line[:i]))
		value := strings.TrimSpace(line[i+1:])

		if curSession != "" {
			if curKey == "sso_start_url" {
				f.ssoSessions[curSession] = endpoint(value)
			}
			continue
		}
		if cur == nil {
			continue
		}
		switch curKey {
		case "aws_secret_access_key", "web_identity_token_file":
			// presence only: the value is compared, never kept
			cur.secret = cur.secret || value != ""
		case "aws_access_key_id":
			cur.keyID = awsKeyID(value)
		case "role_arn":
			cur.roleArn = roleArn(value)
		case "sso_account_id":
			cur.account = awsAccount(value)
		case "sso_start_url":
			cur.ssoStartURL = endpoint(value)
		case "sso_session":
			cur.ssoSession = value
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: line %d cannot be read: too long", KindAWSShared, lineNo+1)
	}
	return f, nil
}

// ParseAWSShared merges the profiles of the credentials and the config file
// by profile name, credentials first. Either file may be nil. An entry's
// File is the file that holds its aws_access_key_id, else the config file
// when the profile is in it, else the credentials file.
func ParseAWSShared(credentialsPath string, credentials *AWSSharedFile, configPath string, config *AWSSharedFile) []Entry {
	if credentials == nil {
		credentials = &AWSSharedFile{byName: map[string]*awsProfile{}}
	}
	if config == nil {
		config = &AWSSharedFile{byName: map[string]*awsProfile{}}
	}

	names := []string{}
	seen := map[string]bool{}
	for _, list := range [][]*awsProfile{credentials.profiles, config.profiles} {
		for _, p := range list {
			if !seen[p.name] {
				seen[p.name] = true
				names = append(names, p.name)
			}
		}
	}

	res := make([]Entry, 0, len(names))
	for i, name := range names {
		cred := credentials.byName[name]
		conf := config.byName[name]
		if cred == nil {
			cred = &awsProfile{}
		}
		if conf == nil {
			conf = &awsProfile{}
		}

		e := Entry{Kind: KindAWSShared, Name: identifier(name)}
		e.Key = entryKey("profile/", e.Name, i)
		switch {
		case cred.keyID != "":
			e.KeyID, e.File = cred.keyID, credentialsPath
		case conf.keyID != "":
			e.KeyID, e.File = conf.keyID, configPath
		case config.byName[name] != nil:
			e.File = configPath
		default:
			e.File = credentialsPath
		}
		// the credentials file takes precedence, as in the AWS CLI
		e.RoleArn = firstNonEmpty(cred.roleArn, conf.roleArn)
		e.Account = firstNonEmpty(cred.account, conf.account)
		e.Server = firstNonEmpty(cred.ssoStartURL, conf.ssoStartURL)
		if e.Server == "" {
			if session := firstNonEmpty(cred.ssoSession, conf.ssoSession); session != "" {
				e.Server = config.ssoSessions[session]
			}
		}
		e.HasSecret = cred.secret || conf.secret
		res = append(res, e)
	}
	return res
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// awsSSOCache declares only the keys of an SSO cache file that are read.
type awsSSOCache struct {
	StartURL              string  `json:"startUrl"`
	ExpiresAt             string  `json:"expiresAt"`
	RegistrationExpiresAt string  `json:"registrationExpiresAt"`
	AccessToken           present `json:"accessToken"`
	RefreshToken          present `json:"refreshToken"`
}

// ParseAWSSSOCache reads one `~/.aws/sso/cache/*.json` file. It returns nil
// for a file without startUrl, which is a client registration.
//
// ExpiresAt is the end of what makes the entry usable. With a refresh token
// the access token is renewed without the user until the client
// registration ends, so that is the expiry, and there is none when the file
// does not state it. Without a refresh token it is the access token's
// expiry.
func ParseAWSSSOCache(data []byte) (*Entry, error) {
	var c awsSSOCache
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, jsonError(KindAWSSSOCache, err)
	}
	if c.StartURL == "" {
		return nil, nil
	}
	e := &Entry{
		Kind:      KindAWSSSOCache,
		Server:    endpoint(c.StartURL),
		HasSecret: bool(c.AccessToken) || bool(c.RefreshToken),
	}
	expiry, field := c.ExpiresAt, "expiresAt"
	if c.RefreshToken {
		expiry, field = c.RegistrationExpiresAt, "registrationExpiresAt"
	}
	if expiry != "" {
		t, err := parseAWSTime(expiry)
		if err != nil {
			return nil, fmt.Errorf("%s: %s is not a timestamp", KindAWSSSOCache, field)
		}
		e.ExpiresAt = &t
	}
	return e, nil
}

// parseAWSTime parses the expiry formats the AWS CLI and SDKs write:
// RFC 3339, and the older `2006-01-02T15:04:05UTC`.
func parseAWSTime(s string) (time.Time, error) {
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), nil
	}
	return time.Parse("2006-01-02T15:04:05UTC", s)
}
