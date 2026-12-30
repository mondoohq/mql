// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package sshd

import (
	"errors"
	"io/fs"
	"maps"
	"strconv"
	"strings"

	"github.com/rs/zerolog/log"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/resources"
	"go.mondoo.com/mql/utils/sortx"
)

type MatchBlock struct {
	Criteria string
	// Note: we set the value type to any, but it must be a string.
	// This is done due to type limitations in go and MQL's internal processing
	Params  map[string]any
	Context Context
}

type Context struct {
	Path    string
	Range   llx.Range
	curLine int
}

// setParam records a keyword's value with sshd's first-match-wins rule, or
// appends it for keywords sshd accumulates. Keywords are case-insensitive:
// known ones arrive canonicalized through SSH_Keywords, and an unknown one
// merges into an entry already stored under a different case.
func setParam(m map[string]any, key string, value string) {
	v, ok := m[key]
	if !ok {
		for k := range m {
			if strings.EqualFold(k, key) {
				key, v, ok = k, m[k], true
				break
			}
		}
	}
	if !ok {
		m[key] = value
	} else if isMultiParam[key] {
		m[key] = v.(string) + "," + value
	}
}

// rawParams are the keywords whose argument sshd takes as written, quotes
// included.
var rawParams = map[string]bool{
	"ForceCommand":    true,
	"Subsystem":       true,
	"VersionAddendum": true,
}

// listParams are the keywords that take several arguments separated by blanks,
// so a quoted argument with a blank in it (`AllowGroups "domain admins"`) has
// to keep its quotes to stay one argument.
var listParams = map[string]bool{
	"AcceptEnv":             true,
	"AllowGroups":           true,
	"AllowUsers":            true,
	"AuthenticationMethods": true,
	"AuthorizedKeysFile":    true,
	"DenyGroups":            true,
	"DenyUsers":             true,
	"IPQoS":                 true,
	"LogVerbose":            true,
	"PermitListen":          true,
	"PermitOpen":            true,
	"RekeyLimit":            true,
	"SetEnv":                true,
}

// argvEscaper escapes an argument for double quotes, the reverse of argvSplit.
var argvEscaper = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// paramValue returns the value sshd reads from a keyword's arguments, so
// `PermitRootLogin "no"` is `no`. Among several arguments, and for keywords
// that take a list, an argument with a blank in it keeps its quotes.
func paramValue(key, args string) string {
	if !strings.ContainsAny(args, `"'`) || rawParams[key] {
		return args
	}
	fields, ok := argvSplit(args)
	if !ok || len(fields) == 0 {
		return args
	}
	if len(fields) == 1 && !listParams[key] {
		value := fields[0]
		if _, ok := keysWithTimeValue[strings.ToLower(key)]; ok {
			if secs, ok := convtime(value); ok {
				value = strconv.Itoa(secs)
			}
		}
		return value
	}
	for i, f := range fields {
		if f == "" || strings.ContainsAny(f, " \t") {
			fields[i] = `"` + argvEscaper.Replace(f) + `"`
		}
	}
	return strings.Join(fields, " ")
}

type MatchBlocks []*MatchBlock

var isMultiParam = map[string]bool{
	"AllowGroups":   true,
	"AllowUsers":    true,
	"DenyGroups":    true,
	"DenyUsers":     true,
	"ListenAddress": true,
	"Port":          true,
	"AcceptEnv":     true,
	"HostKey":       true,
}

// Flatten returns the global configuration: the parameters set outside any
// Match block, which is what `sshd -T` reports without a connection spec.
// A value set only inside a Match block applies to the connections that
// block matches and must not appear here, or a policy such as
// `params["PermitRootLogin"] == "no"` passes on a server whose global
// setting still permits root logins. Match blocks are available on their own.
//
// "Match all" is the exception: it applies to every connection, and sshd -T
// reports its values. sshd reads the global section first and lets matching
// blocks replace its values, so they win over a global value wherever either
// is written, and replace the list of a keyword such as AllowUsers.
//
// The criteria of all Match blocks are joined under the informational
// "Match" key.
func (m MatchBlocks) Flatten() map[string]any {
	if len(m) == 0 {
		return nil
	}

	res := map[string]any{}
	matchAll := map[string]any{}
	matchConditions := []string{}
	for i := range m {
		cur := m[i]

		if cur.Criteria != "" {
			matchConditions = append(matchConditions, cur.Criteria)
			if isMatchAll(cur.Criteria) {
				for k, v := range cur.Params {
					setParam(matchAll, k, v.(string))
				}
			}
			continue
		}

		for k, v := range cur.Params {
			setParam(res, k, v.(string))
		}
	}

	for k, v := range matchAll {
		// an unknown keyword may be stored under a different case
		maps.DeleteFunc(res, func(global string, _ any) bool {
			return strings.EqualFold(global, k)
		})
		res[k] = v
	}

	// We are adding one flattened key for all match groups. This is
	// more to be informative and consistent, rather than useful.
	// The most useful way to access conditions is to cycle over all match blocks.
	if len(matchConditions) != 0 {
		res["Match"] = strings.Join(matchConditions, ",")
	}

	return res
}

// isMatchAll reports whether the criteria of a Match block are the single
// keyword "all", which sshd reads in any case and with or without quotes.
func isMatchAll(criteria string) bool {
	fields, ok := argvSplit(criteria)
	return ok && len(fields) == 1 && strings.EqualFold(fields[0], "all")
}

// mergeIncludedBlocks adds the blocks of a file included in curBlock. What
// applies to every connection there, its default block and its "Match all",
// applies only where curBlock does.
func mergeIncludedBlocks(matchConditions map[string]*MatchBlock, blocks MatchBlocks, curBlock string) {
	for _, block := range blocks {
		if block.Criteria == "" || (curBlock != "" && isMatchAll(block.Criteria)) {
			// Default block: merge into the current block
			existing := matchConditions[curBlock]
			if existing == nil {
				existing = &MatchBlock{
					Criteria: curBlock,
					Params:   map[string]any{},
					Context:  block.Context,
				}
				matchConditions[curBlock] = existing
			}
			if existing.Params == nil {
				existing.Params = map[string]any{}
			}
			for k, v := range block.Params {
				setParam(existing.Params, k, v.(string))
			}
			continue
		}

		// Match block: always add to global map
		existing, ok := matchConditions[block.Criteria]
		if !ok {
			// Create a new Match block
			existing = &MatchBlock{
				Criteria: block.Criteria,
				Params:   map[string]any{},
				Context:  block.Context,
			}
			matchConditions[block.Criteria] = existing
		}

		if existing.Params == nil {
			existing.Params = map[string]any{}
		}

		for k, v := range block.Params {
			setParam(existing.Params, k, v.(string))
		}
	}
}

type (
	fileContentFunc func(string) (content string, err error)
	globExpandFunc  func(string) (paths []string, err error)
)

// ParseBlocks parses a single SSH config file and returns the match blocks.
// The filePath should be the actual file path (not a glob pattern).
// For Include directives with glob patterns, use ParseBlocksWithGlob instead.
func ParseBlocks(filePath string, content string) (MatchBlocks, error) {
	curBlock := &MatchBlock{
		Criteria: "",
		Params:   map[string]any{},
		Context: Context{
			Path:    filePath,
			Range:   llx.NewRange(),
			curLine: 1,
		},
	}
	matchConditions := map[string]*MatchBlock{
		"": curBlock,
	}

	lines := strings.Split(content, "\n")
	for curLineIdx, textLine := range lines {
		l, err := ParseLine([]rune(textLine))
		if err != nil {
			return nil, &lineError{err: err}
		}

		key := l.key
		if key == "" {
			continue
		}

		// handle lower case entries and use proper ssh camel case
		if sshKey, ok := SSH_Keywords[strings.ToLower(key)]; ok {
			key = sshKey
		}

		if key == "Include" {
			// Include directives are handled by ParseBlocksWithGlob
			// This function only parses single files
			log.Warn().Str("file", filePath).Msg("Include directive found in single-file parser, use ParseBlocksWithGlob instead")
			continue
		}

		if key == "Match" {
			// wrap up context on the previous block
			curBlock.Context.Range = curBlock.Context.Range.AddLineRange(uint32(curBlock.Context.curLine), uint32(curLineIdx))
			curBlock.Context.curLine = curLineIdx

			// This key is stored in the condition of each block and can be accessed there.
			condition := l.args
			if b, ok := matchConditions[condition]; ok {
				curBlock = b
			} else {
				curBlock = &MatchBlock{
					Criteria: condition,
					Params:   map[string]any{},
					Context: Context{
						curLine: curLineIdx + 1,
						Path:    filePath,
						Range:   llx.NewRange(),
					},
				}
				matchConditions[condition] = curBlock
			}
			continue
		}

		setParam(curBlock.Params, key, paramValue(key, l.args))
	}

	keys := sortx.Keys(matchConditions)
	res := make([]*MatchBlock, len(keys))
	i := 0
	for _, key := range keys {
		res[i] = matchConditions[key]
		i++
	}

	curBlock.Context.Range = curBlock.Context.Range.AddLineRange(uint32(curBlock.Context.curLine), uint32(len(lines)))

	return res, nil
}

// isRefusal reports whether err is a classified refusal (forbidden). Such an
// error is never skipped like a missing or malformed include: sshd reads
// every included file, so leaving one out reports a configuration the server
// does not run, and a denylist check over it passes vacuously.
func isRefusal(err error) bool {
	return errors.Is(err, llx.ErrForbidden)
}

// lineError is a line of a configuration file that could not be parsed.
type lineError struct{ err error }

func (e *lineError) Error() string { return e.err.Error() }
func (e *lineError) Unwrap() error { return e.err }

// includeErrorStops reports whether a failed Include fails the whole
// configuration instead of being left out. sshd skips an Include that
// matches no file, so a missing file is left out, and so is a line the
// parser cannot read. Without structured errors a refused read is left out as
// in v13 (ADR 046 §9); with them it arrives classified as forbidden. Any
// other failure, such as a file transfer that broke, leaves the
// configuration sshd runs unknown: reporting the rest as complete made a
// check like sshd.config.ciphers.none(/cbc/) pass with the drop-in that
// sets the ciphers left out.
func includeErrorStops(err error) bool {
	if isRefusal(err) {
		return true
	}
	var notFound resources.NotFoundError
	var badLine *lineError
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.As(err, &notFound):
		return false
	case errors.Is(err, fs.ErrPermission):
		return false
	case errors.As(err, &badLine):
		return false
	}
	return true
}

// ParseBlocksWithGlob parses SSH config files, expanding glob patterns in Include directives.
// It expands globs and calls ParseBlocksWithGlobRecursive for each matched file individually,
func ParseBlocksWithGlob(rootPath string, fileContent fileContentFunc, globExpand globExpandFunc) (MatchBlocks, error) {
	// First, expand the root path if it's a glob
	paths, err := globExpand(rootPath)
	if err != nil {
		return nil, err
	}

	// If no paths matched, check if rootPath was a single file (not a glob) or return empty blocks
	if len(paths) == 0 {
		// Check if rootPath contains a glob pattern
		hasGlob := strings.Contains(rootPath, "*") || strings.Contains(rootPath, "?") || strings.Contains(rootPath, "[")
		if !hasGlob {
			_, err := fileContent(rootPath)
			if err != nil {
				return nil, err
			}
		}
		return MatchBlocks{}, nil
	}

	// Parse each file individually and collect all blocks
	// Each file maintains its own context (path, line numbers)
	var allBlocks MatchBlocks

	for i, path := range paths {
		content, err := fileContent(path)
		if err != nil {
			if includeErrorStops(err) || (i == 0 && (len(paths) == 1 || path == rootPath)) {
				return nil, err
			}
			log.Warn().Err(err).Str("path", path).Msg("unable to read file")
			continue
		}

		blocks, err := ParseBlocksWithGlobRecursive(path, content, fileContent, globExpand)
		if err != nil {
			if includeErrorStops(err) {
				return nil, err
			}
			log.Warn().Err(err).Str("path", path).Msg("unable to parse file")
			continue
		}

		allBlocks = append(allBlocks, blocks...)
	}

	return allBlocks, nil
}

// ParseBlocksWithGlobRecursive parses a single file and recursively handles Include directives.
// splitIncludeArgs splits an Include directive's arguments into paths.
//
// sshd_config permits a path to be quoted, which is how a path containing
// spaces is written, and some distributions quote unconditionally. Flatcar
// ships exactly one effective line:
//
//	Include "/etc/ssh/sshd_config.d/*.conf"
//
// Splitting on spaces alone left the quote characters inside the pattern, so
// the glob matched nothing, the miss was swallowed by a log.Warn, and the
// entire included configuration was dropped without any error reaching the
// caller. sshd.config.ciphers then returned an empty list, which makes a
// "no weak ciphers" denylist pass vacuously.
//
// Quote-aware splitting also fixes the case quoting exists for: a path that
// contains a space is now one argument rather than two broken ones.
//
// The split follows OpenSSH's argv_split rather than POSIX shell rules: a
// backslash only escapes a quote, another backslash, or an unquoted space, and
// is kept literally before anything else. That is what keeps a Windows path
// such as `Include C:\ProgramData\ssh\extra.conf` intact.
func splitIncludeArgs(args string) []string {
	if fields, ok := argvSplit(args); ok {
		return fields
	}

	// Unbalanced quoting is malformed sshd_config. Fall back to the plain
	// split rather than dropping the directive entirely.
	return strings.Split(args, " ")
}

func ParseBlocksWithGlobRecursive(filePath string, content string, fileContent fileContentFunc, globExpand globExpandFunc) (MatchBlocks, error) {
	curBlock := &MatchBlock{
		Criteria: "",
		Params:   map[string]any{},
		Context: Context{
			Path:    filePath,
			Range:   llx.NewRange(),
			curLine: 1,
		},
	}
	matchConditions := map[string]*MatchBlock{
		"": curBlock,
	}

	lines := strings.Split(content, "\n")
	for curLineIdx, textLine := range lines {
		l, err := ParseLine([]rune(textLine))
		if err != nil {
			return nil, &lineError{err: err}
		}

		key := l.key
		if key == "" {
			continue
		}

		// handle lower case entries and use proper ssh camel case
		if sshKey, ok := SSH_Keywords[strings.ToLower(key)]; ok {
			key = sshKey
		}

		if key == "Include" {
			includePaths := splitIncludeArgs(l.args)

			for _, includePath := range includePaths {
				// Expand glob pattern if present
				expandedPaths, err := globExpand(includePath)
				if err != nil {
					if includeErrorStops(err) {
						return nil, err
					}
					log.Warn().Err(err).Str("path", includePath).Msg("unable to expand Include directive")
					continue
				}

				// Parse each matched file individually
				for _, expandedPath := range expandedPaths {
					subContent, err := fileContent(expandedPath)
					if err != nil {
						if includeErrorStops(err) {
							return nil, err
						}
						log.Warn().Err(err).Str("path", expandedPath).Msg("unable to read included file")
						continue
					}

					subBlocks, err := ParseBlocksWithGlobRecursive(expandedPath, subContent, fileContent, globExpand)
					if err != nil {
						if includeErrorStops(err) {
							return nil, err
						}
						log.Warn().Err(err).Str("path", expandedPath).Msg("unable to parse included file")
						continue
					}
					mergeIncludedBlocks(matchConditions, subBlocks, curBlock.Criteria)
				}
			}
			continue
		}

		if key == "Match" {
			// wrap up context on the previous block
			curBlock.Context.Range = curBlock.Context.Range.AddLineRange(uint32(curBlock.Context.curLine), uint32(curLineIdx))
			curBlock.Context.curLine = curLineIdx

			// This key is the only that we don't add to any params. It is stored
			// in the condition of each block and can be accessed there.
			condition := l.args
			if b, ok := matchConditions[condition]; ok {
				curBlock = b
			} else {
				curBlock = &MatchBlock{
					Criteria: condition,
					Params:   map[string]any{},
					Context: Context{
						curLine: curLineIdx + 1,
						Path:    filePath,
						Range:   llx.NewRange(),
					},
				}
				matchConditions[condition] = curBlock
			}
			continue
		}

		setParam(curBlock.Params, key, paramValue(key, l.args))
	}

	keys := sortx.Keys(matchConditions)
	res := make([]*MatchBlock, len(keys))
	i := 0
	for _, key := range keys {
		res[i] = matchConditions[key]
		i++
	}

	curBlock.Context.Range = curBlock.Context.Range.AddLineRange(uint32(curBlock.Context.curLine), uint32(len(lines)))

	return res, nil
}

var SSH_Keywords = map[string]string{
	"acceptenv":                       "AcceptEnv",
	"addressfamily":                   "AddressFamily",
	"allowagentforwarding":            "AllowAgentForwarding",
	"allowgroups":                     "AllowGroups",
	"allowstreamlocalforwarding":      "AllowStreamLocalForwarding",
	"allowtcpforwarding":              "AllowTcpForwarding",
	"allowusers":                      "AllowUsers",
	"authenticationmethods":           "AuthenticationMethods",
	"authorizedkeyscommand":           "AuthorizedKeysCommand",
	"authorizedkeyscommanduser":       "AuthorizedKeysCommandUser",
	"authorizedkeysfile":              "AuthorizedKeysFile",
	"authorizedprincipalscommand":     "AuthorizedPrincipalsCommand",
	"authorizedprincipalscommanduser": "AuthorizedPrincipalsCommandUser",
	"authorizedprincipalsfile":        "AuthorizedPrincipalsFile",
	"banner":                          "Banner",
	"casignaturealgorithms":           "CASignatureAlgorithms",
	"challengeresponseauthentication": "ChallengeResponseAuthentication",
	"channeltimeout":                  "ChannelTimeout",
	"chrootdirectory":                 "ChrootDirectory",
	"ciphers":                         "Ciphers",
	"clientalivecountmax":             "ClientAliveCountMax",
	"clientaliveinterval":             "ClientAliveInterval",
	"compression":                     "Compression",
	"debianbanner":                    "DebianBanner",
	"denygroups":                      "DenyGroups",
	"denyusers":                       "DenyUsers",
	"disableforwarding":               "DisableForwarding",
	"exposeauthinfo":                  "ExposeAuthInfo",
	"fingerprinthash":                 "FingerprintHash",
	"forcecommand":                    "ForceCommand",
	"gssapiauthentication":            "GSSAPIAuthentication",
	"gssapicleanupcredentials":        "GSSAPICleanupCredentials",
	"gssapistrictacceptorcheck":       "GSSAPIStrictAcceptorCheck",
	"gatewayports":                    "GatewayPorts",
	"gssapikexalgorithms":             "GSSAPIKexAlgorithms",
	"gssapikeyexchange":               "GSSAPIKeyExchange",
	"gssapistorecredentialsonrekey":   "GSSAPIStoreCredentialsOnRekey",
	"hostbasedacceptedalgorithms":     "HostbasedAcceptedAlgorithms",
	"hostcertificate":                 "HostCertificate",
	"hostkey":                         "HostKey",
	"hostkeyagent":                    "HostKeyAgent",
	"hostkeyalgorithms":               "HostKeyAlgorithms",
	"hostbasedacceptedkeytypes":       "HostbasedAcceptedKeyTypes",
	"hostbasedauthentication":         "HostbasedAuthentication",
	"hostbasedusesnamefrompacketonly": "HostbasedUsesNameFromPacketOnly",
	"ipqos":                           "IPQoS",
	"ignorerhosts":                    "IgnoreRhosts",
	"ignoreuserknownhosts":            "IgnoreUserKnownHosts",
	"include":                         "Include",
	"kbdinteractiveauthentication":    "KbdInteractiveAuthentication",
	"kerberosauthentication":          "KerberosAuthentication",
	"kerberosgetafstoken":             "KerberosGetAFSToken",
	"kerberosorlocalpasswd":           "KerberosOrLocalPasswd",
	"kerberosticketcleanup":           "KerberosTicketCleanup",
	"kexalgorithms":                   "KexAlgorithms",
	"listenaddress":                   "ListenAddress",
	"loglevel":                        "LogLevel",
	"logingracetime":                  "LoginGraceTime",
	"logverbose":                      "LogVerbose",
	"macs":                            "MACs",
	"match":                           "Match",
	"maxauthtries":                    "MaxAuthTries",
	"maxsessions":                     "MaxSessions",
	"maxstartups":                     "MaxStartups",
	"modulifile":                      "ModuliFile",
	"pamservicename":                  "PAMServiceName",
	"passwordauthentication":          "PasswordAuthentication",
	"permitemptypasswords":            "PermitEmptyPasswords",
	"permitlisten":                    "PermitListen",
	"permitopen":                      "PermitOpen",
	"permitrootlogin":                 "PermitRootLogin",
	"permittty":                       "PermitTTY",
	"permittunnel":                    "PermitTunnel",
	"permituserenvironment":           "PermitUserEnvironment",
	"permituserrc":                    "PermitUserRC",
	"persourcemaxstartups":            "PerSourceMaxStartups",
	"persourcenetblocksize":           "PerSourceNetBlockSize",
	"persourcepenalties":              "PerSourcePenalties",
	"persourcepenaltyexemptlist":      "PerSourcePenaltyExemptList",
	"pidfile":                         "PidFile",
	"port":                            "Port",
	"printlastlog":                    "PrintLastLog",
	"printmotd":                       "PrintMotd",
	"pubkeyacceptedalgorithms":        "PubkeyAcceptedAlgorithms",
	"pubkeyacceptedkeytypes":          "PubkeyAcceptedKeyTypes",
	"pubkeyauthoptions":               "PubkeyAuthOptions",
	"pubkeyauthentication":            "PubkeyAuthentication",
	"rdomain":                         "RDomain",
	"refuseconnection":                "RefuseConnection",
	"rekeylimit":                      "RekeyLimit",
	"requiredrsasize":                 "RequiredRSASize",
	"revokedkeys":                     "RevokedKeys",
	"securitykeyprovider":             "SecurityKeyProvider",
	"setenv":                          "SetEnv",
	"sshdauthpath":                    "SshdAuthPath",
	"sshdsessionpath":                 "SshdSessionPath",
	"streamlocalbindmask":             "StreamLocalBindMask",
	"streamlocalbindunlink":           "StreamLocalBindUnlink",
	"strictmodes":                     "StrictModes",
	"subsystem":                       "Subsystem",
	"syslogfacility":                  "SyslogFacility",
	"tcpkeepalive":                    "TCPKeepAlive",
	"trustedusercakeys":               "TrustedUserCAKeys",
	"unusedconnectiontimeout":         "UnusedConnectionTimeout",
	"usedns":                          "UseDNS",
	"usepam":                          "UsePAM",
	"versionaddendum":                 "VersionAddendum",
	"x11displayoffset":                "X11DisplayOffset",
	"x11forwarding":                   "X11Forwarding",
	"x11uselocalhost":                 "X11UseLocalhost",
	"xauthlocation":                   "XAuthLocation",
}

// argvSplit is a port of argv_split from OpenSSH misc.c, which sshd uses to
// tokenize every configuration line. It reports false for an unterminated
// quote, which sshd rejects as an invalid format.
func argvSplit(s string) ([]string, bool) {
	var args []string
	r := []rune(s)
	for i := 0; i < len(r); i++ {
		if r[i] == ' ' || r[i] == '\t' {
			continue
		}
		var quote rune
		var arg strings.Builder
		for ; i < len(r); i++ {
			c := r[i]
			switch {
			case c == '\\':
				if i+1 < len(r) {
					next := r[i+1]
					if next == '\'' || next == '"' || next == '\\' || (quote == 0 && next == ' ') {
						i++
						c = next
					}
				}
				arg.WriteRune(c)
				continue
			case quote == 0 && (c == ' ' || c == '\t'):
				// unquoted whitespace ends the token
			case quote == 0 && (c == '"' || c == '\''):
				quote = c
				continue
			case quote != 0 && c == quote:
				quote = 0
				continue
			default:
				arg.WriteRune(c)
				continue
			}
			break
		}
		if quote != 0 {
			return nil, false
		}
		args = append(args, arg.String())
	}
	return args, true
}
