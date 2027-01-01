// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/rs/zerolog/log"
	howett "howett.net/plist"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/types"
)

const (
	authorizationDbPath = "/var/db/auth.db"
	// authorizationDbMarker precedes each right's plist in the output of
	// authorizationDbListScript, followed by the right's name.
	authorizationDbMarker = "#mql-authorizationdb-right:"
	// cfAbsoluteTimeEpoch is the Unix time of 2001-01-01T00:00:00Z, the
	// reference date of the `created` and `modified` values.
	cfAbsoluteTimeEpoch = 978307200

	authorizationDbExitMissing    = 2
	authorizationDbExitUnreadable = 3
)

// authorizationDbListScript lists the names in the authorization database and
// reads each entry with `security authorizationdb read`, in one command so a
// remote scan pays one round trip. Only root can read the database file;
// `security authorizationdb read` works for any user, but it cannot list.
var authorizationDbListScript = fmt.Sprintf(`db=%s
[ -e "$db" ] || exit %d
[ -r "$db" ] || exit %d
names=$(/usr/bin/sqlite3 -readonly "$db" 'SELECT name FROM rules ORDER BY name') || exit 1
printf '%%s\n' "$names" | while IFS= read -r n; do
  [ -n "$n" ] || continue
  printf '%%s%%s\n' '%s' "$n"
  /usr/bin/security -q authorizationdb read "$n" 2>/dev/null || :
done`, authorizationDbPath, authorizationDbExitMissing, authorizationDbExitUnreadable, authorizationDbMarker)

// authorizationRight is one entry as `security authorizationdb read` prints
// it. Pointers keep a key the entry does not set apart from a zero value.
type authorizationRight struct {
	Class              *string  `plist:"class"`
	Rule               []string `plist:"rule"`
	KOfN               *int64   `plist:"k-of-n"`
	Mechanisms         []string `plist:"mechanisms"`
	Group              *string  `plist:"group"`
	Shared             *bool    `plist:"shared"`
	AuthenticateUser   *bool    `plist:"authenticate-user"`
	AllowRoot          *bool    `plist:"allow-root"`
	SessionOwner       *bool    `plist:"session-owner"`
	PasswordOnly       *bool    `plist:"password-only"`
	ExtractPassword    *bool    `plist:"extract-password"`
	RequireAppleSigned *bool    `plist:"require-apple-signed"`
	Entitled           *bool    `plist:"entitled"`
	EntitledGroup      *bool    `plist:"entitled-group"`
	VpnEntitledGroup   *bool    `plist:"vpn-entitled-group"`
	Timeout            *int64   `plist:"timeout"`
	Tries              *int64   `plist:"tries"`
	Comment            *string  `plist:"comment"`
	Version            *int64   `plist:"version"`
	Created            *float64 `plist:"created"`
	Modified           *float64 `plist:"modified"`
}

func parseAuthorizationRight(data []byte) (*authorizationRight, error) {
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, errors.New("empty authorization right")
	}
	var right authorizationRight
	if _, err := howett.Unmarshal(data, &right); err != nil {
		return nil, err
	}
	return &right, nil
}

// authorizationRightEntry is one entry of authorizationDbListScript's output.
type authorizationRightEntry struct {
	name  string
	right *authorizationRight
}

// parseAuthorizationDbList splits the output of authorizationDbListScript
// into entries. An entry whose plist does not parse, for example one removed
// between listing and reading it, is counted in skipped rather than failing
// the whole list.
func parseAuthorizationDbList(out string) (entries []authorizationRightEntry, skipped int) {
	var name string
	var body strings.Builder
	inEntry := false
	flush := func() {
		if !inEntry {
			return
		}
		right, err := parseAuthorizationRight([]byte(body.String()))
		if err != nil {
			skipped++
		} else {
			entries = append(entries, authorizationRightEntry{name: name, right: right})
		}
		body.Reset()
	}
	for line := range strings.SplitSeq(out, "\n") {
		if rest, ok := strings.CutPrefix(line, authorizationDbMarker); ok {
			flush()
			name = rest
			inEntry = true
			continue
		}
		if inEntry {
			body.WriteString(line)
			body.WriteByte('\n')
		}
	}
	flush()
	return entries, skipped
}

// cfAbsoluteTime converts seconds since 2001-01-01 UTC to a time.
func cfAbsoluteTime(v *float64) *time.Time {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) {
		return nil
	}
	sec, frac := math.Modf(*v)
	t := time.Unix(cfAbsoluteTimeEpoch+int64(sec), int64(frac*1e9)).UTC()
	return &t
}

func authorizationRightArgs(name string, r *authorizationRight) map[string]*llx.RawData {
	args := map[string]*llx.RawData{
		"__id":               llx.StringData(name),
		"name":               llx.StringData(name),
		"class":              llx.StringDataPtr(r.Class),
		"kOfN":               llx.IntDataPtr(r.KOfN),
		"group":              llx.StringDataPtr(r.Group),
		"shared":             llx.BoolDataPtr(r.Shared),
		"authenticateUser":   llx.BoolDataPtr(r.AuthenticateUser),
		"allowRoot":          llx.BoolDataPtr(r.AllowRoot),
		"sessionOwner":       llx.BoolDataPtr(r.SessionOwner),
		"passwordOnly":       llx.BoolDataPtr(r.PasswordOnly),
		"extractPassword":    llx.BoolDataPtr(r.ExtractPassword),
		"requireAppleSigned": llx.BoolDataPtr(r.RequireAppleSigned),
		"entitled":           llx.BoolDataPtr(r.Entitled),
		"entitledGroup":      llx.BoolDataPtr(r.EntitledGroup),
		"vpnEntitledGroup":   llx.BoolDataPtr(r.VpnEntitledGroup),
		"timeout":            llx.IntDataPtr(r.Timeout),
		"tries":              llx.IntDataPtr(r.Tries),
		"comment":            llx.StringDataPtr(r.Comment),
		"version":            llx.IntDataPtr(r.Version),
		"created":            llx.TimeDataPtr(cfAbsoluteTime(r.Created)),
		"modified":           llx.TimeDataPtr(cfAbsoluteTime(r.Modified)),
	}
	if r.Mechanisms == nil {
		args["mechanisms"] = llx.NilData
	} else {
		args["mechanisms"] = llx.ArrayData(convert.SliceAnyToInterface(r.Mechanisms), types.String)
	}
	return args
}

// =============================================================================
// macos.authorizationdb
// =============================================================================

func initMacosAuthorizationdb(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	conn := runtime.Connection.(shared.Connection)
	if !conn.Asset().Platform.IsFamily("darwin") {
		return nil, nil, errors.New("macos.authorizationdb is only available on macOS")
	}
	return args, nil, nil
}

func (a *mqlMacosAuthorizationdb) id() (string, error) {
	return "macos.authorizationdb", nil
}

func (a *mqlMacosAuthorizationdb) rights() ([]any, error) {
	res, err := NewResource(a.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("sh -c " + shared.ShellEscape(authorizationDbListScript)),
	})
	if err != nil {
		return nil, err
	}
	cmd := res.(*mqlCommand)
	run, err := commandResult(cmd)
	if err != nil {
		return nil, fmt.Errorf("cannot list the authorization database %s: %w", authorizationDbPath, err)
	}
	switch run.exitcode {
	case 0:
	case authorizationDbExitUnreadable:
		return nil, llx.Forbidden(fmt.Errorf("cannot read the authorization database %s, listing its rights requires root", authorizationDbPath))
	case authorizationDbExitMissing:
		return nil, llx.NotFound(fmt.Errorf("the authorization database %s does not exist", authorizationDbPath))
	default:
		return nil, fmt.Errorf("cannot list the authorization database %s (exit code %d): %s",
			authorizationDbPath, run.exitcode, strings.TrimSpace(run.stderr))
	}

	entries, skipped := parseAuthorizationDbList(run.stdout)
	if skipped > 0 {
		log.Debug().Int("skipped", skipped).Msg("macos.authorizationdb> skipped rights that could not be read")
	}
	out := make([]any, 0, len(entries))
	for _, e := range entries {
		r, err := newAuthorizationRight(a.MqlRuntime, e.name, e.right)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// =============================================================================
// macos.authorizationdb.right
// =============================================================================

type mqlMacosAuthorizationdbRightInternal struct {
	// cacheRuleNames holds the names of the rules this entry delegates to,
	// nil when the entry sets no `rule` key.
	cacheRuleNames []string
}

// newAuthorizationRight creates the resource for one parsed entry, or returns
// the one already created for that name.
func newAuthorizationRight(runtime *plugin.Runtime, name string, right *authorizationRight) (*mqlMacosAuthorizationdbRight, error) {
	res, err := CreateResource(runtime, "macos.authorizationdb.right", authorizationRightArgs(name, right))
	if err != nil {
		return nil, err
	}
	r := res.(*mqlMacosAuthorizationdbRight)
	if r.cacheRuleNames == nil && right.Rule != nil {
		r.cacheRuleNames = right.Rule
	}
	return r, nil
}

func initMacosAuthorizationdbRight(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	rawName, ok := args["name"]
	if !ok {
		return nil, nil, errors.New("macos.authorizationdb.right requires a name")
	}
	name, ok := rawName.Value.(string)
	if !ok || name == "" {
		return nil, nil, errors.New("macos.authorizationdb.right requires a name")
	}

	// A right already read, by the list or by another rule's reference, is
	// reused instead of read again.
	if cached, ok := runtime.Resources.Get("macos.authorizationdb.right\x00" + name); ok {
		return nil, cached, nil
	}

	conn := runtime.Connection.(shared.Connection)
	if !conn.Asset().Platform.IsFamily("darwin") {
		return nil, nil, errors.New("macos.authorizationdb.right is only available on macOS")
	}

	res, err := NewResource(runtime, "command", map[string]*llx.RawData{
		"command": llx.StringData("/usr/bin/security -q authorizationdb read " + shared.ShellEscape(name)),
	})
	if err != nil {
		return nil, nil, err
	}
	cmd := res.(*mqlCommand)
	run, err := commandResult(cmd)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot read authorization right %q: %w", name, err)
	}
	if run.exitcode != 0 {
		// authd answers a read of a name it does not hold with
		// errAuthorizationDenied (-60005), the only failure a read returns:
		// reading a right needs no privileges.
		return nil, nil, fmt.Errorf("macos.authorizationdb.right with name %q not found", name)
	}
	right, err := parseAuthorizationRight([]byte(run.stdout))
	if err != nil {
		return nil, nil, fmt.Errorf("cannot parse authorization right %q: %w", name, err)
	}
	r, err := newAuthorizationRight(runtime, name, right)
	if err != nil {
		return nil, nil, err
	}
	return nil, r, nil
}

func (r *mqlMacosAuthorizationdbRight) id() (string, error) {
	return r.Name.Data, nil
}

// rules resolves the names of the rules this entry delegates to.
func (r *mqlMacosAuthorizationdbRight) rules() ([]any, error) {
	names := r.cacheRuleNames
	if names == nil {
		r.Rules.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	out := make([]any, 0, len(names))
	for _, name := range names {
		res, err := NewResource(r.MqlRuntime, "macos.authorizationdb.right", map[string]*llx.RawData{
			"name": llx.StringData(name),
		})
		if err != nil {
			return nil, err
		}
		out = append(out, res)
	}
	return out, nil
}
