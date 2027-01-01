// copyright: 2019, Dominik Richter and Christoph Hartmann
// author: Dominik Richter
// author: Christoph Hartmann

package resources

import (
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	stdpath "path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers-sdk/v1/util/convert"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/parsers"
	"go.mondoo.com/mql/providers/os/resources/systemd"
	"go.mondoo.com/mql/types"
	"go.mondoo.com/mql/utils/multierr"
)

type mqlAuditdConfigInternal struct {
	lock sync.Mutex
}

func initAuditdConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in auditd.config initialization, it must be a string")
		}

		f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(path),
		})
		if err != nil {
			return nil, nil, err
		}
		args["file"] = llx.ResourceData(f, "file")

		delete(args, "path")
	}

	return args, nil, nil
}

const defaultAuditdConfig = "/etc/audit/auditd.conf"

func (s *mqlAuditdConfig) id() (string, error) {
	file := s.GetFile()
	if file.Error != nil {
		return "", file.Error
	}

	return file.Data.Path.Data, nil
}

func (s *mqlAuditdConfig) file() (*mqlFile, error) {
	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(defaultAuditdConfig),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (s *mqlAuditdConfig) parse(file *mqlFile) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	if file == nil {
		return errors.New("no base auditd config file to read")
	}

	content, err := fileRequiredContent(file)
	if err != nil {
		return err
	}

	ini := parsers.ParseIni(content, "=")

	res := make(map[string]any, len(ini.Fields))
	s.Params.Data = res
	s.Params.State = plugin.StateIsSet

	if len(ini.Fields) == 0 {
		return nil
	}

	root := ini.Fields[""]
	if root == nil {
		s.Params.Error = errors.New("failed to parse auditd config")
		return s.Params.Error
	}

	fields, ok := root.(map[string]any)
	if !ok {
		s.Params.Error = errors.New("failed to parse auditd config (invalid data retrieved)")
		return s.Params.Error
	}

	normalized, err := normalizeAuditdConfigFields(fields)
	maps.Copy(res, normalized)
	s.Params.Error = err
	return err
}

// normalizeAuditdConfigFields lowercases the keys of the parsed auditd config,
// downcases the values of boolean/enum keywords, and reports any field whose
// value is not a string.
func normalizeAuditdConfigFields(fields map[string]any) (map[string]any, error) {
	res := make(map[string]any, len(fields))
	var errs multierr.Errors
	for k, v := range fields {
		key := strings.ToLower(k)
		s, ok := v.(string)
		if !ok {
			errs.Add(fmt.Errorf("can't parse field '%s', value is %+v", k, v))
			continue
		}
		if slices.Contains(auditdDowncaseKeywords, key) {
			res[key] = strings.ToLower(s)
		} else {
			res[key] = s
		}
	}
	return res, errs.Deduplicate()
}

func (s *mqlAuditdConfig) params(file *mqlFile) (map[string]any, error) {
	return nil, s.parse(file)
}

// The defaults below are auditd's own, from clear_config() in
// src/auditd-config.c (unchanged from audit 2.8 through 4.x). They apply when
// a key is absent and differ from the values in the auditd.conf that
// distributions ship.

func (s *mqlAuditdConfig) maxLogFile(params map[string]any) (int64, error) {
	return auditdConfigInt(params, "max_log_file", 0)
}

func (s *mqlAuditdConfig) numLogs(params map[string]any) (int64, error) {
	return auditdConfigInt(params, "num_logs", 0)
}

func (s *mqlAuditdConfig) maxLogFileAction(params map[string]any) (string, error) {
	return auditdConfigString(params, "max_log_file_action", "ignore"), nil
}

func (s *mqlAuditdConfig) spaceLeftAction(params map[string]any) (string, error) {
	return auditdConfigString(params, "space_left_action", "ignore"), nil
}

func (s *mqlAuditdConfig) adminSpaceLeftAction(params map[string]any) (string, error) {
	return auditdConfigString(params, "admin_space_left_action", "ignore"), nil
}

func (s *mqlAuditdConfig) diskFullAction(params map[string]any) (string, error) {
	return auditdConfigString(params, "disk_full_action", "ignore"), nil
}

func (s *mqlAuditdConfig) diskErrorAction(params map[string]any) (string, error) {
	return auditdConfigString(params, "disk_error_action", "syslog"), nil
}

func (s *mqlAuditdConfig) actionMailAcct(params map[string]any) (string, error) {
	return auditdConfigString(params, "action_mail_acct", "root"), nil
}

func auditdConfigString(params map[string]any, key string, def string) string {
	v, _ := params[key].(string)
	if v == "" {
		return def
	}
	return v
}

func auditdConfigInt(params map[string]any, key string, def int64) (int64, error) {
	v, _ := params[key].(string)
	if v == "" {
		return def, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("auditd config %s is not a number: %q", key, v)
	}
	return n, nil
}

var auditdDowncaseKeywords = []string{
	"local_events",
	"write_logs",
	"log_format",
	"flush",
	"max_log_file_action",
	"verify_email",
	"space_left_action",
	"admin_space_left_action",
	"disk_full_action",
	"disk_error_action",
	"use_libwrap",
	"enable_krb5",
	"overflow_action",
}

type mqlAuditdRulesInternal struct {
	lock      sync.Mutex
	loaded    bool
	loadError error
}

// auditdRuleSet is the result of reading a list of audit rules, from the rules
// files on disk or from the rules the kernel has loaded.
type auditdRuleSet struct {
	runtime  *plugin.Runtime
	controls []any
	files    []any
	syscalls []any
	watches  []any
	// task-list rules in the order the kernel evaluates them, with -A rules
	// first
	taskRules []any
	// rules added so far in load order, so a later -d or -W can remove them
	loadedRules      []auditdLoadedRule
	lastRuleIdentity string
}

func newAuditdRuleSet(runtime *plugin.Runtime) *auditdRuleSet {
	return &auditdRuleSet{
		runtime:  runtime,
		controls: []any{},
		files:    []any{},
		syscalls: []any{},
		watches:  []any{},
	}
}

// auditdLoadedRule is one added rule line and the resources it produced.
type auditdLoadedRule struct {
	identity  string
	resources []plugin.Resource
}

const (
	defaultAuditdRulesDir  = "/etc/audit/rules.d"
	defaultAuditdRulesFile = "/etc/audit/audit.rules"
)

func (s *mqlAuditdRules) id() (string, error) {
	return s.Path.Data, nil
}

// path resolves the ruleset the way the audit service loads it. Where that
// service runs augenrules, it builds audit.rules from rules.d, and leaves an
// existing audit.rules alone when rules.d has no *.rules files. Where it does
// not, the rules in rules.d are never loaded.
func (s *mqlAuditdRules) path() (string, error) {
	if conn, ok := s.MqlRuntime.Connection.(shared.Connection); ok {
		afs := &afero.Afero{Fs: conn.FileSystem()}
		file, err := auditdServiceRulesFile(afs, systemdDropInDirs(s.MqlRuntime, afs))
		if err != nil {
			return "", err
		}
		if file != "" {
			return file, nil
		}
	}

	files, err := auditdRuleFiles(s.MqlRuntime, defaultAuditdRulesDir)
	if err != nil {
		return "", err
	}
	if len(files) > 0 {
		return defaultAuditdRulesDir, nil
	}

	files, err = auditdRuleFiles(s.MqlRuntime, defaultAuditdRulesFile)
	if err != nil {
		return "", err
	}
	if len(files) > 0 {
		return defaultAuditdRulesFile, nil
	}

	return defaultAuditdRulesDir, nil
}

// auditdServiceRulesFile returns the rules file the audit service passes to
// auditctl itself, or "" when it runs augenrules or nothing tells. Debian 8 and
// Ubuntu 16.04 ship an auditd.service with the augenrules line commented out,
// and later units describe how to switch to that. RHEL 6 has an init script.
func auditdServiceRulesFile(afs *afero.Afero, dirs systemd.DropInDirs) (string, error) {
	name, aliases, unit, err := systemdServiceUnit(afs, "auditd.service")
	if err != nil {
		return "", err
	}
	if name == "" {
		return auditdInitRulesFile(afs)
	}
	contents := []string{unit}
	for _, p := range systemd.FindDropIns(afs, name, dirs, aliases...) {
		data, err := afs.ReadFile(p)
		if err != nil {
			return "", err
		}
		contents = append(contents, string(data))
	}
	return auditdUnitRulesFile(contents...), nil
}

// auditdUnitRulesFile returns the file that a unit, with its drop-ins, loads
// with `auditctl -R`, or "" when the unit runs augenrules or neither of them.
func auditdUnitRulesFile(contents ...string) string {
	commands := map[string][]string{}
	for _, content := range contents {
		for line := range strings.SplitSeq(content, "\n") {
			key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if !ok || !slices.Contains([]string{"ExecStartPre", "ExecStart", "ExecStartPost"}, key) {
				continue
			}
			if value == "" {
				// an empty assignment drops the commands set before it
				commands[key] = nil
				continue
			}
			commands[key] = append(commands[key], value)
		}
	}

	file := ""
	for _, key := range []string{"ExecStartPre", "ExecStart", "ExecStartPost"} {
		for _, command := range commands[key] {
			argv := strings.Fields(strings.TrimLeft(command, "-@:+!"))
			if len(argv) == 0 {
				continue
			}
			switch stdpath.Base(argv[0]) {
			case "augenrules":
				return ""
			case "auditctl":
				if i := slices.Index(argv, "-R"); i >= 0 && i+1 < len(argv) {
					file = argv[i+1]
				}
			}
		}
	}
	return file
}

// auditdInitRulesFile is auditdServiceRulesFile for a host that starts auditd
// from an init script. The script always loads audit.rules; USE_AUGENRULES in
// its settings file decides whether augenrules rebuilds that file first. The
// Red Hat script does so only when the variable is set to something other than
// "no", the Debian one unless it is "no".
func auditdInitRulesFile(afs *afero.Afero) (string, error) {
	script, err := afs.ReadFile("/etc/init.d/auditd")
	if errors.Is(err, fs.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !strings.Contains(string(script), "augenrules") {
		return defaultAuditdRulesFile, nil
	}

	for _, p := range []string{"/etc/sysconfig/auditd", "/etc/default/auditd"} {
		data, err := afs.ReadFile(p)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		value := systemd.ParseEnvFile(string(data))["USE_AUGENRULES"]
		if strings.EqualFold(value, "no") || (value == "" && p == "/etc/sysconfig/auditd") {
			return defaultAuditdRulesFile, nil
		}
		return "", nil
	}
	return "", nil
}

// auditdRuleFiles returns the rule files at path. For a directory these are
// the top-level *.rules files in natural sort order, which is what augenrules
// reads. A missing path has no rule files.
func auditdRuleFiles(runtime *plugin.Runtime, path string) ([]*mqlFile, error) {
	raw, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	f := raw.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		return nil, exists.Error
	}
	if !exists.Data {
		return nil, nil
	}

	perm := f.GetPermissions()
	if perm.Error != nil {
		return nil, perm.Error
	}
	if !perm.Data.IsDirectory.Data {
		return []*mqlFile{f}, nil
	}

	conn := runtime.Connection.(shared.Connection)
	entries, err := afero.ReadDir(conn.FileSystem(), path)
	if err != nil {
		return nil, err
	}

	names := []string{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || strings.HasPrefix(name, ".") || !strings.HasSuffix(name, ".rules") {
			continue
		}
		names = append(names, name)
	}
	slices.SortFunc(names, naturalCompare)

	res := make([]*mqlFile, 0, len(names))
	for _, name := range names {
		raw, err := CreateResource(runtime, "file", map[string]*llx.RawData{
			"path": llx.StringData(stdpath.Join(path, name)),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, raw.(*mqlFile))
	}
	return res, nil
}

// naturalCompare orders file names the way `sort -V` does for them: runs of
// digits compare by value, so 9-a.rules sorts before 10-b.rules.
func naturalCompare(a, b string) int {
	x, y := a, b
	for x != "" && y != "" {
		xDigit, yDigit := isASCIIDigit(x[0]), isASCIIDigit(y[0])
		if xDigit != yDigit {
			return strings.Compare(x, y)
		}

		xRun, xRest := splitDigitRun(x, xDigit)
		yRun, yRest := splitDigitRun(y, yDigit)
		var c int
		if xDigit {
			xNum, yNum := strings.TrimLeft(xRun, "0"), strings.TrimLeft(yRun, "0")
			c = cmp.Compare(len(xNum), len(yNum))
			if c == 0 {
				c = strings.Compare(xNum, yNum)
			}
		} else {
			c = strings.Compare(xRun, yRun)
		}
		if c != 0 {
			return c
		}
		x, y = xRest, yRest
	}
	if c := cmp.Compare(len(x), len(y)); c != 0 {
		return c
	}
	return strings.Compare(a, b)
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func splitDigitRun(s string, digits bool) (string, string) {
	i := 0
	for i < len(s) && isASCIIDigit(s[i]) == digits {
		i++
	}
	return s[:i], s[i:]
}

func (s *mqlAuditdRules) setEmptyRules() {
	s.Controls = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	s.Files = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	s.Syscalls = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	s.Watches = plugin.TValue[[]any]{Data: []any{}, State: plugin.StateIsSet}
	s.Immutable = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
	s.DisablesSyscallAuditing = plugin.TValue[bool]{Data: false, State: plugin.StateIsSet}
}

func (s *mqlAuditdRules) setLoadError(err error) {
	s.Controls = plugin.TValue[[]any]{State: plugin.StateIsSet, Error: err}
	s.Files = plugin.TValue[[]any]{State: plugin.StateIsSet, Error: err}
	s.Syscalls = plugin.TValue[[]any]{State: plugin.StateIsSet, Error: err}
	s.Watches = plugin.TValue[[]any]{State: plugin.StateIsSet, Error: err}
	s.Exists = plugin.TValue[bool]{State: plugin.StateIsSet, Error: err}
	s.Immutable = plugin.TValue[bool]{State: plugin.StateIsSet, Error: err}
	s.DisablesSyscallAuditing = plugin.TValue[bool]{State: plugin.StateIsSet, Error: err}
}

func (s *mqlAuditdRules) load(path string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.loaded {
		return s.loadError
	}

	if path == "" {
		return errors.New("the path must be non-empty to parse auditd rules")
	}

	files, err := auditdRuleFiles(s.MqlRuntime, path)
	if err != nil {
		s.setLoadError(err)
		return err
	}

	s.Exists = plugin.TValue[bool]{Data: len(files) > 0, State: plugin.StateIsSet}
	if len(files) == 0 {
		s.setEmptyRules()
		s.loaded = true
		return nil
	}

	// augenrules cats the rules files with nothing in between, so a file
	// whose last line has no newline runs into the next file's first line
	var content strings.Builder
	for _, file := range files {
		c := file.GetContent()
		if c.Error != nil {
			s.setLoadError(c.Error)
			return c.Error
		}
		content.WriteString(c.Data)
	}
	var errors multierr.Errors
	s.parse(content.String(), &errors)

	singleFile := len(files) == 1 && files[0].Path.Data == path
	s.Immutable = plugin.TValue[bool]{Data: auditdImmutable(s.Controls.Data, singleFile), State: plugin.StateIsSet}

	// Set state after all parsing is complete. Setting state inside parse()
	// creates a race: concurrent GetOrCompute callers see IsSet()==true while
	// data is still being appended, returning partially populated slices.
	s.Syscalls.State = plugin.StateIsSet
	s.Files.State = plugin.StateIsSet
	s.Controls.State = plugin.StateIsSet
	s.Watches.State = plugin.StateIsSet
	s.DisablesSyscallAuditing.State = plugin.StateIsSet

	s.loadError = errors.Deduplicate()
	s.loaded = true
	return s.loadError
}

// auditdImmutable reports whether the -e controls lock the configuration.
// augenrules keeps only the last -e of a rules directory. A single rules file
// is applied in order, and the kernel rejects every change after -e 2.
func auditdImmutable(controls []any, singleFile bool) bool {
	immutable := false
	for _, raw := range controls {
		c := raw.(*mqlAuditdRuleControl)
		if c.Flag.Data != "-e" {
			continue
		}
		if singleFile {
			if c.Value.Data == "2" {
				return true
			}
			continue
		}
		immutable = c.Value.Data == "2"
	}
	return immutable
}

func isAuditdSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n' || b == '\v' || b == '\f'
}

func parseKeyVal(line string) (string, string, int) {
	i := 0
	skipToken := func() {
		for i < len(line) && !isAuditdSpace(line[i]) {
			i++
		}
	}
	skipSpace := func() {
		for i < len(line) && isAuditdSpace(line[i]) {
			i++
		}
	}

	// invalid prefix
	if line[0] != '-' {
		skipToken()
		skipSpace()
		return "", "", i
	}

	if len(line) < 2 {
		return "", "", len(line)
	}
	if line[1] == '-' {
		i = 2
	} else {
		i = 1
	}

	skipToken()
	if i == len(line) {
		return line, "", i
	}
	keyend := i

	skipSpace()
	valstart := i
	skipToken()
	valend := i
	skipSpace()

	return line[:keyend], line[valstart:valend], i
}

// parse reads the rules in content into the rule lists, without marking them
// set.
func (s *mqlAuditdRules) parse(content string, errors *multierr.Errors) {
	rules := newAuditdRuleSet(s.MqlRuntime)
	rules.parse(content, errors)
	s.Controls.Data = rules.controls
	s.Files.Data = rules.files
	s.Syscalls.Data = rules.syscalls
	s.Watches.Data = rules.watches
	s.DisablesSyscallAuditing.Data = rules.disablesSyscallAuditing()
}

// Make sure this regex matches the most complete form first (ie >=) before
// matching the shorter forms (ie =)
var reOperator = regexp.MustCompile(`(!=|<=|>=|=|>|<)`)

func (s *auditdRuleSet) parse(content string, errors *multierr.Errors) {
	lines := strings.SplitSeq(content, "\n")
	for rawline := range lines {
		line := strings.TrimSpace(rawline)
		if line == "" || line[0] == '#' {
			continue
		}

		resourceName := "auditd.rule.control"
		deleteRule := false
		prepend := false
		args := map[string]*llx.RawData{}
		rawFields := []string{}
		rawComparisons := []string{}
		syscalls := []any{}
		other := [][2]string{}

		positional := false
	tokens:
		for line != "" {
			k, v, idx := parseKeyVal(line)
			line = line[idx:]

			switch k {
			case "":
				// auditctl rejects a line with an argument that follows no
				// option ("parameter passed without an option given"), as when
				// augenrules runs two rules files' lines together
				positional = true
				break tokens
			case "-a", "-A", "-d":
				// -A prepends the rule instead of appending it, and -d deletes
				// the matching rule added earlier
				resourceName = "auditd.rule.syscall"
				deleteRule = k == "-d"
				prepend = k == "-A"
				action, list := splitAuditdRuleAction(v)
				args["action"] = llx.StringData(action)
				args["list"] = llx.StringData(list)

			case "-F":
				rawFields = append(rawFields, v)
				// auditctl treats -F key= exactly like -k
				if key, ok := strings.CutPrefix(v, "key="); ok {
					args["keyname"] = llx.StringData(key)
				}

			case "-C":
				rawComparisons = append(rawComparisons, v)

			case "-w", "-W":
				// -W removes the matching watch added earlier
				resourceName = "auditd.rule.file"
				deleteRule = k == "-W"
				args["path"] = llx.StringData(v)

			case "-k":
				args["keyname"] = llx.StringData(v)
				// -k is shorthand for -F key=; normalize into fields so queries
				// don't need to check both representations.
				rawFields = append(rawFields, "key="+v)

			case "-p":
				args["permissions"] = llx.StringData(v)

			case "-S":
				// -S accepts a comma-separated list of syscalls (and may be
				// repeated); store each syscall individually so policies can
				// match them as a flat list.
				for sc := range strings.SplitSeq(v, ",") {
					if sc != "" {
						syscalls = append(syscalls, sc)
					}
				}

			default:
				other = append(other, [2]string{k, v})
			}
		}
		if positional {
			continue
		}

		if resourceName != "auditd.rule.control" {
			identity := auditdRuleIdentity(resourceName == "auditd.rule.file",
				auditdArgString(args, "action"), auditdArgString(args, "list"),
				syscalls, rawFields, rawComparisons,
				auditdArgString(args, "path"), auditdArgString(args, "permissions"))
			if deleteRule {
				s.deleteRule(identity)
				continue
			}
			s.lastRuleIdentity = identity
		}

		switch resourceName {
		case "auditd.rule.file":
			if _, ok := args["keyname"]; !ok {
				args["keyname"] = llx.StringData("")
			}

			r, err := CreateResource(s.runtime, resourceName, args)
			if err != nil {
				errors.Add(err)
				continue
			}
			s.files = append(s.files, r)

			// a watch without -p fires on every access type, as in auditctl
			perm := "rwxa"
			if p, ok := args["permissions"]; ok {
				perm, _ = p.Value.(string)
			}
			path, _ := args["path"].Value.(string)
			keyname, _ := args["keyname"].Value.(string)
			w := s.addWatch("watch", path, perm, "", keyname, errors)
			s.recordRule(r, w)

		case "auditd.rule.syscall":
			args["syscalls"] = llx.ArrayData(syscalls, types.String)

			fields := make([]any, len(rawFields))
			for i, raw := range rawFields {
				op := reOperator.FindString(raw)
				if op == "" {
					fields[i] = map[string]any{"key": raw}
					continue
				}
				// it must exist according to the preceding statement
				idx := strings.Index(raw, op)
				fields[i] = map[string]any{
					"key":   raw[0:idx],
					"op":    raw[idx : idx+len(op)],
					"value": raw[idx+len(op):],
				}
			}
			args["fields"] = llx.ArrayData(fields, types.Dict)

			comparisons := make([]any, len(rawComparisons))
			for i, raw := range rawComparisons {
				op := reOperator.FindString(raw)
				if op == "" {
					comparisons[i] = map[string]any{"field1": raw}
					continue
				}
				idx := strings.Index(raw, op)
				comparisons[i] = map[string]any{
					"field1": raw[0:idx],
					"op":     raw[idx : idx+len(op)],
					"field2": raw[idx+len(op):],
				}
			}
			args["comparisons"] = llx.ArrayData(comparisons, types.Dict)

			// Derive convenience accessors from the parsed -F fields so policies
			// can match the common arch/auid filters directly instead of
			// re-implementing the key/op/value lookups in MQL.
			var arch string
			var auidMin *int64
			excludesUnsetAuid := false
			var watchType, watchPath, watchPerm string
			for _, raw := range fields {
				f, ok := raw.(map[string]any)
				if !ok {
					continue
				}
				key, _ := f["key"].(string)
				op, _ := f["op"].(string)
				val, _ := f["value"].(string)
				switch key {
				case "arch":
					if op == "=" {
						arch = auditdArchName(val)
					}
				case "path", "dir":
					if op == "=" {
						watchType, watchPath = key, val
					}
				case "perm":
					if op == "=" {
						watchPerm = val
					}
				case "auid":
					switch op {
					case ">=", ">":
						// auidMin is the effective lower bound, so `auid>999`
						// (equivalent to `auid>=1000`) and `auid>=1000` both
						// report 1000.
						if n, err := strconv.ParseInt(val, 10, 64); err == nil {
							if op == ">" {
								n++
							}
							auidMin = &n
						}
					case "!=":
						// auid is unset for processes without a login UID;
						// the kernel reports it as the raw sentinels below.
						if val == "unset" || val == "4294967295" || val == "-1" {
							excludesUnsetAuid = true
						}
					}
				}
			}
			args["arch"] = llx.StringData(arch)
			args["auidMin"] = llx.IntDataPtr(auidMin)
			args["excludesUnsetAuid"] = llx.BoolData(excludesUnsetAuid)

			if _, ok := args["keyname"]; !ok {
				args["keyname"] = llx.StringData("")
			}

			r, err := CreateResource(s.runtime, resourceName, args)
			if err != nil {
				errors.Add(err)
				continue
			}
			s.syscalls = append(s.syscalls, r)

			action, _ := args["action"].Value.(string)
			list, _ := args["list"].Value.(string)
			if list == "task" {
				if prepend {
					s.taskRules = append([]any{r}, s.taskRules...)
				} else {
					s.taskRules = append(s.taskRules, r)
				}
			}

			// `-a always,exit -F path=X -F perm=P` is the syscall form of
			// `-w X -p P`. Without -F perm= and without -S the rule audits
			// every syscall on the path, which covers all four permissions.
			if watchPerm == "" && auditdAllSyscalls(syscalls) {
				watchPerm = "rwxa"
			}
			var w plugin.Resource
			if action == "always" && list == "exit" && watchPath != "" && watchPerm != "" {
				keyname, _ := args["keyname"].Value.(string)
				w = s.addWatch(watchType, watchPath, watchPerm, arch, keyname, errors)
			}
			s.recordRule(r, w)

		default:
			for io := range other {
				r, err := CreateResource(s.runtime, resourceName, map[string]*llx.RawData{
					"flag":  llx.StringData(other[io][0]),
					"value": llx.StringData(other[io][1]),
				})
				if err != nil {
					errors.Add(err)
					continue
				}
				s.controls = append(s.controls, r)
			}
		}
	}
}

// auditdMachineWordSize maps the machine names auditctl accepts for
// `-F arch=` to the b32 or b64 alias of the same word size.
var auditdMachineWordSize = map[string]string{
	"i386": "b32", "i486": "b32", "i586": "b32", "i686": "b32",
	"ppc": "b32", "s390": "b32",
	"arm": "b32", "armeb": "b32", "armv5tejl": "b32", "armv5tel": "b32", "armv6l": "b32", "armv7l": "b32",
	"riscv32": "b32",
	"x86_64":  "b64", "ia64": "b64", "ppc64": "b64", "ppc64le": "b64", "s390x": "b64", "aarch64": "b64",
	"riscv64": "b64",
}

// auditdArchName names an `-F arch=` value the way auditctl's b32 and b64
// aliases do. A machine name such as `x86_64` or `i686` reads by its word
// size. An auditctl without the syscall table of an architecture lists a rule
// for it by number, such as `arch=0x40000028` for 32-bit ARM, where the 64-bit
// flag tells b64 from b32. Other values are returned unchanged.
func auditdArchName(v string) string {
	lower := strings.ToLower(v)
	if alias, ok := auditdMachineWordSize[lower]; ok {
		return alias
	}
	hex, ok := strings.CutPrefix(lower, "0x")
	if !ok {
		return v
	}
	n, err := strconv.ParseUint(hex, 16, 32)
	if err != nil {
		return v
	}
	const auditArch64Bit = 0x80000000
	if n&auditArch64Bit != 0 {
		return "b64"
	}
	return "b32"
}

var auditdRuleActions = []string{"always", "never"}

// splitAuditdRuleAction splits the argument of -a into its action and list.
// auditctl accepts both `always,exit` and `exit,always`. A malformed argument
// without a comma yields an empty list.
func splitAuditdRuleAction(v string) (string, string) {
	first, second, _ := strings.Cut(v, ",")
	if !slices.Contains(auditdRuleActions, first) && slices.Contains(auditdRuleActions, second) {
		return second, first
	}
	return first, second
}

// auditdAllSyscalls reports whether a rule's -S list matches every syscall:
// no -S at all, or -S all.
func auditdAllSyscalls(syscalls []any) bool {
	for _, sc := range syscalls {
		if name, _ := sc.(string); name != "all" {
			return false
		}
	}
	return true
}

// disablesSyscallAuditing reports whether the task list turns syscall
// auditing off for every process. The kernel gives a new task the action of
// the first task rule whose filters match it, so the first rule without a
// filter decides for every process no earlier rule matched. A filtered always
// rule before it enables auditing for the processes it matches.
func (s *auditdRuleSet) disablesSyscallAuditing() bool {
	for _, raw := range s.taskRules {
		r, ok := raw.(*mqlAuditdRuleSyscall)
		if !ok {
			continue
		}
		if !auditdRuleUnfiltered(r) {
			if r.Action.Data == "always" {
				return false
			}
			continue
		}
		return r.Action.Data == "never"
	}
	return false
}

// auditdRuleUnfiltered reports whether a rule matches every event: no field
// filter other than its key, and no field comparison.
func auditdRuleUnfiltered(r *mqlAuditdRuleSyscall) bool {
	if len(r.Comparisons.Data) > 0 {
		return false
	}
	for _, raw := range r.Fields.Data {
		f, _ := raw.(map[string]any)
		if key, _ := f["key"].(string); key != "key" {
			return false
		}
	}
	return true
}

func (s *auditdRuleSet) addWatch(watchType, path, perm, arch, keyname string, errors *multierr.Errors) plugin.Resource {
	if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
		path = trimmed
	}

	permissions := []any{}
	for _, p := range []string{"r", "w", "x", "a"} {
		if strings.Contains(perm, p) {
			permissions = append(permissions, p)
		}
	}

	r, err := CreateResource(s.runtime, "auditd.rule.watch", map[string]*llx.RawData{
		"path":        llx.StringData(path),
		"permissions": llx.ArrayData(permissions, types.String),
		"keyname":     llx.StringData(keyname),
		"type":        llx.StringData(watchType),
		"arch":        llx.StringData(arch),
	})
	if err != nil {
		errors.Add(err)
		return nil
	}
	s.watches = append(s.watches, r)
	return r
}

// auditdArgString returns the string argument named key, or "" when unset.
func auditdArgString(args map[string]*llx.RawData, key string) string {
	if raw, ok := args[key]; ok && raw != nil {
		v, _ := raw.Value.(string)
		return v
	}
	return ""
}

// recordRule remembers the resources the last added rule line produced, so a
// later -d or -W that matches it can remove them.
func (s *auditdRuleSet) recordRule(resources ...plugin.Resource) {
	rule := auditdLoadedRule{identity: s.lastRuleIdentity}
	for _, r := range resources {
		if r != nil {
			rule.resources = append(rule.resources, r)
		}
	}
	s.loadedRules = append(s.loadedRules, rule)
}

// deleteRule applies a -d or -W line: the kernel removes the rule that matches
// it exactly, so every earlier rule with the same identity is dropped from the
// reported lists. A deletion that matches nothing is rejected by the kernel and
// changes nothing.
func (s *auditdRuleSet) deleteRule(identity string) {
	removed := map[plugin.Resource]bool{}
	s.loadedRules = slices.DeleteFunc(s.loadedRules, func(r auditdLoadedRule) bool {
		if r.identity != identity {
			return false
		}
		for _, res := range r.resources {
			removed[res] = true
		}
		return true
	})
	if len(removed) == 0 {
		return
	}
	drop := func(x any) bool {
		r, ok := x.(plugin.Resource)
		return ok && removed[r]
	}
	s.files = slices.DeleteFunc(s.files, drop)
	s.syscalls = slices.DeleteFunc(s.syscalls, drop)
	s.taskRules = slices.DeleteFunc(s.taskRules, drop)
	s.watches = slices.DeleteFunc(s.watches, drop)
}

// auditdRuleIdentity describes a rule the way the kernel compares rules when
// deleting one: list, action, syscalls, and fields in order. auditctl turns
// `-w X` into an exit-list rule on all syscalls with a path field and a perm
// field that defaults to all permissions, so `-w X -p wa` and
// `-a always,exit -F path=X -F perm=aw` are the same rule. Keys are compared as
// the list they were given in, after the other fields.
func auditdRuleIdentity(watch bool, action, list string, syscalls []any, rawFields, rawComparisons []string, path, perm string) string {
	fields := []string{}
	keys := []string{}
	if watch {
		action, list = "always", "exit"
		// auditctl trims trailing slashes from a -w path longer than two bytes
		if len(path) > 2 {
			if trimmed := strings.TrimRight(path, "/"); trimmed != "" {
				path = trimmed
			}
		}
		if perm == "" {
			perm = "rwxa"
		}
		fields = append(fields, "watch="+path, "perm="+auditdPermSet(perm))
		syscalls = nil
	}

	for _, raw := range rawFields {
		if key, ok := strings.CutPrefix(raw, "key="); ok {
			keys = append(keys, key)
			continue
		}
		op := reOperator.FindString(raw)
		if op == "=" {
			name, value, _ := strings.Cut(raw, op)
			switch name {
			case "path", "dir":
				fields = append(fields, "watch="+value)
				continue
			case "perm":
				fields = append(fields, "perm="+auditdPermSet(value))
				continue
			}
		}
		fields = append(fields, raw)
	}

	// No -S on a non-task list means every syscall, the same as -S all.
	calls := []string{}
	for _, sc := range syscalls {
		if name, ok := sc.(string); ok && name != "all" {
			calls = append(calls, name)
		}
	}
	slices.Sort(calls)
	calls = slices.Compact(calls)

	// Rule tokens never contain whitespace (the parser splits on it), so a
	// space and " | " separate them unambiguously.
	return strings.Join([]string{
		action, list,
		strings.Join(calls, ","),
		strings.Join(fields, " "),
		strings.Join(rawComparisons, " "),
		strings.Join(keys, " "),
	}, " | ")
}

// auditdPermSet orders watch permissions as the set r, w, x, a, so `aw` and
// `wa` compare equal, as they do in the kernel's permission bitmask.
func auditdPermSet(perm string) string {
	perm = strings.ToLower(perm)
	var b strings.Builder
	for _, p := range "rwxa" {
		if strings.ContainsRune(perm, p) {
			b.WriteRune(p)
		}
	}
	return b.String()
}

func (s *mqlAuditdRules) exists(path string) (bool, error) {
	return false, s.load(path)
}

func (s *mqlAuditdRules) watches(path string) ([]any, error) {
	return nil, s.load(path)
}

func (s *mqlAuditdRules) immutable(path string) (bool, error) {
	return false, s.load(path)
}

func (s *mqlAuditdRules) disablesSyscallAuditing(path string) (bool, error) {
	return false, s.load(path)
}

func (s *mqlAuditdRules) controls(path string) ([]any, error) {
	return nil, s.load(path)
}

func (s *mqlAuditdRules) files(path string) ([]any, error) {
	return nil, s.load(path)
}

func (s *mqlAuditdRules) syscalls(path string) ([]any, error) {
	return nil, s.load(path)
}

func (s *mqlAuditdRuleFile) id() (string, error) {
	var f checksums.Fast
	return f.
		Add(s.Path.Data).
		Add(s.Permissions.Data).
		Add(s.Keyname.Data).
		String(), nil
}

func (s *mqlAuditdRuleWatch) id() (string, error) {
	var f checksums.Fast
	f = f.
		Add(s.Type.Data).
		Add(s.Path.Data).
		Add(s.Arch.Data).
		Add(s.Keyname.Data)
	for i := range s.Permissions.Data {
		f = f.Add(s.Permissions.Data[i].(string))
	}
	return f.String(), nil
}

func (s *mqlAuditdRuleControl) id() (string, error) {
	var f checksums.Fast
	return f.
		Add(s.Flag.Data).
		Add(s.Value.Data).
		String(), nil
}

func (s *mqlAuditdRuleSyscall) id() (string, error) {
	var f checksums.Fast
	f = f.
		Add(s.Action.Data).
		Add(s.List.Data).
		Add(s.Keyname.Data)
	for i := range s.Syscalls.Data {
		f = f.Add(s.Syscalls.Data[i].(string))
	}
	for i := range s.Fields.Data {
		c := s.Fields.Data[i].(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(c)) {
			f = f.Add(k).Add(c[k].(string))
		}
	}
	for i := range s.Comparisons.Data {
		c := s.Comparisons.Data[i].(map[string]any)
		for _, k := range slices.Sorted(maps.Keys(c)) {
			f = f.Add(k).Add(c[k].(string))
		}
	}

	return f.String(), nil
}

type mqlAuditdLoadedRulesInternal struct {
	lock   sync.Mutex
	loaded bool
	rules  *auditdRuleSet
	// listed holds the lines of auditctl -l once the command succeeded, also
	// when a rule then fails to parse.
	listed  []string
	hasList bool
	loadErr error
}

func (s *mqlAuditdLoadedRules) id() (string, error) {
	return "auditd.loadedRules", nil
}

// load lists the rules the kernel has loaded with `auditctl -l`.
func (s *mqlAuditdLoadedRules) load() (*auditdRuleSet, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.loaded {
		return s.rules, s.loadErr
	}
	s.rules, s.loadErr = s.list()
	s.loaded = true
	return s.rules, s.loadErr
}

func (s *mqlAuditdLoadedRules) list() (*auditdRuleSet, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, llx.NotApplicable(errors.New("the loaded audit rules need a running system, and this connection cannot run commands"))
	}

	// auditctl lives in /usr/sbin or /sbin, which a non-root user's PATH may
	// leave out.
	cmd, err := runSbinCommand(s.MqlRuntime, "auditctl -l")
	if err != nil {
		return nil, err
	}
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, exit.Error
	}
	stdout := cmd.GetStdout().Data
	if exit.Data != 0 {
		return nil, auditctlListError(int(exit.Data), stdout+cmd.GetStderr().Data)
	}

	// auditctl -l lists filter rules only, never control rules such as -b or
	// -e, so the controls of the parsed set stay empty and are not exposed.
	var errs multierr.Errors
	listed := auditctlListedRules(stdout)
	s.listed, s.hasList = auditctlRuleLines(listed), true
	rules := newAuditdRuleSet(s.MqlRuntime)
	rules.parse(listed, &errs)
	if err := errs.Deduplicate(); err != nil {
		return nil, err
	}
	return rules, nil
}

// auditctlRuleLines returns the rules of `auditctl -l` one per line, as
// auditctl printed them, without the empty lines.
func auditctlRuleLines(listed string) []string {
	lines := []string{}
	for line := range strings.SplitSeq(listed, "\n") {
		line = strings.TrimRight(line, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		lines = append(lines, line)
	}
	return lines
}

// auditctlListedRules returns the rule lines of `auditctl -l`, which prints
// "No rules" when the kernel has none.
func auditctlListedRules(out string) string {
	if strings.TrimSpace(out) == "No rules" {
		return ""
	}
	return out
}

// auditctlListError classifies a failed `auditctl -l`. auditctl refuses a user
// other than root ("You must be root to run this program.") or fails to send
// the request when the kernel refuses it ("Operation not permitted").
func auditctlListError(exitStatus int, out string) error {
	msg := strings.TrimSpace(out)
	err := fmt.Errorf("auditctl -l failed: %s", msg)
	switch {
	case exitStatus == 127 || strings.Contains(msg, "command not found") || strings.Contains(msg, "No such file or directory"):
		return llx.NotFound(errors.New("auditctl is not installed, so the loaded audit rules cannot be listed"))
	case strings.Contains(msg, "must be root") || strings.Contains(msg, "Operation not permitted"):
		return llx.Forbidden(err)
	}
	return err
}

func (s *mqlAuditdLoadedRules) lines() ([]any, error) {
	// A rule the parser rejects fails the parsed fields, not the text.
	if _, err := s.load(); err != nil && !s.hasList {
		return nil, err
	}
	return convert.SliceAnyToInterface(s.listed), nil
}

func (s *mqlAuditdLoadedRules) files() ([]any, error) {
	rules, err := s.load()
	if err != nil {
		return nil, err
	}
	return rules.files, nil
}

func (s *mqlAuditdLoadedRules) syscalls() ([]any, error) {
	rules, err := s.load()
	if err != nil {
		return nil, err
	}
	return rules.syscalls, nil
}

func (s *mqlAuditdLoadedRules) watches() ([]any, error) {
	rules, err := s.load()
	if err != nil {
		return nil, err
	}
	return rules.watches, nil
}

func (s *mqlAuditdLoadedRules) disablesSyscallAuditing() (bool, error) {
	rules, err := s.load()
	if err != nil {
		return false, err
	}
	return rules.disablesSyscallAuditing(), nil
}

func (s *mqlAuditdStatus) id() (string, error) {
	return "auditd.status", nil
}

func initAuditdStatus(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if len(args) > 0 {
		return args, nil, nil
	}

	conn := runtime.Connection.(shared.Connection)
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, nil, errors.New("auditd.status runs auditctl, which this connection cannot do")
	}

	cmd, err := runSbinCommand(runtime, "auditctl -s")
	if err != nil {
		return nil, nil, err
	}
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return nil, nil, exit.Error
	}
	if exit.Data != 0 {
		return nil, nil, fmt.Errorf("auditctl -s failed: %s", strings.TrimSpace(cmd.GetStderr().Data))
	}

	status, err := parseAuditctlStatus(cmd.GetStdout().Data)
	if err != nil {
		return nil, nil, err
	}
	return map[string]*llx.RawData{
		"enabled":      llx.IntData(status["enabled"]),
		"failure":      llx.IntData(status["failure"]),
		"pid":          llx.IntData(status["pid"]),
		"rateLimit":    llx.IntData(status["rate_limit"]),
		"backlogLimit": llx.IntData(status["backlog_limit"]),
		"lost":         llx.IntData(status["lost"]),
		"backlog":      llx.IntData(status["backlog"]),
	}, nil, nil
}

// auditctl prints enabled and failure as words when run with -i
var auditctlStatusWords = map[string]map[string]int64{
	"enabled": {"disable": 0, "enabled": 1, "enabled+immutable": 2},
	"failure": {"silent": 0, "printk": 1, "panic": 2},
}

var auditctlStatusKeys = []string{"enabled", "failure", "pid", "rate_limit", "backlog_limit", "lost", "backlog"}

// parseAuditctlStatus reads the `key value` lines of `auditctl -s`.
func parseAuditctlStatus(out string) (map[string]int64, error) {
	res := map[string]int64{}
	for line := range strings.SplitSeq(out, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 || !slices.Contains(auditctlStatusKeys, fields[0]) {
			continue
		}
		key, val := fields[0], fields[1]
		if n, ok := auditctlStatusWords[key][val]; ok {
			res[key] = n
			continue
		}
		n, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("unexpected auditctl -s value for %s: %q", key, val)
		}
		res[key] = n
	}

	for _, key := range auditctlStatusKeys {
		if _, ok := res[key]; !ok {
			return nil, fmt.Errorf("auditctl -s did not report %s", key)
		}
	}
	return res, nil
}
