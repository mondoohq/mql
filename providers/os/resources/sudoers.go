// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"

	"go.mondoo.com/mql/checksums"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/id/hostname"
	"go.mondoo.com/mql/providers/os/resources/sudoers"
	"go.mondoo.com/mql/types"
)

// sudoersPaths lists the sudoers file paths to check per platform.
// Most systems use /etc/sudoers. BSD variants install sudo via package
// managers to non-default prefixes, so /etc/sudoers does not exist. The AIX
// Toolbox sudo reads /etc/sudoers (`sudo -V` on 1.9.17 says "Sudoers path:
// /etc/sudoers"); older AIX Toolbox builds used /opt/freeware/etc/sudoers.
const defaultSudoersFile = "/etc/sudoers"

var sudoersPaths = map[string][]string{
	"freebsd":      {"/usr/local/etc/sudoers"},
	"dragonflybsd": {"/usr/local/etc/sudoers"},
	"openbsd":      {"/usr/local/etc/sudoers"},
	"netbsd":       {"/usr/pkg/etc/sudoers"},
	"aix":          {"/etc/sudoers", "/opt/freeware/etc/sudoers"},
}

func initSudoers(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' it must be a string")
		}

		files, err := sudoersPathFiles(runtime, path)
		if err != nil {
			return nil, nil, err
		}
		args["files"] = llx.ArrayData(files, types.Resource("file"))
		delete(args, "path")
	}

	return args, nil, nil
}

// sudoersPathFiles returns the files of the sudoers configuration at a path
// given to sudoers("<path>"). A file is read as the root sudoers file, with
// the files its @include and @includedir lines name. A directory is read as
// an @includedir: the files directly in it whose names sudo accepts, and the
// files they include.
func sudoersPathFiles(runtime *plugin.Runtime, path string) ([]any, error) {
	conn, ok := runtime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("sudoers requires a connection with a file system")
	}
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
		return nil, errors.New("The path doesn't exist: " + path)
	}
	perm := f.GetPermissions()
	if perm.Error != nil {
		return nil, perm.Error
	}

	s := &mqlSudoers{MqlRuntime: runtime}
	visited := map[string]bool{}
	files := []any{}
	var errs []error
	if perm.Data.IsDirectory.Data {
		s.collectSudoersDir(conn, path, visited, &files, &errs)
	} else {
		s.collectSudoersFiles(conn, path, visited, &files, &errs)
	}
	return files, errors.Join(errs...)
}

func (s *mqlSudoers) id() (string, error) {
	checksum := checksums.New
	for i := range s.Files.Data {
		path := s.Files.Data[i].(*mqlFile).Path.Data
		checksum = checksum.Add(path)
	}
	return checksum.String(), nil
}

// id is a fallback: parseSudoersUserSpecs always passes __id, which carries
// the entry's index in its line.
func (se *mqlSudoersUserSpec) id() (string, error) {
	return sudoersUserSpecID(se.File.Data, int(se.LineNumber.Data), 0), nil
}

// sudoersUserSpecID identifies one host spec of a user specification line by
// its file, line and position in the line. The first keeps the id a whole
// line had before lines were split on ':'.
func sudoersUserSpecID(file string, lineNumber int, index int) string {
	id := file + ":" + strconv.Itoa(lineNumber) + ":user_spec"
	if index > 0 {
		id += ":" + strconv.Itoa(index)
	}
	return id
}

func (sd *mqlSudoersDefault) id() (string, error) {
	return sudoersDefaultID(sd.File.Data, int(sd.LineNumber.Data), 0), nil
}

// sudoersDefaultID identifies one setting of a Defaults line by its file, line
// and position in the line's parameter list. The first setting keeps the id a
// whole line had before lines were split into their settings.
func sudoersDefaultID(file string, lineNumber int, index int) string {
	id := file + ":" + strconv.Itoa(lineNumber) + ":default"
	if index > 0 {
		id += ":" + strconv.Itoa(index)
	}
	return id
}

// id is a fallback: parseSudoersAliases always passes __id, which carries
// the alias's index in its line.
func (sa *mqlSudoersAlias) id() (string, error) {
	return sudoersAliasID(sa.File.Data, int(sa.LineNumber.Data), sa.Type.Data, 0), nil
}

// sudoersAliasID identifies one alias of a line by its file, line, type and
// position in the line. The first keeps the id a whole line had before lines
// were split on ':'.
func sudoersAliasID(file string, lineNumber int, aliasType string, index int) string {
	id := file + ":" + strconv.Itoa(lineNumber) + ":" + aliasType + "_alias"
	if index > 0 {
		id += ":" + strconv.Itoa(index)
	}
	return id
}

// sudoersPathsForPlatform returns the sudoers file paths to check for a given platform.
func sudoersPathsForPlatform(conn shared.Connection) []string {
	asset := conn.Asset()
	if asset != nil && asset.Platform != nil {
		if paths, ok := sudoersPaths[asset.Platform.Name]; ok {
			return paths
		}
	}
	return []string{resolveVendorConfigPath(conn.FileSystem(), defaultSudoersFile)}
}

// files returns the list of sudoers configuration files
func (s *mqlSudoers) files() ([]any, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	visited := make(map[string]bool)
	var allFiles []any
	var errs []error

	// Try platform-specific sudoers paths
	for _, path := range sudoersPathsForPlatform(conn) {
		s.collectSudoersFiles(conn, path, visited, &allFiles, &errs)
	}

	if len(errs) > 0 {
		return allFiles, errors.Join(errs...)
	}

	return allFiles, nil
}

// collectSudoersFiles recursively collects sudoers files, following include directives
func (s *mqlSudoers) collectSudoersFiles(conn shared.Connection, path string, visited map[string]bool, allFiles *[]any, errs *[]error) {
	// Avoid infinite loops
	if visited[path] {
		return
	}
	visited[path] = true

	// Check if file exists
	fileRes, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		*errs = append(*errs, fmt.Errorf("failed to create file resource for %s: %w", path, err))
		return
	}
	f := fileRes.(*mqlFile)
	exists := f.GetExists()
	if exists.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to check if %s exists: %w", path, exists.Error))
		return
	}

	if !exists.Data {
		return
	}

	// Add this file to the list
	*allFiles = append(*allFiles, f)

	// Read file content to find include directives
	content := f.GetContent()
	if content.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to read %s: %w", path, content.Error))
		return
	}

	// Parse include directives. Relative paths resolve against this file's
	// directory and %h expands to the short host name, as sudo does.
	lines := strings.SplitSeq(content.Data, "\n")
	for line := range lines {
		line = strings.TrimSpace(line)

		// Check for @include or #include
		if matches := sudoers.IncludeRegex.FindStringSubmatch(line); matches != nil {
			includePath := sudoers.ResolveIncludePath(path, matches[1], s.shortHostname)
			s.collectSudoersFiles(conn, includePath, visited, allFiles, errs)
		}

		// Check for @includedir or #includedir
		if matches := sudoers.IncludedirRegex.FindStringSubmatch(line); matches != nil {
			includeDir := sudoers.ResolveIncludePath(path, matches[1], s.shortHostname)
			s.collectSudoersDir(conn, includeDir, visited, allFiles, errs)
		}
	}
}

// shortHostname returns the host name sudo substitutes for %h in include
// paths, or "" when it cannot be determined.
func (s *mqlSudoers) shortHostname() string {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	asset := conn.Asset()
	if asset == nil || asset.Platform == nil {
		return ""
	}
	host, ok := hostname.Hostname(conn, asset.Platform)
	if !ok {
		return ""
	}
	return sudoers.ShortHostname(host)
}

// collectSudoersDir collects all sudoers files from a directory
func (s *mqlSudoers) collectSudoersDir(conn shared.Connection, dirPath string, visited map[string]bool, allFiles *[]any, errs *[]error) {
	// Check if directory exists
	dirRes, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(dirPath),
	})
	if err != nil {
		*errs = append(*errs, fmt.Errorf("failed to create file resource for directory %s: %w", dirPath, err))
		return
	}
	dir := dirRes.(*mqlFile)
	dirExists := dir.GetExists()
	if dirExists.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to check if directory %s exists: %w", dirPath, dirExists.Error))
		return
	}
	if err := sudoersIncludedirRefusal(conn.FileSystem(), dirPath); err != nil {
		*errs = append(*errs, fmt.Errorf("failed to list files in %s: %w", dirPath, err))
		return
	}

	if !dirExists.Data {
		return
	}

	// Get the files directly inside the directory; sudo does not descend
	// into subdirectories of an includedir.
	files, err := CreateResource(s.MqlRuntime, "files.find", map[string]*llx.RawData{
		"from":  llx.StringData(dirPath),
		"type":  llx.StringData("file"),
		"depth": llx.IntData(1),
	})
	if err != nil {
		*errs = append(*errs, fmt.Errorf("failed to list files in %s: %w", dirPath, err))
		return
	}

	ff := files.(*mqlFilesFind)
	list := ff.GetList()
	if list.Error != nil {
		*errs = append(*errs, fmt.Errorf("failed to get file list from %s: %w", dirPath, list.Error))
		return
	}

	paths := make([]string, 0, len(list.Data))
	for i := range list.Data {
		paths = append(paths, list.Data[i].(*mqlFile).Path.Data)
	}
	// Recursively process each file (it may have its own includes)
	for _, filePath := range sudoersIncludedirFiles(dirPath, paths) {
		s.collectSudoersFiles(conn, filePath, visited, allFiles, errs)
	}
}

// sudoersIncludedirFiles returns the entries of an includedir listing that
// sudo reads, in the order it reads them: sorted lexically (sudoers(5)), which
// decides which rule wins when two match. sudo skips names containing a '.'
// or ending in '~', and anything outside the directory itself; every other
// name is read, README included: `visudo -c` reports
// "/etc/sudoers.d/README: parsed OK" and a grant in it shows up in `sudo -l`.
func sudoersIncludedirFiles(dir string, paths []string) []string {
	var res []string
	for _, p := range paths {
		if sudoers.IsIncludedirEntry(dir, p, path.Base(p)) {
			res = append(res, p)
		}
	}
	// the listing comes in directory order: hash order on ext4, archive
	// order in an image
	sort.Strings(res)
	return res
}

// content aggregates the content from all sudoers files
func (s *mqlSudoers) content(files []any) (string, error) {
	var res strings.Builder
	var errs []error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			errs = append(errs, fmt.Errorf("failed to read %s: %w", file.Path.Data, content.Error))
			continue
		}

		res.WriteString(content.Data)
		res.WriteString("\n")
	}

	if len(errs) > 0 {
		return res.String(), errors.Join(errs...)
	}

	return res.String(), nil
}

// userSpecs parses all sudoers files and returns user specification entries
func (s *mqlSudoers) userSpecs(files []any) ([]any, error) {
	var allEntries []any
	var errs []error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			errs = append(errs, fmt.Errorf("failed to read %s: %w", file.Path.Data, content.Error))
			continue
		}

		entries, err := parseSudoersUserSpecs(s.MqlRuntime, file.Path.Data, content.Data)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to parse %s: %w", file.Path.Data, err))
			continue
		}

		allEntries = append(allEntries, entries...)
	}

	if len(errs) > 0 {
		return allEntries, errors.Join(errs...)
	}

	return allEntries, nil
}

// parseSudoersUserSpecs parses user specs from content and creates MQL resources
func parseSudoersUserSpecs(runtime *plugin.Runtime, filePath string, content string) ([]any, error) {
	parsed := sudoers.ParseUserSpecs(filePath, content)
	var entries []any

	for _, spec := range parsed {
		entry, err := CreateResource(runtime, "sudoers.userSpec", map[string]*llx.RawData{
			// one entry per host spec: a line can give several
			"__id":        llx.StringData(sudoersUserSpecID(spec.File, spec.LineNumber, spec.Index)),
			"file":        llx.StringData(spec.File),
			"lineNumber":  llx.IntData(int64(spec.LineNumber)),
			"users":       llx.ArrayData(toAnySlice(spec.Users), types.String),
			"hosts":       llx.ArrayData(toAnySlice(spec.Hosts), types.String),
			"runasUsers":  llx.ArrayData(toAnySlice(spec.RunasUsers), types.String),
			"runasGroups": llx.ArrayData(toAnySlice(spec.RunasGroups), types.String),
			"tags":        llx.ArrayData(toAnySlice(spec.Tags), types.String),
			"commands":    llx.ArrayData(toAnySlice(spec.Commands), types.String),
		})
		if err != nil {
			return nil, err
		}

		entries = append(entries, entry.(*mqlSudoersUserSpec))
	}

	return entries, nil
}

// defaults parses all sudoers files and returns default entries
func (s *mqlSudoers) defaults(files []any) ([]any, error) {
	var allDefaults []any
	var errs []error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			errs = append(errs, fmt.Errorf("failed to read %s: %w", file.Path.Data, content.Error))
			continue
		}

		defaults, err := parseSudoersDefaults(s.MqlRuntime, file.Path.Data, content.Data)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to parse %s: %w", file.Path.Data, err))
			continue
		}

		allDefaults = append(allDefaults, defaults...)
	}

	if len(errs) > 0 {
		return allDefaults, errors.Join(errs...)
	}

	return allDefaults, nil
}

// parseSudoersDefaults parses defaults from content and creates MQL resources
func parseSudoersDefaults(runtime *plugin.Runtime, filePath string, content string) ([]any, error) {
	parsed := sudoers.ParseDefaults(filePath, content)
	var entries []any

	for _, def := range parsed {
		entry, err := CreateResource(runtime, "sudoers.default", map[string]*llx.RawData{
			// one entry per setting: a line can set several parameters
			"__id":       llx.StringData(sudoersDefaultID(def.File, def.LineNumber, def.Index)),
			"file":       llx.StringData(def.File),
			"lineNumber": llx.IntData(int64(def.LineNumber)),
			"raw":        llx.StringData(def.Raw),
			"scope":      llx.StringData(def.Scope),
			"target":     llx.StringData(def.Target),
			"parameter":  llx.StringData(def.Parameter),
			"value":      llx.StringData(def.Value),
			"operation":  llx.StringData(def.Operation),
			"negated":    llx.BoolData(def.Negated),
		})
		if err != nil {
			return nil, err
		}

		entries = append(entries, entry.(*mqlSudoersDefault))
	}

	return entries, nil
}

// aliases parses all sudoers files and returns alias definitions
func (s *mqlSudoers) aliases(files []any) ([]any, error) {
	var allAliases []any
	var errs []error

	for i := range files {
		file := files[i].(*mqlFile)

		content := file.GetContent()
		if content.Error != nil {
			errs = append(errs, fmt.Errorf("failed to read %s: %w", file.Path.Data, content.Error))
			continue
		}

		aliases, err := parseSudoersAliases(s.MqlRuntime, file.Path.Data, content.Data)
		if err != nil {
			errs = append(errs, fmt.Errorf("failed to parse %s: %w", file.Path.Data, err))
			continue
		}

		allAliases = append(allAliases, aliases...)
	}

	if len(errs) > 0 {
		return allAliases, errors.Join(errs...)
	}

	return allAliases, nil
}

// parseSudoersAliases parses aliases from content and creates MQL resources
func parseSudoersAliases(runtime *plugin.Runtime, filePath string, content string) ([]any, error) {
	parsed := sudoers.ParseAliases(filePath, content)
	var entries []any

	for _, alias := range parsed {
		entry, err := CreateResource(runtime, "sudoers.alias", map[string]*llx.RawData{
			// one entry per alias: a line can define several
			"__id":       llx.StringData(sudoersAliasID(alias.File, alias.LineNumber, alias.Type, alias.Index)),
			"file":       llx.StringData(alias.File),
			"lineNumber": llx.IntData(int64(alias.LineNumber)),
			"type":       llx.StringData(alias.Type),
			"name":       llx.StringData(alias.Name),
			"members":    llx.ArrayData(toAnySlice(alias.Members), types.String),
		})
		if err != nil {
			return nil, err
		}

		entries = append(entries, entry.(*mqlSudoersAlias))
	}

	return entries, nil
}

// toAnySlice converts a []string to []any
func toAnySlice(s []string) []any {
	result := make([]any, len(s))
	for i, v := range s {
		result[i] = v
	}
	return result
}
