// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"io"
	"io/fs"
	"path"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/rs/zerolog/log"
	"github.com/spf13/afero"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

func initNtpConf(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in ntp.conf initialization, it must be a string")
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

const defaultNtpConf = "/etc/ntp.conf"

// NTPsec on Debian (12 and later) and Ubuntu (24.04 and later) reads
// /etc/ntpsec/ntp.conf. The dpkg file list says the package is installed, as
// opposed to removed with its conffiles left behind.
const (
	ntpsecNtpConf  = "/etc/ntpsec/ntp.conf"
	ntpsecDpkgList = "/var/lib/dpkg/info/ntpsec.list"
)

// ntpConfPath picks the file ntpd reads on hosts other than Solaris: NTPsec's
// when NTPsec is installed or when only its file is there, /etc/ntp.conf
// otherwise.
func ntpConfPath(exists func(path string) bool) string {
	if !exists(ntpsecNtpConf) {
		return defaultNtpConf
	}
	if exists(ntpsecDpkgList) || !exists(defaultNtpConf) {
		return ntpsecNtpConf
	}
	return defaultNtpConf
}

// Solaris keeps its ntp configuration under /etc/inet, and the file ntpd reads
// is an SMF property of the ntp service: the Oracle Cloud image points it at
// /etc/inet/ntp.linklocal.
const (
	solarisDefaultNtpConf = "/etc/inet/ntp.conf"
	solarisNtpConfCommand = "svcprop -p config/configfile svc:/network/ntp:default"
)

// solarisNtpConfPath picks the file ntpd reads from the output of
// solarisNtpConfCommand, falling back to the Solaris default when the property
// is unset or the service does not exist.
func solarisNtpConfPath(svcpropOut string, exitCode int64) string {
	p := strings.TrimSpace(svcpropOut)
	if exitCode != 0 || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\n ") {
		return solarisDefaultNtpConf
	}
	return p
}

func (s *mqlNtpConf) id() (string, error) {
	file := s.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	if file.Data == nil {
		return "", errors.New("cannot get file for ntp.conf")
	}
	return file.Data.Path.Data, nil
}

func (s *mqlNtpConf) file() (*mqlFile, error) {
	confPath := defaultNtpConf
	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if ok && conn.Asset() != nil && conn.Asset().Platform != nil && conn.Asset().Platform.Name == "solaris" {
		o, err := CreateResource(s.MqlRuntime, "command", map[string]*llx.RawData{
			"command": llx.StringData(solarisNtpConfCommand),
		})
		if err != nil {
			return nil, err
		}
		cmd := o.(*mqlCommand)
		exit := cmd.GetExitcode()
		if exit.Error != nil {
			return nil, exit.Error
		}
		confPath = solarisNtpConfPath(cmd.GetStdout().Data, exit.Data)
	} else if ok {
		fs := conn.FileSystem()
		confPath = ntpConfPath(func(p string) bool {
			_, err := fs.Stat(p)
			return err == nil
		})
	}

	f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(confPath),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (s *mqlNtpConf) content(file *mqlFile) (string, error) {
	return fileContentOrEmpty(file)
}

// load reads the configuration starting at file and follows its includefile
// directives once per resource, so files and settings see the same snapshot.
func (s *mqlNtpConf) load(file *mqlFile) (*ntpConfig, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	if s.loaded != nil {
		return s.loaded, nil
	}
	if file == nil {
		return nil, errors.New("cannot get file for ntp.conf")
	}

	conn, ok := s.MqlRuntime.Connection.(shared.Connection)
	if !ok {
		return nil, errors.New("ntp.conf requires a connection with a file system")
	}
	afs := &afero.Afero{Fs: conn.FileSystem()}
	mainPath := file.Path.Data
	ntpsec := ntpIsNtpsec(mainPath, func(p string) bool {
		_, err := afs.Stat(p)
		return err == nil
	})
	cfg, err := loadNtpConfig(afs, mainPath, ntpsec)
	if err != nil {
		return nil, err
	}
	s.loaded = cfg
	return cfg, nil
}

func (s *mqlNtpConf) files(file *mqlFile) ([]any, error) {
	cfg, err := s.load(file)
	if err != nil {
		return nil, err
	}
	res := make([]any, 0, len(cfg.files))
	for _, p := range cfg.files {
		f, err := CreateResource(s.MqlRuntime, "file", map[string]*llx.RawData{
			"path": llx.StringData(p),
		})
		if err != nil {
			return nil, err
		}
		res = append(res, f)
	}
	return res, nil
}

func (s *mqlNtpConf) settings(file *mqlFile) ([]any, error) {
	cfg, err := s.load(file)
	if err != nil {
		return nil, err
	}
	return llx.TArr2Raw(cfg.settings), nil
}

// ntpMaxIncludeLevel is MAXINCLUDELEVEL in ntp_scanner.h, the same in ntp
// 4.2.8 and NTPsec. ntpd follows an includefile only while the include stack,
// counting the main file, is at most this deep, so the main file plus five
// nested levels are read. Deeper includes are logged and skipped.
const ntpMaxIncludeLevel = 5

type mqlNtpConfInternal struct {
	lock   sync.Mutex
	loaded *ntpConfig
}

// ntpConfig is the configuration ntpd reads: the main file plus every file
// pulled in by includefile, in the order first read, and the settings of
// every file in the order read.
type ntpConfig struct {
	ntpsec   bool
	files    []string
	settings []string
	// reads counts the files parsed, a file included twice counting twice.
	reads int
	// bytes counts the bytes of the files parsed.
	bytes int
	// capped is set once reads reached ntpMaxReads.
	capped bool
}

// ntpMaxReads caps the files parsed for one configuration. ntpd parses a file
// again each time it is included, so a file including another twice at every
// level multiplies the reads up to the include depth. The cap keeps that walk
// bounded; a real configuration reads a handful of files.
const ntpMaxReads = 256

// ntpMaxFileSize caps the size of each configuration file read.
const ntpMaxFileSize = 1 << 20

// ntpMaxTotalBytes caps the bytes parsed across all files of one
// configuration, far above any real ntp configuration.
const ntpMaxTotalBytes = 4 << 20

// ntpIsNtpsec reports whether the configuration at mainPath is read by
// NTPsec, whose includefile resolves relative paths and directories
// differently from classic ntpd. NTPsec is installed when its dpkg file list
// exists, and its Debian and Ubuntu packages keep the configuration under
// /etc/ntpsec.
func ntpIsNtpsec(mainPath string, exists func(path string) bool) bool {
	return strings.HasPrefix(mainPath, "/etc/ntpsec/") || exists(ntpsecDpkgList)
}

// loadNtpConfig reads the configuration file at mainPath and follows its
// includefile directives the way ntpd does. A missing main file yields an
// empty configuration rather than an error.
func loadNtpConfig(afs *afero.Afero, mainPath string, ntpsec bool) (*ntpConfig, error) {
	cfg := &ntpConfig{ntpsec: ntpsec, files: []string{}, settings: []string{}}
	if err := cfg.read(afs, mainPath, 1, nil); err != nil {
		return nil, err
	}
	if ntpsec {
		// NTPsec then reads the ntp.d directory next to the main file,
		// whether or not the main file exists (readconfig in NTPsec's
		// ntp_config.c, CONFIG_DIR in ntp_config.h).
		if err := cfg.read(afs, path.Join(path.Dir(mainPath), ntpsecConfDir), 2, nil); err != nil {
			return nil, err
		}
	}
	return cfg, nil
}

// read parses the file at name, which sits at level on the include stack
// (the main file is 1). stack holds the files being read above it.
func (c *ntpConfig) read(afs *afero.Afero, name string, level int, stack []string) error {
	// ntpd has no cycle check of its own: it reads a file including itself
	// again until the include level runs out. Reading each file once per
	// include chain keeps the settings free of those repeats.
	if slices.Contains(stack, name) {
		return nil
	}
	if c.capped {
		return nil
	}

	fi, err := afs.Stat(name)
	if err != nil {
		// ntpd logs "Couldn't open" for an includefile it cannot open and
		// carries on with the including file. The connection's virtual
		// filesystem may not return *os.PathError, so match the wrapped
		// sentinel rather than using os.IsNotExist.
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.IsDir() {
		if !c.ntpsec {
			// Classic ntpd opens a directory with fopen and reads nothing
			// from it.
			return nil
		}
		return c.readDir(afs, name, level, stack)
	}
	if !fi.Mode().IsRegular() {
		// Reading a FIFO or a device can block or never end.
		log.Warn().Str("path", name).Msg("ntp.conf> skipping include that is not a regular file")
		return nil
	}
	if c.reads >= ntpMaxReads {
		c.capped = true
		log.Warn().Str("path", name).Int("limit", ntpMaxReads).Msg("ntp.conf> too many included files, ignoring the rest")
		return nil
	}
	c.reads++

	data, err := readNtpFile(afs, name)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	if data == nil {
		log.Warn().Str("path", name).Int("limit", ntpMaxFileSize).Msg("ntp.conf> skipping file larger than the size limit")
		return nil
	}
	if c.bytes+len(data) > ntpMaxTotalBytes {
		c.capped = true
		log.Warn().Str("path", name).Int("limit", ntpMaxTotalBytes).Msg("ntp.conf> included files exceed the total size limit, ignoring the rest")
		return nil
	}
	c.bytes += len(data)
	// ntpd parses a file again each time it is included, so its settings
	// repeat, but it is one file of the configuration.
	if !slices.Contains(c.files, name) {
		c.files = append(c.files, name)
	}
	stack = append(stack, name)

	for raw := range strings.SplitSeq(string(data), "\n") {
		line := raw
		if idx := strings.Index(line, "#"); idx >= 0 {
			line = line[:idx]
		}
		line = strings.Trim(line, " \t\r")
		if line == "" {
			continue
		}
		c.settings = append(c.settings, line)

		fields := strings.Fields(line)
		if !strings.EqualFold(fields[0], "includefile") || level > ntpMaxIncludeLevel {
			continue
		}
		target := ntpIncludeArg(strings.TrimSpace(line[len(fields[0]):]))
		// A bare includefile names no file; ntpd keeps the directive and
		// includes nothing.
		if target == "" {
			continue
		}
		if err := c.read(afs, c.resolve(name, target), level+1, stack); err != nil {
			return err
		}
	}
	return nil
}

// ntpsecConfDir is the directory next to the main file that NTPsec reads
// after it.
const ntpsecConfDir = "ntp.d"

// readNtpFile reads the file at name, or returns nil when it is larger than
// ntpMaxFileSize. The size comes from the bytes read, not from Stat, which
// some connections report as 0.
func readNtpFile(afs *afero.Afero, name string) ([]byte, error) {
	f, err := afs.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, ntpMaxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > ntpMaxFileSize {
		return nil, nil
	}
	return data, nil
}

// readDir reads the files of a directory NTPsec includes: every entry whose
// name ends in .conf and does not start with a dot (lex_push_file and
// conf_enable_filter in NTPsec's ntp_scanner.c). NTPsec sorts the names and
// pushes each onto its include stack, so it reads the last name first: on
// NTPsec 1.2.2, b.conf was read before a.conf.
func (c *ntpConfig) readDir(afs *afero.Afero, dir string, level int, stack []string) error {
	entries, err := afs.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil
		}
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		n := e.Name()
		if strings.HasPrefix(n, ".") || len(n) <= len(".conf") || !strings.HasSuffix(n, ".conf") {
			continue
		}
		names = append(names, n)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, n := range names {
		if err := c.read(afs, path.Join(dir, n), level, stack); err != nil {
			return err
		}
	}
	return nil
}

// resolve turns an includefile argument into the path ntpd opens. Classic
// ntpd hands the argument to fopen unchanged (FindConfig in libntp returns it
// as is, lex_open in ntp_scanner.c opens it), so a relative path is relative
// to ntpd's working directory. ntpd reads its configuration before any chdir
// and its service managers start it in /, so that is the root. NTPsec
// resolves a relative path against the directory of the including file
// (reparent in ntp_scanner.c).
func (c *ntpConfig) resolve(including, target string) string {
	if path.IsAbs(target) {
		return path.Clean(target)
	}
	if c.ntpsec {
		return path.Join(path.Dir(including), target)
	}
	return path.Join("/", target)
}

// ntpIncludeArg returns the file name of an includefile directive's argument:
// the text between double quotes when quoted, the first word otherwise.
func ntpIncludeArg(arg string) string {
	if rest, ok := strings.CutPrefix(arg, "\""); ok {
		if end := strings.IndexByte(rest, '"'); end >= 0 {
			return rest[:end]
		}
		return rest
	}
	if fields := strings.Fields(arg); len(fields) > 0 {
		return fields[0]
	}
	return ""
}

func (s *mqlNtpConf) servers(settings []any) ([]any, error) {
	return directiveValues(settings, "server"), nil
}

func (s *mqlNtpConf) pools(settings []any) ([]any, error) {
	return directiveValues(settings, "pool"), nil
}

func (s *mqlNtpConf) peers(settings []any) ([]any, error) {
	return directiveValues(settings, "peer"), nil
}

func (s *mqlNtpConf) restrict(settings []any) ([]any, error) {
	return directiveValues(settings, "restrict"), nil
}

func (s *mqlNtpConf) fudge(settings []any) ([]any, error) {
	return directiveValues(settings, "fudge"), nil
}
