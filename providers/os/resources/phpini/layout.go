// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package phpini

import (
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/spf13/afero"
)

// Config is one way PHP runs: a php.ini, the files of its scan directory,
// and for a PHP-FPM pool that pool's overrides.
type Config struct {
	// Version is the PHP version the directory layout names, or empty.
	Version string
	// SAPI is the server API the files serve, or empty where one php.ini
	// serves every SAPI.
	SAPI string
	// Pool is the PHP-FPM pool, or empty.
	Pool string
	// Ini is the path of the php.ini PHP loads. It may not exist.
	Ini     string
	ScanDir string
	// Files are the files that set the configuration, in the order PHP
	// reads them.
	Files []string
	// Params maps each directive to the value the files set last.
	Params map[string]string
}

// Value is the effective value of a directive: the one the files set, else
// PHP's built-in default.
func (c *Config) Value(key string) string {
	if v, ok := c.Params[key]; ok {
		return v
	}
	return Defaults[key]
}

// layout is where one packaging of PHP keeps a php.ini and its scan
// directory, and the PHP-FPM configuration that goes with them.
type layout struct {
	version string
	sapi    string
	ini     string
	scanDir string
	fpmConf string
	// fpmOnly marks a php.ini that serves PHP-FPM alone, as Debian's
	// fpm directory does. It yields a configuration per pool and none
	// for the php.ini by itself.
	fpmOnly bool
}

// sapiDirs are the server API directories Debian and SUSE create, each with
// its own php.ini.
var sapiDirs = []string{"apache2", "cgi", "cli", "embed", "fpm", "phpdbg"}

var versionDigits = regexp.MustCompile(`^php([0-9])([0-9]*)$`)

// versionFromDir reads the version in a directory name such as php83 (Alpine,
// Remi), giving 8.3, or php8 (SUSE), giving 8.
func versionFromDir(name string) (string, bool) {
	m := versionDigits.FindStringSubmatch(name)
	if m == nil {
		return "", false
	}
	if m[2] == "" {
		return m[1], true
	}
	return m[1] + "." + m[2], true
}

func exists(fs afero.Fs, p string) bool {
	_, err := fs.Stat(p)
	return err == nil
}

func isDir(fs afero.Fs, p string) bool {
	st, err := fs.Stat(p)
	return err == nil && st.IsDir()
}

// layouts finds the PHP packagings present on a filesystem.
func layouts(fs afero.Fs) []layout {
	var out []layout
	add := func(l layout) {
		if exists(fs, l.ini) || isDir(fs, l.scanDir) {
			out = append(out, l)
		}
	}

	// Debian and Ubuntu: /etc/php/<version>/<sapi>/php.ini, a conf.d per
	// SAPI, and PHP-FPM in the fpm directory.
	versions, _ := afero.Glob(fs, "/etc/php/*")
	sort.Strings(versions)
	for _, v := range versions {
		if !isDir(fs, v) {
			continue
		}
		for _, sapi := range sapiDirs {
			dir := path.Join(v, sapi)
			l := layout{version: path.Base(v), sapi: sapi, ini: path.Join(dir, "php.ini"), scanDir: path.Join(dir, "conf.d")}
			if sapi == "fpm" {
				l.fpmConf = path.Join(dir, "php-fpm.conf")
				l.fpmOnly = true
			}
			add(l)
		}
	}

	// Alpine (/etc/php83) and SUSE (/etc/php8). Alpine keeps one php.ini
	// and conf.d for every SAPI; SUSE keeps a php.ini per SAPI directory
	// and one conf.d beside them.
	dirs, _ := afero.Glob(fs, "/etc/php[0-9]*")
	sort.Strings(dirs)
	for _, dir := range dirs {
		version, ok := versionFromDir(path.Base(dir))
		if !ok || !isDir(fs, dir) {
			continue
		}
		perSAPI := false
		for _, sapi := range sapiDirs {
			sdir := path.Join(dir, sapi)
			if !exists(fs, path.Join(sdir, "php.ini")) {
				continue
			}
			perSAPI = true
			l := layout{version: version, sapi: sapi, ini: path.Join(sdir, "php.ini"), scanDir: path.Join(dir, "conf.d")}
			if sapi == "fpm" {
				l.fpmConf = path.Join(sdir, "php-fpm.conf")
				l.fpmOnly = true
			}
			add(l)
		}
		if !perSAPI {
			add(layout{version: version, ini: path.Join(dir, "php.ini"), scanDir: path.Join(dir, "conf.d"), fpmConf: path.Join(dir, "php-fpm.conf")})
		}
	}

	// Red Hat, Fedora, Rocky and Alma: one /etc/php.ini and /etc/php.d for
	// every SAPI.
	add(layout{ini: "/etc/php.ini", scanDir: "/etc/php.d", fpmConf: "/etc/php-fpm.conf"})

	// Remi's parallel versions: /etc/opt/remi/php83.
	remi, _ := afero.Glob(fs, "/etc/opt/remi/php[0-9]*")
	sort.Strings(remi)
	for _, dir := range remi {
		if version, ok := versionFromDir(path.Base(dir)); ok {
			add(layout{version: version, ini: path.Join(dir, "php.ini"), scanDir: path.Join(dir, "php.d"), fpmConf: path.Join(dir, "php-fpm.conf")})
		}
	}

	// The official php container images build PHP into /usr/local.
	add(layout{ini: "/usr/local/etc/php/php.ini", scanDir: "/usr/local/etc/php/conf.d", fpmConf: "/usr/local/etc/php-fpm.conf"})
	return out
}

// Discover returns every PHP configuration on a filesystem.
func Discover(fs afero.Fs) []Config {
	var out []Config
	for _, l := range layouts(fs) {
		files, params := readIni(fs, l)
		var pools []pool
		if l.fpmConf != "" && exists(fs, l.fpmConf) {
			pools = readFpm(fs, l.fpmConf)
		}
		base := Config{Version: l.version, SAPI: l.sapi, Ini: l.ini, ScanDir: l.scanDir, Files: files, Params: params}
		if !l.fpmOnly || len(pools) == 0 {
			out = append(out, base)
		}
		for _, p := range pools {
			c := base
			c.SAPI = "fpm"
			c.Pool = p.name
			c.Files = append(slices.Clone(files), p.files...)
			c.Params = make(map[string]string, len(params)+len(p.values)+len(p.admin))
			for k, v := range params {
				c.Params[k] = v
			}
			// php_value sets the pool's value of a directive, and
			// php_admin_value one that scripts cannot change.
			for k, v := range p.values {
				c.Params[k] = v
			}
			for k, v := range p.admin {
				c.Params[k] = v
			}
			out = append(out, c)
		}
	}
	return out
}

// readIni reads a php.ini and then the .ini files of its scan directory in
// alphabetical order, as PHP does.
func readIni(fs afero.Fs, l layout) ([]string, map[string]string) {
	var files []string
	if st, err := fs.Stat(l.ini); err == nil && !st.IsDir() {
		files = append(files, l.ini)
	}
	if entries, err := afero.ReadDir(fs, l.scanDir); err == nil {
		var names []string
		for _, e := range entries {
			if !e.IsDir() && strings.HasSuffix(e.Name(), ".ini") {
				names = append(names, e.Name())
			}
		}
		sort.Strings(names)
		for _, n := range names {
			files = append(files, path.Join(l.scanDir, n))
		}
	}
	params := map[string]string{}
	for _, f := range files {
		data, err := afero.ReadFile(fs, f)
		if err != nil {
			continue
		}
		for _, e := range Parse(string(data)) {
			if !e.Conditional {
				params[e.Key] = e.Value
			}
		}
	}
	return files, params
}

type pool struct {
	name   string
	files  []string
	values map[string]string
	admin  map[string]string
}

var fpmDirective = regexp.MustCompile(`^php_(admin_)?(value|flag)\[([^\]]+)\]$`)

// readFpm reads the pools of a PHP-FPM configuration: the main file, then
// the files its include lines name, in the order PHP-FPM reads them. A pool
// set in several files, such as www in the official images' www.conf and
// zz-docker.conf, is one pool.
// fpmIncludeDepth is how many files deep PHP-FPM reads: the main file and four
// levels of includes. Past that it refuses to start.
const fpmIncludeDepth = 5

// fpmLine is one line of a PHP-FPM configuration and the file it is in.
type fpmLine struct {
	Entry
	file string
}

func readFpm(fs afero.Fs, conf string) []pool {
	// PHP-FPM reads an include where it stands, in every file it reads, so
	// the included lines come before the rest of the including file. A file
	// without a [pool] header of its own goes on in the pool that was open.
	var lines []fpmLine
	section := ""
	var walk func(f string, depth int)
	walk = func(f string, depth int) {
		if depth >= fpmIncludeDepth {
			return
		}
		data, err := afero.ReadFile(fs, f)
		if err != nil {
			return
		}
		for _, e := range Parse(string(data)) {
			if e.Section != "" {
				section = e.Section
			}
			e.Section = section
			if e.Key != "include" {
				lines = append(lines, fpmLine{Entry: e, file: f})
				continue
			}
			if e.Value == "" {
				continue
			}
			// conf, not f: PHP-FPM reads a relative include against its
			// prefix at any depth, never against the including file.
			matches, _ := afero.Glob(fs, fpmIncludePath(e.Value, conf))
			sort.Strings(matches)
			for _, m := range matches {
				walk(m, depth+1)
			}
		}
	}
	walk(conf, 0)

	var pools []*pool
	byName := map[string]*pool{}
	for _, l := range lines {
		e, f := l.Entry, l.file
		if e.Section == "" || strings.EqualFold(e.Section, "global") {
			continue
		}
		p := byName[e.Section]
		if p == nil {
			p = &pool{name: e.Section, values: map[string]string{}, admin: map[string]string{}}
			byName[e.Section] = p
			pools = append(pools, p)
		}
		if !slices.Contains(p.files, f) {
			p.files = append(p.files, f)
		}
		m := fpmDirective.FindStringSubmatch(e.Key)
		if m == nil {
			continue
		}
		if m[1] != "" {
			p.admin[m[3]] = e.Value
		} else {
			p.values[m[3]] = e.Value
		}
	}
	out := make([]pool, 0, len(pools))
	for _, p := range pools {
		out = append(out, *p)
	}
	return out
}

// fpmIncludePath is where PHP-FPM looks for an include. A relative one is read
// against its prefix: the -p flag, or else the prefix it was built with. That
// is /usr for distribution packages and /usr/local for the official image,
// told apart by where the main file is. A build with another prefix, or one
// started with -p, is not covered.
func fpmIncludePath(include, conf string) string {
	if path.IsAbs(include) {
		return include
	}
	prefix := "/usr"
	if strings.HasPrefix(conf, "/usr/local/") {
		prefix = "/usr/local"
	}
	return path.Join(prefix, include)
}
