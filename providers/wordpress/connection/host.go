// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"errors"
	"fmt"
	"path"
	"strings"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers/os/resources/phpini"
)

// hostFields reads what the site's files decide: the constants of
// wp-config.php, and the PHP settings of the configurations PHP could serve
// the site with. phpVersion, when known, narrows those to the version the
// site runs.
func hostFields(fs afero.Fs, root, phpVersion string) map[string]Field {
	out := map[string]Field{}
	cfg, err := readWPConfig(fs, root)
	if err != nil {
		for _, f := range wpConfigFields {
			out[f] = Field{Err: err}
		}
	} else {
		for f, v := range cfg.fields() {
			out[f] = v
		}
	}

	configs, err := phpConfigs(fs, phpVersion)
	if err != nil {
		out["phpDisplayErrorsEnabled"] = Field{Err: err}
		out["phpAllowUrlIncludeEnabled"] = Field{Err: err}
		return out
	}
	out["phpAllowUrlIncludeEnabled"] = agree(configs, "allow_url_include", phpini.Bool)

	// display_errors can also be set per directory, and WordPress itself
	// sets it when it starts.
	display := agree(configs, "display_errors", phpini.DisplayErrors)
	if file := perDirectory(fs, root, "display_errors"); file != "" {
		display = Field{Err: fmt.Errorf("%s sets display_errors for the site's directory, which is not read", file)}
	}
	if cfg != nil {
		value, set, err := cfg.displayOverride()
		switch {
		case err != nil:
			display = Field{Err: fmt.Errorf("WordPress may set display_errors when it starts: %w", err)}
		case set:
			display = Field{Value: value}
		}
	}
	out["phpDisplayErrorsEnabled"] = display
	return out
}

// wpConfigFields are the wordpress fields wp-config.php decides.
var wpConfigFields = []string{
	"debugEnabled", "debugDisplayEnabled", "debugLogEnabled", "scriptDebugEnabled",
	"fileEditorEnabled", "fileModsEnabled", "forceSslAdminEnabled", "authKeysSet",
	"tablePrefix", "coreAutoUpdate",
}

// webSAPIs are the SAPIs a web server runs PHP with. A configuration shared
// by every SAPI has none.
var webSAPIs = map[string]bool{"": true, "apache2": true, "fpm": true, "cgi": true}

// phpConfigs returns the PHP configurations that could serve the site: those
// of a web SAPI, of the site's PHP version when it is known.
func phpConfigs(fs afero.Fs, phpVersion string) ([]phpini.Config, error) {
	var out []phpini.Config
	for _, c := range phpini.Discover(fs) {
		if !webSAPIs[c.SAPI] {
			continue
		}
		if phpVersion != "" && c.Version != "" && phpVersion != c.Version && !strings.HasPrefix(phpVersion, c.Version+".") {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		if phpVersion != "" {
			return nil, llx.NotFound(fmt.Errorf("no PHP %s configuration for a web server on this machine", phpVersion))
		}
		return nil, llx.NotFound(errors.New("no PHP configuration for a web server on this machine"))
	}
	return out, nil
}

// agree reads one setting from every configuration that could serve the
// site. It has a value only when they all agree on it.
func agree(configs []phpini.Config, key string, parse func(string) bool) Field {
	first := parse(configs[0].Value(key))
	for _, c := range configs[1:] {
		if parse(c.Value(key)) != first {
			return Field{Err: fmt.Errorf("the PHP configurations that could serve the site disagree on %s: %s and %s", key, describe(configs[0]), describe(c))}
		}
	}
	return Field{Value: first}
}

func describe(c phpini.Config) string {
	s := c.Ini
	if c.SAPI != "" {
		s += " (" + c.SAPI
		if c.Pool != "" {
			s += " pool " + c.Pool
		}
		s += ")"
	}
	return s
}

// perDirectory returns the file in the site's directory that sets a PHP
// setting for it, .user.ini for FPM and CGI or .htaccess for Apache, or "".
func perDirectory(fs afero.Fs, root, key string) string {
	if data, err := afero.ReadFile(fs, path.Join(root, ".user.ini")); err == nil {
		for _, e := range phpini.Parse(string(data)) {
			if e.Key == key {
				return path.Join(root, ".user.ini")
			}
		}
	}
	if data, err := afero.ReadFile(fs, path.Join(root, ".htaccess")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && strings.HasPrefix(strings.ToLower(f[0]), "php_") && f[1] == key {
				return path.Join(root, ".htaccess")
			}
		}
	}
	return ""
}
