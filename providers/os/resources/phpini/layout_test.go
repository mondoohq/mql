// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package phpini

import (
	"fmt"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The testdata trees are the PHP configuration files of real installs, with
// comment and blank lines removed. Each was copied out of a container after
// installing PHP from the distribution's own packages (php-fpm, php-cli),
// on 2026-12-27:
//
//	debian12   debian:12, PHP 8.2.37
//	rocky9     rockylinux:9, module php:8.2, PHP 8.2.37
//	alpine320  alpine:3.20, php83 and php83-fpm, PHP 8.3.36
//	phpfpm83   php:8.3-fpm, PHP 8.3.38, as published
//	opensuse156 opensuse/leap:15.6, php8, php8-fpm and php8-cli, PHP 8.2.30
func fixture(name string) afero.Fs {
	return afero.NewReadOnlyFs(afero.NewBasePathFs(afero.NewOsFs(), "testdata/"+name))
}

func find(t *testing.T, configs []Config, sapi, pool string) Config {
	t.Helper()
	for _, c := range configs {
		if c.SAPI == sapi && c.Pool == pool {
			return c
		}
	}
	require.Failf(t, "missing configuration", "sapi %q pool %q", sapi, pool)
	return Config{}
}

// want is what `php -r 'ini_get(...)'` printed in the container for the
// command-line SAPI, read into the typed values.
type want struct {
	displayErrors, logErrors, exposePhp, allowURLInclude, allowURLFopen bool
}

func typed(c Config) want {
	return want{
		displayErrors:   DisplayErrors(c.Value("display_errors")),
		logErrors:       Bool(c.Value("log_errors")),
		exposePhp:       Bool(c.Value("expose_php")),
		allowURLInclude: Bool(c.Value("allow_url_include")),
		allowURLFopen:   Bool(c.Value("allow_url_fopen")),
	}
}

func TestDiscoverDebian(t *testing.T) {
	// Measured: debian:12, PHP 8.2.37. `php --ini` loaded
	// /etc/php/8.2/cli/php.ini and 19 files of /etc/php/8.2/cli/conf.d.
	configs := Discover(fixture("debian12"))
	require.Len(t, configs, 2)

	cli := find(t, configs, "cli", "")
	assert.Equal(t, "8.2", cli.Version)
	assert.Equal(t, "/etc/php/8.2/cli/php.ini", cli.Ini)
	assert.Equal(t, "/etc/php/8.2/cli/conf.d", cli.ScanDir)
	require.Len(t, cli.Files, 20)
	assert.Equal(t, "/etc/php/8.2/cli/php.ini", cli.Files[0])
	assert.Equal(t, "/etc/php/8.2/cli/conf.d/10-opcache.ini", cli.Files[1])
	assert.Equal(t, "/etc/php/8.2/cli/conf.d/20-tokenizer.ini", cli.Files[19])
	// ini_get: display_errors='' log_errors='1' expose_php='1'
	// allow_url_include='' allow_url_fopen='1'
	assert.Equal(t, want{logErrors: true, exposePhp: true, allowURLFopen: true}, typed(cli))

	// The fpm directory serves PHP-FPM alone, so only its pool shows. Its
	// php.ini turns expose_php off, unlike the command line's.
	www := find(t, configs, "fpm", "www")
	assert.Equal(t, "/etc/php/8.2/fpm/php.ini", www.Ini)
	assert.Equal(t, "/etc/php/8.2/fpm/pool.d/www.conf", www.Files[len(www.Files)-1])
	assert.Equal(t, want{logErrors: true, allowURLFopen: true}, typed(www))
}

func TestDiscoverRocky(t *testing.T) {
	// Measured: rockylinux:9, PHP 8.2.37. One /etc/php.ini and /etc/php.d
	// serve every SAPI; php-fpm.conf includes /etc/php-fpm.d/*.conf.
	configs := Discover(fixture("rocky9"))
	require.Len(t, configs, 2)

	shared := find(t, configs, "", "")
	assert.Equal(t, "", shared.Version)
	assert.Equal(t, "/etc/php.ini", shared.Ini)
	assert.Len(t, shared.Files, 13)
	// ini_get: display_errors='' log_errors='1' expose_php='1'
	// allow_url_include='' allow_url_fopen='1'
	assert.Equal(t, want{logErrors: true, exposePhp: true, allowURLFopen: true}, typed(shared))

	// www.conf: php_admin_value[error_log] = /var/log/php-fpm/www-error.log
	// and php_value[session.save_path] = /var/lib/php/session.
	www := find(t, configs, "fpm", "www")
	assert.Equal(t, "/var/log/php-fpm/www-error.log", www.Params["error_log"])
	assert.Equal(t, "/var/lib/php/session", www.Params["session.save_path"])
	assert.Equal(t, "1", www.Params["log_errors"])
	assert.Equal(t, "/etc/php-fpm.d/www.conf", www.Files[len(www.Files)-1])
	// The pool's overrides stay on the pool.
	assert.NotContains(t, shared.Params, "error_log")
}

func TestDiscoverAlpine(t *testing.T) {
	// Measured: alpine:3.20, PHP 8.3.36. `php --ini` loaded /etc/php83/php.ini
	// and no additional files.
	configs := Discover(fixture("alpine320"))
	require.Len(t, configs, 2)
	shared := find(t, configs, "", "")
	assert.Equal(t, "8.3", shared.Version)
	assert.Equal(t, []string{"/etc/php83/php.ini"}, shared.Files)
	assert.Equal(t, want{logErrors: true, exposePhp: true, allowURLFopen: true}, typed(shared))
	www := find(t, configs, "fpm", "www")
	assert.Equal(t, []string{"/etc/php83/php.ini", "/etc/php83/php-fpm.d/www.conf"}, www.Files)
}

func TestDiscoverOfficialImage(t *testing.T) {
	// Measured: php:8.3-fpm, PHP 8.3.38. `php --ini` reported "Loaded
	// Configuration File: (none)" and three files of
	// /usr/local/etc/php/conf.d, and ini_get printed PHP's defaults:
	// display_errors='1' log_errors='0' expose_php='1'.
	configs := Discover(fixture("phpfpm83"))
	require.Len(t, configs, 2)

	shared := find(t, configs, "", "")
	assert.Equal(t, "/usr/local/etc/php/php.ini", shared.Ini)
	assert.Equal(t, []string{
		"/usr/local/etc/php/conf.d/docker-fpm.ini",
		"/usr/local/etc/php/conf.d/docker-php-ext-opcache.ini",
		"/usr/local/etc/php/conf.d/docker-php-ext-sodium.ini",
	}, shared.Files)
	assert.Equal(t, want{displayErrors: true, exposePhp: true, allowURLFopen: true}, typed(shared))

	// One pool, www, set in two files that PHP-FPM reads in this order.
	// zz-docker.conf names [www] too, but sets nothing in it.
	www := find(t, configs, "fpm", "www")
	assert.Equal(t, []string{
		"/usr/local/etc/php-fpm.d/docker.conf",
		"/usr/local/etc/php-fpm.d/www.conf",
	}, www.Files[len(shared.Files):])
	assert.True(t, typed(www).displayErrors)
}

func TestDiscoverSUSE(t *testing.T) {
	// Measured: opensuse/leap:15.6, PHP 8.2.30. The binaries are built with
	// --with-config-file-path=/etc/php8/cli (php-fpm: /etc/php8/fpm) and
	// --with-config-file-scan-dir=/etc/php8/conf.d; `php --ini` loaded
	// /etc/php8/cli/php.ini and ini_get printed display_errors=''
	// log_errors='1' expose_php='1' allow_url_include='' allow_url_fopen='1'.
	configs := Discover(fixture("opensuse156"))
	require.Len(t, configs, 2)

	cli := find(t, configs, "cli", "")
	assert.Equal(t, "8", cli.Version)
	assert.Equal(t, "/etc/php8/cli/php.ini", cli.Ini)
	assert.Equal(t, "/etc/php8/conf.d", cli.ScanDir)
	assert.Equal(t, want{logErrors: true, exposePhp: true, allowURLFopen: true}, typed(cli))

	www := find(t, configs, "fpm", "www")
	assert.Equal(t, []string{"/etc/php8/fpm/php.ini", "/etc/php8/fpm/php-fpm.d/www.conf"}, www.Files)
	assert.Equal(t, "/var/lib/php8/sessions", www.Params["session.save_path"])
}

func TestPoolOverrides(t *testing.T) {
	// Synthetic: a pool that turns display_errors on with php_flag and
	// expose_php off with php_admin_flag, and a second pool in the main
	// file; no target showed overrides of these directives.
	fs := afero.NewMemMapFs()
	files := map[string]string{
		"/etc/php/8.3/fpm/php.ini":       "display_errors = Off\nexpose_php = On\n",
		"/etc/php/8.3/fpm/php-fpm.conf":  "[global]\ninclude=/etc/php/8.3/fpm/pool.d/*.conf\n[admin]\nlisten = /run/admin.sock\n",
		"/etc/php/8.3/fpm/pool.d/b.conf": "[shop]\nphp_admin_flag[expose_php] = off\n",
		"/etc/php/8.3/fpm/pool.d/a.conf": "[shop]\nphp_flag[display_errors] = on\nphp_admin_flag[expose_php] = on\n",
	}
	for p, c := range files {
		require.NoError(t, afero.WriteFile(fs, p, []byte(c), 0o644))
	}
	configs := Discover(fs)
	require.Len(t, configs, 2)

	shop := find(t, configs, "fpm", "shop")
	assert.True(t, typed(shop).displayErrors)
	// b.conf is read after a.conf, so its admin flag wins.
	assert.False(t, typed(shop).exposePhp)
	assert.Equal(t, []string{"/etc/php/8.3/fpm/php.ini", "/etc/php/8.3/fpm/pool.d/a.conf", "/etc/php/8.3/fpm/pool.d/b.conf"}, shop.Files)

	admin := find(t, configs, "fpm", "admin")
	assert.False(t, typed(admin).displayErrors)
	assert.True(t, typed(admin).exposePhp)
}

func TestPoolNestedIncludes(t *testing.T) {
	// Synthetic: PHP-FPM reads an include in every file it reads and where
	// the include stands (fpm_conf_load_ini_file in php-src). Here the pool
	// file includes an overrides directory, a line after the include in
	// php-fpm.conf comes after the pool, and the overrides file has no
	// [pool] header, so it goes on in the pool that included it.
	fs := afero.NewMemMapFs()
	files := map[string]string{
		"/etc/php/8.3/fpm/php.ini":                "display_errors = Off\nexpose_php = Off\n",
		"/etc/php/8.3/fpm/php-fpm.conf":           "[global]\ninclude=/etc/php/8.3/fpm/pool.d/*.conf\n[shop]\nphp_admin_flag[expose_php] = on\n",
		"/etc/php/8.3/fpm/pool.d/shop.conf":       "[shop]\nphp_admin_flag[expose_php] = off\ninclude=/etc/php/8.3/fpm/overrides/*.conf\n",
		"/etc/php/8.3/fpm/overrides/display.conf": "php_flag[display_errors] = on\n",
	}
	for p, c := range files {
		require.NoError(t, afero.WriteFile(fs, p, []byte(c), 0o644))
	}
	configs := Discover(fs)
	require.Len(t, configs, 1)

	shop := find(t, configs, "fpm", "shop")
	assert.True(t, typed(shop).displayErrors)
	assert.True(t, typed(shop).exposePhp)
	assert.Equal(t, []string{
		"/etc/php/8.3/fpm/php.ini",
		"/etc/php/8.3/fpm/pool.d/shop.conf",
		"/etc/php/8.3/fpm/overrides/display.conf",
		"/etc/php/8.3/fpm/php-fpm.conf",
	}, shop.Files)
}

func TestPoolIncludeDepth(t *testing.T) {
	// Synthetic: PHP-FPM reads five files deep at most
	// ("failed to include more than 5 files recursively"), so a sixth level
	// is never part of the pool.
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.3/fpm/php.ini", []byte("display_errors = Off\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.3/fpm/php-fpm.conf", []byte("[shop]\nlisten = /run/shop.sock\ninclude=/etc/php/8.3/fpm/1.conf\n"), 0o644))
	for i := 1; i <= 4; i++ {
		next := fmt.Sprintf("include=/etc/php/8.3/fpm/%d.conf\n", i+1)
		require.NoError(t, afero.WriteFile(fs, fmt.Sprintf("/etc/php/8.3/fpm/%d.conf", i), []byte(next), 0o644))
	}
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.3/fpm/5.conf", []byte("php_flag[display_errors] = on\n"), 0o644))
	configs := Discover(fs)
	require.Len(t, configs, 1)
	assert.False(t, typed(find(t, configs, "fpm", "shop")).displayErrors)

	// One level less is read.
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.3/fpm/4.conf", []byte("php_flag[display_errors] = on\n"), 0o644))
	assert.True(t, typed(find(t, Discover(fs), "fpm", "shop")).displayErrors)
}

func TestFpmIncludePath(t *testing.T) {
	// Synthetic: a relative include is read against the prefix, /usr for a
	// distribution package and /usr/local for the official image.
	assert.Equal(t, "/etc/php-fpm.d/*.conf", fpmIncludePath("/etc/php-fpm.d/*.conf", "/etc/php-fpm.conf"))
	assert.Equal(t, "/usr/etc/php-fpm.d/*.conf", fpmIncludePath("etc/php-fpm.d/*.conf", "/etc/php-fpm.conf"))
	assert.Equal(t, "/usr/local/etc/php-fpm.d/*.conf", fpmIncludePath("etc/php-fpm.d/*.conf", "/usr/local/etc/php-fpm.conf"))
}

func TestDiscoverNothing(t *testing.T) {
	// Synthetic: a system without PHP has no configuration, not an empty one.
	assert.Empty(t, Discover(afero.NewMemMapFs()))
}

func TestVersionFromDir(t *testing.T) {
	// Synthetic: Alpine and Remi (php83) and SUSE (php8) directory names.
	for name, want := range map[string]string{"php83": "8.3", "php8": "8", "php74": "7.4"} {
		got, ok := versionFromDir(name)
		assert.True(t, ok, name)
		assert.Equal(t, want, got, name)
	}
	_, ok := versionFromDir("php-fpm.d")
	assert.False(t, ok)
}
