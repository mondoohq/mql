// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"os"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/inventory"
)

func readTestdata(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile("testdata/wpconfig/" + name)
	require.NoError(t, err)
	return string(data)
}

func fieldValues(fields map[string]Field) (map[string]any, map[string]error) {
	values, errs := map[string]any{}, map[string]error{}
	for k, f := range fields {
		if f.Err != nil {
			errs[k] = f.Err
			continue
		}
		values[k] = f.Value
	}
	return values, errs
}

// Measured: wp-config.php as wp config create of WP-CLI 2.x writes it, with
// --dbprefix=x7k_ and DISALLOW_FILE_EDIT and WP_DEBUG as extra PHP. The keys
// are replaced with test values.
func TestWPConfigFromWPCLI(t *testing.T) {
	cfg := parseWPConfig(readTestdata(t, "wp-cli.php"))
	cfg.file = "wp-config.php"
	assert.Empty(t, cfg.dynamic)

	values, errs := fieldValues(cfg.fields())
	assert.Empty(t, errs)
	assert.Equal(t, map[string]any{
		"debugEnabled":         false,
		"debugDisplayEnabled":  false,
		"debugLogEnabled":      false,
		"scriptDebugEnabled":   false,
		"fileEditorEnabled":    false,
		"fileModsEnabled":      true,
		"forceSslAdminEnabled": false,
		"authKeysSet":          true,
		"tablePrefix":          "x7k_",
		"coreAutoUpdate":       "minor",
	}, values)
}

// Measured: wp-config.php of the official WordPress image (wordpress:php8.3),
// as wp-env runs it, cut to WordPress's own constants and with test keys. It
// reads the keys and the table prefix from the environment and evals
// WORDPRESS_CONFIG_EXTRA, so only what it spells out is known.
func TestWPConfigFromTheOfficialImage(t *testing.T) {
	cfg := parseWPConfig(readTestdata(t, "official-image.php"))
	cfg.file = "wp-config.php"
	assert.Equal(t, "runs eval()", cfg.dynamic)

	values, errs := fieldValues(cfg.fields())
	assert.Equal(t, map[string]any{
		"debugEnabled":       true,
		"scriptDebugEnabled": true,
	}, values)
	assert.ErrorContains(t, errs["tablePrefix"], "getenv_docker")
	assert.ErrorContains(t, errs["authKeysSet"], "getenv_docker")
	// The constants it does not define may come from the eval.
	for _, f := range []string{"debugDisplayEnabled", "debugLogEnabled", "fileEditorEnabled", "fileModsEnabled", "forceSslAdminEnabled", "coreAutoUpdate"} {
		assert.ErrorContains(t, errs[f], "may define it when it runs", f)
	}
}

// Synthetic: the shapes a hand-written wp-config.php takes.
func TestWPConfigShapes(t *testing.T) {
	cfg := parseWPConfig(`<?php
// define( 'WP_DEBUG', true );
/* define( 'FORCE_SSL_ADMIN', false ); */
# define( 'SCRIPT_DEBUG', true );
define( 'FORCE_SSL_ADMIN', TRUE );
define("WP_DEBUG_LOG", "/var/log/wp/debug.log");
define( 'WP_AUTO_UPDATE_CORE', false );
const DISALLOW_FILE_MODS = 1;
if ( $_SERVER['HTTP_HOST'] === 'staging.example.com' ) {
	define( 'WP_DEBUG', true );
}
if ( WP_ENV === 'dev' ) define( 'SCRIPT_DEBUG', true );
$table_prefix  = "wp2_";
define( 'AUTH_KEY', 'a' ); define( 'SECURE_AUTH_KEY', 'b' ); define( 'LOGGED_IN_KEY', 'c' ); define( 'NONCE_KEY', 'd' );
define( 'AUTH_SALT', 'e' ); define( 'SECURE_AUTH_SALT', 'f' ); define( 'LOGGED_IN_SALT', 'g' );
define( 'NONCE_SALT', 'put your unique phrase here' );
require_once( ABSPATH . 'wp-settings.php' );
`)
	cfg.file = "wp-config.php"
	assert.Empty(t, cfg.dynamic)
	values, errs := fieldValues(cfg.fields())
	assert.Equal(t, true, values["forceSslAdminEnabled"])
	// A path is truthy: WordPress logs to it.
	assert.Equal(t, true, values["debugLogEnabled"])
	assert.Equal(t, "false", values["coreAutoUpdate"])
	assert.Equal(t, false, values["fileModsEnabled"])
	assert.Equal(t, false, values["fileEditorEnabled"])
	assert.Equal(t, "wp2_", values["tablePrefix"])
	// The sample's placeholder is not a key.
	assert.Equal(t, false, values["authKeysSet"])
	// Defined only under a condition: only PHP knows.
	assert.ErrorContains(t, errs["debugEnabled"], "under a condition")
	assert.ErrorContains(t, errs["scriptDebugEnabled"], "under a condition")
}

// Synthetic: a file that includes another one may define anything there.
func TestWPConfigInclude(t *testing.T) {
	cfg := parseWPConfig(`<?php
require __DIR__ . '/wp-config-local.php';
$table_prefix = 'wp_';
require_once ABSPATH . 'wp-settings.php';
`)
	cfg.file = "wp-config.php"
	assert.Contains(t, cfg.dynamic, "includes another file")
	_, errs := fieldValues(cfg.fields())
	assert.ErrorContains(t, errs["debugEnabled"], "may define it when it runs")
}

// Synthetic: WordPress looks for wp-config.php one directory up when that
// directory holds no WordPress of its own.
func TestWPConfigOneUp(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/srv/site/wp-config.php", []byte("<?php\n$table_prefix = 'up_';\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/srv/site/public/wp-settings.php", []byte("<?php\n"), 0o644))
	cfg, err := readWPConfig(fs, "/srv/site/public")
	require.NoError(t, err)
	assert.Equal(t, "/srv/site/wp-config.php", cfg.file)

	// Not when the directory above is another WordPress.
	require.NoError(t, afero.WriteFile(fs, "/srv/site/wp-settings.php", []byte("<?php\n"), 0o644))
	_, err = readWPConfig(fs, "/srv/site/public")
	assert.ErrorIs(t, err, errNoWPConfig)
}

// hostFS is a machine with the official image's PHP layout and a WordPress
// in /var/www/html.
func hostFS(t *testing.T, wpConfig, errorLogging string) afero.Fs {
	t.Helper()
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/var/www/html/wp-config.php", []byte(wpConfig), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/var/www/html/wp-settings.php", []byte("<?php\n"), 0o644))
	require.NoError(t, fs.MkdirAll("/usr/local/etc/php/conf.d", 0o755))
	if errorLogging != "" {
		require.NoError(t, afero.WriteFile(fs, "/usr/local/etc/php/conf.d/error-logging.ini", []byte(errorLogging), 0o644))
	}
	return fs
}

// Measured: conf.d/error-logging.ini of the official WordPress image, cut to
// its display_errors line. ini_get printed display_errors=” and
// allow_url_include='0' there, and '1' for display_errors once WordPress
// started with WP_DEBUG on.
const officialErrorLogging = "display_errors = Off\nlog_errors = On\n"

func TestHostPHPSettings(t *testing.T) {
	// WP_DEBUG off: php.ini decides.
	fs := hostFS(t, readTestdata(t, "wp-cli.php"), officialErrorLogging)
	values, errs := fieldValues(hostFields(fs, "/var/www/html", "8.3.38"))
	assert.Empty(t, errs)
	assert.Equal(t, false, values["phpDisplayErrorsEnabled"])
	assert.Equal(t, false, values["phpAllowUrlIncludeEnabled"])

	// WP_DEBUG on with WP_DEBUG_DISPLAY left at its default: WordPress turns
	// display_errors on when it starts, whatever php.ini says.
	fs = hostFS(t, "<?php\ndefine( 'WP_DEBUG', true );\n$table_prefix = 'wp_';\n", officialErrorLogging)
	values, _ = fieldValues(hostFields(fs, "/var/www/html", "8.3.38"))
	assert.Equal(t, true, values["phpDisplayErrorsEnabled"])

	// WP_DEBUG_DISPLAY false: WordPress turns it off.
	fs = hostFS(t, "<?php\ndefine( 'WP_DEBUG', true );\ndefine( 'WP_DEBUG_DISPLAY', false );\n", "display_errors = On\n")
	values, _ = fieldValues(hostFields(fs, "/var/www/html", ""))
	assert.Equal(t, false, values["phpDisplayErrorsEnabled"])

	// Without a php.ini PHP displays errors.
	fs = hostFS(t, readTestdata(t, "wp-cli.php"), "")
	values, _ = fieldValues(hostFields(fs, "/var/www/html", ""))
	assert.Equal(t, true, values["phpDisplayErrorsEnabled"])
}

// Synthetic: a .user.ini in the site's directory sets display_errors for the
// site, and it is not read.
func TestHostPerDirectorySetting(t *testing.T) {
	fs := hostFS(t, readTestdata(t, "wp-cli.php"), officialErrorLogging)
	require.NoError(t, afero.WriteFile(fs, "/var/www/html/.user.ini", []byte("display_errors = On\n"), 0o644))
	_, errs := fieldValues(hostFields(fs, "/var/www/html", ""))
	assert.ErrorContains(t, errs["phpDisplayErrorsEnabled"], ".user.ini")
}

// Synthetic: two PHP versions installed side by side, Debian style. The
// site's version picks one; without it they must agree.
func TestHostPHPVersions(t *testing.T) {
	fs := afero.NewMemMapFs()
	require.NoError(t, afero.WriteFile(fs, "/var/www/html/wp-config.php", []byte(readTestdata(t, "wp-cli.php")), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.2/fpm/php.ini", []byte("display_errors = On\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.3/fpm/php.ini", []byte("display_errors = Off\n"), 0o644))
	require.NoError(t, afero.WriteFile(fs, "/etc/php/8.3/cli/php.ini", []byte("display_errors = On\n"), 0o644))

	values, _ := fieldValues(hostFields(fs, "/var/www/html", "8.3.4"))
	assert.Equal(t, false, values["phpDisplayErrorsEnabled"])

	_, errs := fieldValues(hostFields(fs, "/var/www/html", ""))
	assert.ErrorContains(t, errs["phpDisplayErrorsEnabled"], "disagree")

	_, errs = fieldValues(hostFields(fs, "/var/www/html", "7.4.33"))
	assert.ErrorContains(t, errs["phpDisplayErrorsEnabled"], "no PHP 7.4.33 configuration")
}

// Synthetic: with a WordPress directory, the fields the API does not serve
// come from the files, and the API's values stay.
func TestLiveSiteWithItsFiles(t *testing.T) {
	f := &fakeSite{prettyPermalinks: true, apppwAvailable: true, poweredBy: "PHP/8.3.38", user: "alice", password: "pw"}
	conn := connect(t, f, f.user, f.password)
	conn.root = "/var/www/html"
	conn.hostFs = hostFS(t, readTestdata(t, "wp-cli.php"), officialErrorLogging)

	assert.Equal(t, "7.2", value(t, conn, "version"))
	assert.Equal(t, "8.3.38", value(t, conn, "phpVersion"))
	assert.Equal(t, "x7k_", value(t, conn, "tablePrefix"))
	assert.Equal(t, false, value(t, conn, "fileEditorEnabled"))
	assert.Equal(t, true, value(t, conn, "authKeysSet"))
	assert.Equal(t, false, value(t, conn, "phpDisplayErrorsEnabled"))
	// The default role lives in the database, which neither reads.
	assert.ErrorIs(t, fieldErr(t, conn, "defaultRole"), ErrNotServed)
}

func TestPathNeedsTheSite(t *testing.T) {
	_, err := NewWordpressConnection(1, &inventory.Asset{}, &inventory.Config{Options: map[string]string{OptionPath: "/var/www/html"}})
	assert.ErrorContains(t, err, "give the site's address too")
}
