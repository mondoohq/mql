// Copyright Mondoo, Inc. 2024, 2027
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The resource carries what discovery read: one configuration per SAPI and
// pool, each with its own typed values and distinct ids.
func TestPhpConfigsList(t *testing.T) {
	// Synthetic: a Red Hat layout whose pool turns display_errors on, so the
	// shared configuration and the pool disagree.
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/etc/php.ini", []byte("display_errors = Off\nexpose_php = On\ndisable_functions = exec, passthru\nopen_basedir = /var/www:/tmp\n"))
	writeMemFSFile(t, mockFS, "/etc/php.d/20-curl.ini", []byte("extension=curl\n"))
	writeMemFSFile(t, mockFS, "/etc/php-fpm.conf", []byte("[global]\ninclude=/etc/php-fpm.d/*.conf\n"))
	writeMemFSFile(t, mockFS, "/etc/php-fpm.d/www.conf", []byte("[www]\nphp_flag[display_errors] = on\n"))

	r := &mqlPhpConfigs{MqlRuntime: memFSRuntime(t, mockFS)}
	list, err := r.list()
	require.NoError(t, err)
	require.Len(t, list, 2)

	shared := list[0].(*mqlPhpConfig)
	assert.Equal(t, "", shared.Sapi.Data)
	assert.Equal(t, "/etc/php.ini", shared.File.Data.Path.Data)
	assert.False(t, shared.DisplayErrorsEnabled.Data)
	assert.True(t, shared.ExposePhpEnabled.Data)
	// Not set anywhere, so PHP's default applies: log_errors is off.
	assert.False(t, shared.LogErrorsEnabled.Data)
	assert.Equal(t, []any{"exec", "passthru"}, shared.DisabledFunctions.Data)
	assert.Equal(t, []any{"/var/www", "/tmp"}, shared.OpenBasedir.Data)
	assert.Equal(t, "curl", shared.Params.Data["extension"])
	require.Len(t, shared.Files.Data, 2)
	assert.Equal(t, "/etc/php.d/20-curl.ini", shared.Files.Data[1].(*mqlFile).Path.Data)

	pool := list[1].(*mqlPhpConfig)
	assert.Equal(t, "fpm", pool.Sapi.Data)
	assert.Equal(t, "www", pool.Pool.Data)
	assert.True(t, pool.DisplayErrorsEnabled.Data)
	assert.NotEqual(t, shared.__id, pool.__id)
}

// The official php images ship no php.ini: the file is absent, and every
// directive takes PHP's built-in default.
func TestPhpConfigWithoutIni(t *testing.T) {
	// Measured: php:8.3-fpm, PHP 8.3.38 printed display_errors='1' and
	// expose_php='1' with no php.ini loaded.
	mockFS := afero.NewMemMapFs()
	writeMemFSFile(t, mockFS, "/usr/local/etc/php/conf.d/docker-php-ext-sodium.ini", []byte("extension=sodium\n"))

	r := &mqlPhpConfigs{MqlRuntime: memFSRuntime(t, mockFS)}
	list, err := r.list()
	require.NoError(t, err)
	require.Len(t, list, 1)
	c := list[0].(*mqlPhpConfig)
	assert.Equal(t, "/usr/local/etc/php/php.ini", c.File.Data.Path.Data)
	assert.True(t, c.DisplayErrorsEnabled.Data)
	assert.True(t, c.ExposePhpEnabled.Data)
	assert.True(t, c.AllowUrlFopenEnabled.Data)
	assert.False(t, c.AllowUrlIncludeEnabled.Data)
	assert.Empty(t, c.DisabledFunctions.Data)
}
