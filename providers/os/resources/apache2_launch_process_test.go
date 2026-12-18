// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/mock"
	"go.mondoo.com/mql/providers/os/connection/tar"
	"go.mondoo.com/mql/providers/os/resources/serverlaunch"
)

// /proc of the official httpd image started with
// `httpd-foreground -f /opt/alt/httpd.conf -D C3FLAG`: pid 1 is the master,
// the others its workers.
var httpdImageProc = map[string]string{
	"/proc/1/cmdline": "httpd\x00-DFOREGROUND\x00-f\x00/opt/alt/httpd.conf\x00-D\x00C3FLAG\x00",
	"/proc/1/stat":    "1 (httpd) S 0 1 1 0 -1",
	"/proc/8/cmdline": "httpd\x00-DFOREGROUND\x00-f\x00/opt/alt/httpd.conf\x00-D\x00C3FLAG\x00",
	"/proc/8/stat":    "8 (httpd) S 1 1 1 0 -1",
}

// The alternate configuration turns ServerSignature on only under the -D
// parameter the server is started with; the decoys at the default paths
// turn it off.
var httpdLaunchFiles = map[string]string{
	"/opt/alt/httpd.conf":                "ServerRoot \"/usr/local/apache2\"\n<IfDefine C3FLAG>\nServerSignature On\n</IfDefine>\n",
	"/usr/local/apache2/conf/httpd.conf": "ServerRoot \"/usr/local/apache2\"\nServerSignature Off\n",
	"/etc/apache2/apache2.conf":          "ServerSignature Off\n",
}

func apacheConfOf(t *testing.T, rt *plugin.Runtime) *mqlApache2Conf {
	t.Helper()
	res, err := NewResource(rt, "apache2.conf", nil)
	require.NoError(t, err)
	return res.(*mqlApache2Conf)
}

func assertHttpdAltLaunch(t *testing.T, conf *mqlApache2Conf) {
	t.Helper()
	file := conf.GetFile()
	require.NoError(t, file.Error)
	assert.Equal(t, "/opt/alt/httpd.conf", file.Data.Path.Data)
	sig := conf.GetServerSignature()
	require.NoError(t, sig.Error)
	assert.Equal(t, "On", sig.Data)
}

func TestApacheConfFollowsLaunch(t *testing.T) {
	t.Run("the image's pid file", func(t *testing.T) {
		files := mergeFiles(httpdImageProc, httpdLaunchFiles, map[string]string{apacheImagePidFile: "1\n"})
		assertHttpdAltLaunch(t, apacheConfOf(t, newLaunchRuntime(t, files, map[string]*mock.Command{"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": {ExitStatus: 1}}, nil)))
	})

	t.Run("no pid file: the master in /proc", func(t *testing.T) {
		files := mergeFiles(httpdImageProc, httpdLaunchFiles, map[string]string{"/proc/1/status": "Name:\thttpd\nUid:\t0\t0\t0\t0\n"})
		assertHttpdAltLaunch(t, apacheConfOf(t, newLaunchRuntime(t, files, map[string]*mock.Command{
			"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": {Stdout: "1\n8\n"},
			"id -u": {Stdout: "0\n"},
		}, nil)))
	})

	// Synthetic: another user (uid 1000) runs httpd with its own -f, and a
	// root scan must not read that file as the server's configuration.
	// Fails if effectiveLaunch takes a running master's command line
	// without trusting the process.
	t.Run("no pid file: another user's httpd in /proc is not followed", func(t *testing.T) {
		files := mergeFiles(httpdImageProc, httpdLaunchFiles, map[string]string{"/proc/1/status": "Name:\thttpd\nUid:\t1000\t1000\t1000\t1000\n"})
		conf := apacheConfOf(t, newLaunchRuntime(t, files, map[string]*mock.Command{
			"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": {Stdout: "1\n8\n"},
			"id -u": {Stdout: "0\n"},
		}, nil))
		file := conf.GetFile()
		require.NoError(t, file.Error)
		assert.Equal(t, "/etc/apache2/apache2.conf", file.Data.Path.Data)
	})

	t.Run("the image's Cmd through httpd-foreground", func(t *testing.T) {
		image := &tar.ImageConfig{Cmd: []string{"httpd-foreground", "-f", "/opt/alt/httpd.conf", "-D", "C3FLAG"}, WorkingDir: "/usr/local/apache2"}
		assertHttpdAltLaunch(t, apacheConfOf(t, newLaunchRuntime(t, httpdLaunchFiles, nil, image)))
	})

	t.Run("httpd-foreground passes FOREGROUND", func(t *testing.T) {
		l := apacheFoundLaunch([]serverLaunch{{Argv: []string{"httpd-foreground"}}})
		require.NotNil(t, l)
		assert.Equal(t, []string{"FOREGROUND"}, l.Defines)
		assert.Nil(t, apacheFoundLaunch(nil))
	})
}

// homebrewHttpdBinary holds the strings the version and layout are read
// from in Homebrew's httpd 2.4.70 binary; appleHttpdBinary those of the
// stock /usr/sbin/httpd every Mac ships.
// Synthetic binaries, built from `httpd -V` of each on a macOS 27.2 VM,
// 2026-12-05.
const (
	homebrewHttpdBinary = "\x00Apache/2.4.70 (Unix)\x00 -D HTTPD_ROOT=\"/opt/homebrew/Cellar/httpd/2.4.70\"\x00 -D SERVER_CONFIG_FILE=\"/opt/homebrew/etc/httpd/httpd.conf\"\x00"
	appleHttpdBinary    = "\x00Apache/2.4.67 (Unix)\x00 -D HTTPD_ROOT=\"/usr\"\x00 -D SERVER_CONFIG_FILE=\"/private/etc/apache2/httpd.conf\"\x00"
)

// A Mac running Homebrew's httpd also has Apple's stock httpd and its unused
// configuration. The running master's binary names the configuration and
// the version. Measured: ServerRoot and Listen of both httpd.conf files on a
// macOS 27.2 VM, 2026-12-05.
// Fails if file() goes to the platform path before the running binary's
// layout, or version() asks the well-known binaries first.
func TestApacheConfFollowsRunningBinaryMacos(t *testing.T) {
	files := map[string]string{
		"/opt/homebrew/opt/httpd/bin/httpd":  homebrewHttpdBinary,
		"/usr/sbin/httpd":                    appleHttpdBinary,
		"/opt/homebrew/etc/httpd/httpd.conf": "ServerRoot \"/opt/homebrew/opt/httpd\"\nListen 8080\n",
		"/etc/apache2/httpd.conf":            "ServerRoot \"/usr\"\nListen 80\n",
	}
	rt, _ := macosRuntime(t, files, nil, map[string]string{
		"pgrep -x 'httpd|apache2|httpd-prefork|httpd-worker|httpd-event'": "3247\n3313\n3314\n",
		serverlaunch.PsCommand: macosPs,
	})

	conf := apacheConfOf(t, rt)
	file := conf.GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/opt/homebrew/etc/httpd/httpd.conf", file.Data.Path.Data)
	params := conf.GetParams()
	require.NoError(t, params.Error)
	assert.Equal(t, "8080", params.Data["Listen"])

	res, err := NewResource(rt, "apache2", nil)
	require.NoError(t, err)
	v := res.(*mqlApache2).GetVersion()
	require.NoError(t, v.Error)
	assert.Equal(t, "2.4.70", v.Data)
}

// Without a running httpd, Apple's stock configuration is still the one read.
// Synthetic: nothing runs.
func TestApacheConfMacosNothingRunning(t *testing.T) {
	files := map[string]string{
		"/usr/sbin/httpd":         appleHttpdBinary,
		"/etc/apache2/httpd.conf": "ServerRoot \"/usr\"\nListen 80\n",
	}
	rt, _ := macosRuntime(t, files, nil, map[string]string{serverlaunch.PsCommand: "    1     0 /sbin/launchd\n"})
	file := apacheConfOf(t, rt).GetFile()
	require.NoError(t, file.Error)
	require.NotNil(t, file.Data)
	assert.Equal(t, "/etc/apache2/httpd.conf", file.Data.Path.Data)
}

// Synthetic: a master started through the PATH, or an image's, names no
// binary to read.
func TestApacheRunningBinary(t *testing.T) {
	assert.Equal(t, "/opt/homebrew/opt/httpd/bin/httpd", apacheRunningBinary([]serverLaunch{{Source: serverLaunchProcess, Argv: []string{"/opt/homebrew/opt/httpd/bin/httpd", "-D", "FOREGROUND"}}}))
	assert.Equal(t, "", apacheRunningBinary([]serverLaunch{{Source: serverLaunchProcess, Argv: []string{"httpd", "-k", "start"}}}))
	assert.Equal(t, "", apacheRunningBinary([]serverLaunch{{Source: serverLaunchImage, Argv: []string{"/usr/local/bin/httpd"}}}))
	assert.Equal(t, "", apacheRunningBinary(nil))
}
