// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

//go:build !windows

package runningbinaries

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/afero"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// On the scanner's own disk the check reads the real owners and modes, follows
// links, and judges by the class the kernel would pick: a user that is in the
// file's group gets the group's bits even where the world's bits are wider.
func TestOnTheLocalDiskAProcessIsFollowedToWhatItsUserCouldRead(t *testing.T) {
	root := filepath.Join(t.TempDir(), "srv")
	home := filepath.Join(root, "apache-tomcat-9.0.125")
	require.NoError(t, os.MkdirAll(filepath.Join(home, "bin"), 0o755))
	require.NoError(t, os.MkdirAll(filepath.Join(home, "lib"), 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(home, "bin", "bootstrap.jar"), manifestJar(t, tomcatBootstrapManifest), 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(home, "lib", "catalina.jar"), manifestJar(t, tomcatCatalinaManifest), 0o644))
	linkDir := t.TempDir()
	// the directories of this test are made searchable for everybody (the
	// temporary ones are private); the ones above are the test machine's
	for _, d := range []string{root, filepath.Dir(root), filepath.Dir(filepath.Dir(root)), linkDir} {
		require.NoError(t, os.Chmod(d, 0o755))
	}
	link := filepath.Join(linkDir, "current")
	require.NoError(t, os.Symlink(home, link))

	uid, gid := int64(os.Getuid()), int64(os.Getgid())
	// a user other than the owner, in the owner's group, and one in neither
	inGroup := javaCred{Known: true, Uid: uid + 1, Gid: gid}
	stranger := javaCred{Known: true, Uid: uid + 1, Gid: gid + 1}
	scan := func(c javaCred, named string) []Binary {
		return hostedJavaServers(newJavaFS(afero.NewOsFs()), []javaProc{{Pid: 1, Cred: c, Cwd: "/", Args: slicesReplace(tomcat9Args, "/opt/apache-tomcat-9.0.125", named)}})
	}
	if len(scan(inGroup, home)) != 1 {
		t.Skip("the temporary directory cannot be searched by another user of the same group")
	}
	assert.Len(t, scan(stranger, home), 1)
	assert.Len(t, scan(javaCred{Known: true, Uid: uid, Gid: gid}, home), 1)

	// 0705: the owner and the world may search it, the group may not
	require.NoError(t, os.Chmod(home, 0o705))
	assert.Empty(t, scan(inGroup, home), "the group's bits count for a member of the group")
	assert.Len(t, scan(stranger, home), 1)
	assert.Empty(t, scan(inGroup, link), "a link to it is no way around")
	require.NoError(t, os.Chmod(home, 0o755))
	assert.Len(t, scan(inGroup, link), 1, "a link to a directory the user may search is followed")

	// a file the group may not read, in a directory it may
	require.NoError(t, os.Chmod(filepath.Join(home, "lib", "catalina.jar"), 0o604))
	assert.Empty(t, scan(inGroup, home))
	assert.Len(t, scan(stranger, home), 1)
	require.NoError(t, os.Chmod(filepath.Join(home, "lib", "catalina.jar"), 0o644))

	// a link above the installation that leads into a directory the user may
	// not search
	require.NoError(t, os.Chmod(root, 0o705))
	assert.Empty(t, scan(inGroup, link), "the directories a link leads through are checked, not only the link")
	assert.Len(t, scan(stranger, link), 1)
}
