// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.mondoo.com/mql/llx"
)

// Accounts of a stock Ubuntu 24.04 host (getent passwd/group), plus deploy,
// a supplementary member of www-data.
var accessTestUsers = []accessUser{
	{uid: 0, gid: 0, name: "root"},
	{uid: 1, gid: 1, name: "daemon"},
	{uid: 33, gid: 33, name: "www-data"},
	{uid: 1000, gid: 1000, name: "deploy"},
	{uid: 65534, gid: 65534, name: "nobody"},
}

var accessTestGroups = []accessGroup{
	{gid: 0, name: "root"},
	{gid: 1, name: "daemon"},
	{gid: 33, name: "www-data", members: []string{"deploy"}},
	{gid: 1000, name: "deploy"},
	{gid: 65534, name: "nogroup"},
}

// fakeStat answers from `stat -c '%u %g %f'` lines keyed by path, plus link
// targets. A path missing from lines does not exist.
func fakeStat(lines map[string]string, targets map[string]string, denied ...string) statFunc {
	return func(paths []string) (map[string]statResult, error) {
		res := map[string]statResult{}
		for _, p := range paths {
			if p == "" {
				continue
			}
			isDenied := false
			for _, d := range denied {
				if d == p {
					isDenied = true
				}
			}
			if isDenied {
				res[p] = statErrorResult(p, "stat: cannot statx '"+p+"': Permission denied")
				continue
			}
			l, ok := lines[p]
			if !ok {
				res[p] = statErrorResult(p, "stat: cannot statx '"+p+"': No such file or directory")
				continue
			}
			n, err := parseStatFields(l, statGNU)
			if err != nil {
				return nil, err
			}
			n.path = p
			n.target = targets[p]
			res[p] = statResult{exists: true, node: n}
		}
		return res, nil
	}
}

// evalPath resolves p, attaches acls by path, and evaluates access.
func evalPath(t *testing.T, p string, stat statFunc, acls map[string]*posixACL) (writers, groups, readers []string) {
	t.Helper()
	r, err := resolvePath(p, stat)
	require.NoError(t, err)
	for ap, acl := range acls {
		require.Contains(t, r.nodes, ap)
		r.nodes[ap].acl = acl
	}
	res, err := evaluateAccess(r, accessTestUsers, accessTestGroups)
	require.NoError(t, err)
	for _, i := range res.writers {
		writers = append(writers, accessTestUsers[i].name)
	}
	for _, i := range res.writerGroups {
		groups = append(groups, accessTestGroups[i].name)
	}
	for _, i := range res.readers {
		readers = append(readers, accessTestUsers[i].name)
	}
	return writers, groups, readers
}

// Measured: Ubuntu 24.04, ext4, 2026-12-08. Every stat line below is the
// output of `stat -c '%u %g %f' -- <path>` on that host; the expected answers
// are the kernel's, read with `sudo -u <user> test -w|-r` and by moving the
// file as that user (`sudo -u <user> mv`).
var measuredStat = map[string]string{
	"/":                            "0 0 41ed",
	"/tmp":                         "0 0 43ff",
	"/tmp/mqlacc":                  "0 0 41ed",
	"/tmp/mqlacc/opt":              "0 0 41ed",
	"/tmp/mqlacc/opt/fb":           "0 33 41fd",
	"/tmp/mqlacc/opt/fb/backup.sh": "0 0 81ed",
	"/tmp/mqlacc/sticky":           "0 0 43ff",
	"/tmp/mqlacc/sticky/f":         "1 1 81a4",
	"/tmp/mqlacc/closed":           "0 0 41c0",
	"/tmp/mqlacc/closed/f":         "0 0 81b6",
	"/tmp/mqlacc/aclf":             "0 0 81a4",
	"/tmp/mqlacc/aclm":             "0 0 81b4",
	"/tmp/mqlacc/aclg":             "0 33 81a4",
	"/tmp/mqlacc/link":             "0 0 a1ff",
}

var measuredTargets = map[string]string{
	"/tmp/mqlacc/link": "/tmp/mqlacc/opt/fb/backup.sh",
}

func TestFileAccess_Measured(t *testing.T) {
	stat := fakeStat(measuredStat, measuredTargets)

	t.Run("group-writable parent directory lets its group replace the file", func(t *testing.T) {
		// Measured: `sudo -u www-data test -w backup.sh` fails, yet
		// `sudo -u www-data mv backup.sh b2` succeeds; nobody's mv is refused.
		writers, groups, readers := evalPath(t, "/tmp/mqlacc/opt/fb/backup.sh", stat, nil)
		assert.Equal(t, []string{"www-data", "deploy"}, writers)
		assert.Equal(t, []string{"www-data"}, groups)
		// Measured: `sudo -u nobody test -r backup.sh` succeeds.
		assert.Equal(t, []string{"daemon", "www-data", "deploy", "nobody"}, readers)
	})

	t.Run("sticky directory keeps others from replacing a file they do not own", func(t *testing.T) {
		// Measured: nobody's mv fails with "Operation not permitted",
		// daemon (the owner) can move it.
		writers, groups, _ := evalPath(t, "/tmp/mqlacc/sticky/f", stat, nil)
		assert.Equal(t, []string{"daemon"}, writers)
		assert.Empty(t, groups)
	})

	t.Run("no search permission on an ancestor hides a world-writable file", func(t *testing.T) {
		// Measured: `sudo -u nobody test -w closed/f` and `test -r` both fail on a 0666 file.
		writers, groups, readers := evalPath(t, "/tmp/mqlacc/closed/f", stat, nil)
		assert.Empty(t, writers)
		assert.Empty(t, groups)
		assert.Empty(t, readers)
	})

	t.Run("ACL user entry is limited by the mask", func(t *testing.T) {
		// Measured: ACL user::rw-,user:33:rw-,group::r--,mask::r--,other::r--
		// (set with setxattr, read back from system.posix_acl_access);
		// `sudo -u www-data test -w` fails, `test -r` succeeds.
		acl := &posixACL{groupObj: 4, hasMask: true, mask: 4, users: map[int64]uint8{33: 6}}
		writers, _, readers := evalPath(t, "/tmp/mqlacc/aclf", stat, map[string]*posixACL{"/tmp/mqlacc/aclf": acl})
		assert.Empty(t, writers)
		assert.Contains(t, readers, "www-data")
	})

	t.Run("ACL user entry with a writable mask grants write", func(t *testing.T) {
		// Measured: same entries with mask::rw-; stat shows the mask as the
		// group bits (0664) and `sudo -u www-data test -w` succeeds.
		acl := &posixACL{groupObj: 4, hasMask: true, mask: 6, users: map[int64]uint8{33: 6}}
		writers, groups, _ := evalPath(t, "/tmp/mqlacc/aclm", stat, map[string]*posixACL{"/tmp/mqlacc/aclm": acl})
		assert.Equal(t, []string{"www-data"}, writers)
		assert.Empty(t, groups)
	})

	t.Run("owning group and named group entries are limited by the mask", func(t *testing.T) {
		// Measured: owner root:www-data, ACL group::rw-,group:65534:rw-,mask::r--;
		// neither www-data nor nobody can write.
		acl := &posixACL{groupObj: 6, hasMask: true, mask: 4, groups: map[int64]uint8{65534: 6}}
		writers, groups, _ := evalPath(t, "/tmp/mqlacc/aclg", stat, map[string]*posixACL{"/tmp/mqlacc/aclg": acl})
		assert.Empty(t, writers)
		assert.Empty(t, groups)
	})

	t.Run("symlink: who can replace the target can change what the link reads", func(t *testing.T) {
		// Measured: /tmp/mqlacc/link -> /tmp/mqlacc/opt/fb/backup.sh (readlink).
		writers, groups, _ := evalPath(t, "/tmp/mqlacc/link", stat, nil)
		assert.Equal(t, []string{"www-data", "deploy"}, writers)
		assert.Equal(t, []string{"www-data"}, groups)
	})
}

func TestFileAccess_Synthetic(t *testing.T) {
	t.Run("owner of an ancestor directory can replace the file", func(t *testing.T) {
		// Synthetic: /srv/app 0555 deploy (no write bit: only ownership lets deploy chmod and replace), /srv/app/run.sh 0755 root.
		stat := fakeStat(map[string]string{
			"/":               "0 0 41ed",
			"/srv":            "0 0 41ed",
			"/srv/app":        "1000 1000 416d",
			"/srv/app/run.sh": "0 0 81ed",
		}, nil)
		writers, groups, _ := evalPath(t, "/srv/app/run.sh", stat, nil)
		assert.Equal(t, []string{"deploy"}, writers)
		assert.Empty(t, groups)
	})

	t.Run("owner of an unsearchable ancestor can still reach the file", func(t *testing.T) {
		// Synthetic: /srv/app 0000 owned by deploy; the owner can chmod it back.
		stat := fakeStat(map[string]string{
			"/":             "0 0 41ed",
			"/srv":          "0 0 41ed",
			"/srv/app":      "1000 1000 4000",
			"/srv/app/conf": "0 0 81b6",
		}, nil)
		writers, _, readers := evalPath(t, "/srv/app/conf", stat, nil)
		assert.Equal(t, []string{"deploy"}, writers)
		assert.Equal(t, []string{"deploy"}, readers)
	})

	t.Run("uid 0 is never listed", func(t *testing.T) {
		// Synthetic: a 0666 file in a 0755 tree.
		stat := fakeStat(map[string]string{
			"/":     "0 0 41ed",
			"/data": "0 0 81b6",
		}, nil)
		writers, _, readers := evalPath(t, "/data", stat, nil)
		assert.NotContains(t, writers, "root")
		assert.NotContains(t, readers, "root")
		assert.Equal(t, []string{"daemon", "www-data", "deploy", "nobody"}, writers)
	})

	t.Run("a matching group without the permission does not fall through to other", func(t *testing.T) {
		// Synthetic: 0604 root:www-data; members of www-data cannot read, others can.
		stat := fakeStat(map[string]string{
			"/":  "0 0 41ed",
			"/f": "0 33 8184",
		}, nil)
		_, _, readers := evalPath(t, "/f", stat, nil)
		assert.Equal(t, []string{"daemon", "nobody"}, readers)
	})

	t.Run("with an ACL the owning group is decided by its group entry, not the mode's group bits", func(t *testing.T) {
		// Synthetic: mode 0664 root:www-data where 06 in the group bits is the
		// mask; group::r-- so www-data members cannot write, user:1:rw- can.
		stat := fakeStat(map[string]string{
			"/":  "0 0 41ed",
			"/f": "0 33 81b4",
		}, nil)
		acl := &posixACL{groupObj: 4, hasMask: true, mask: 6, users: map[int64]uint8{1: 6}}
		writers, groups, _ := evalPath(t, "/f", stat, map[string]*posixACL{"/f": acl})
		assert.Equal(t, []string{"daemon"}, writers)
		assert.Empty(t, groups)
	})

	t.Run("named group ACL entry lists the group", func(t *testing.T) {
		// Synthetic: 0644 root:root plus group:1000:rw-, mask::rw-.
		stat := fakeStat(map[string]string{
			"/":  "0 0 41ed",
			"/f": "0 0 81b4",
		}, nil)
		acl := &posixACL{groupObj: 4, hasMask: true, mask: 6, groups: map[int64]uint8{1000: 6}}
		writers, groups, _ := evalPath(t, "/f", stat, map[string]*posixACL{"/f": acl})
		assert.Equal(t, []string{"deploy"}, writers)
		assert.Equal(t, []string{"deploy"}, groups)
	})

	t.Run("symlink into a user's home makes that user a writer", func(t *testing.T) {
		// Synthetic: /etc/cron.daily/x -> /home/u/x, /home/u owned by deploy.
		stat := fakeStat(map[string]string{
			"/":                 "0 0 41ed",
			"/etc":              "0 0 41ed",
			"/etc/cron.daily":   "0 0 41ed",
			"/etc/cron.daily/x": "0 0 a1ff",
			"/home":             "0 0 41ed",
			"/home/u":           "1000 1000 41c0",
			"/home/u/x":         "0 0 81ed",
		}, map[string]string{"/etc/cron.daily/x": "../../home/u/x"})
		writers, _, readers := evalPath(t, "/etc/cron.daily/x", stat, nil)
		assert.Equal(t, []string{"deploy"}, writers)
		assert.Equal(t, []string{"deploy"}, readers)
	})

	t.Run("a link in a writable directory can be replaced by that directory's group", func(t *testing.T) {
		// Synthetic: /opt/l (in 0775 root:www-data) -> /usr/bin/tool (root, 0755 tree).
		stat := fakeStat(map[string]string{
			"/":             "0 0 41ed",
			"/opt":          "0 33 41fd",
			"/opt/l":        "0 0 a1ff",
			"/usr":          "0 0 41ed",
			"/usr/bin":      "0 0 41ed",
			"/usr/bin/tool": "0 0 81ed",
		}, map[string]string{"/opt/l": "/usr/bin/tool"})
		writers, groups, _ := evalPath(t, "/opt/l", stat, nil)
		assert.Equal(t, []string{"www-data", "deploy"}, writers)
		assert.Equal(t, []string{"www-data"}, groups)
	})

	t.Run("an absent file is writable by who can create it, readable by nobody", func(t *testing.T) {
		// Synthetic: /opt/fb 0775 root:www-data without backup.sh.
		stat := fakeStat(map[string]string{
			"/":       "0 0 41ed",
			"/opt":    "0 0 41ed",
			"/opt/fb": "0 33 41fd",
		}, nil)
		writers, groups, readers := evalPath(t, "/opt/fb/missing/backup.sh", stat, nil)
		assert.Equal(t, []string{"www-data", "deploy"}, writers)
		assert.Equal(t, []string{"www-data"}, groups)
		assert.Empty(t, readers)
	})

	t.Run("a sticky directory does not stop creating a missing file", func(t *testing.T) {
		// Synthetic: /tmp 1777 without the file.
		stat := fakeStat(map[string]string{
			"/":    "0 0 41ed",
			"/tmp": "0 0 43ff",
		}, nil)
		writers, _, _ := evalPath(t, "/tmp/x", stat, nil)
		assert.Equal(t, []string{"daemon", "www-data", "deploy", "nobody"}, writers)
	})
}

func TestFileAccess_Errors(t *testing.T) {
	t.Run("symlink loop", func(t *testing.T) {
		// Synthetic: /a -> /b, /b -> /a.
		stat := fakeStat(map[string]string{"/": "0 0 41ed", "/a": "0 0 a1ff", "/b": "0 0 a1ff"},
			map[string]string{"/a": "/b", "/b": "/a"})
		_, err := resolvePath("/a", stat)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrMalformedData), err)
	})

	t.Run("unreadable chain node is forbidden", func(t *testing.T) {
		// Synthetic: stat refuses /root/x.
		stat := fakeStat(map[string]string{"/": "0 0 41ed", "/root": "0 0 41c0"}, nil, "/root/x")
		_, err := resolvePath("/root/x", stat)
		require.Error(t, err)
		assert.True(t, errors.Is(err, llx.ErrForbidden), err)
	})

	t.Run("a group with unknown members that owns a node", func(t *testing.T) {
		// Synthetic: the group list could not read www-data's members.
		stat := fakeStat(map[string]string{"/": "0 0 41ed", "/f": "0 33 81b4"}, nil)
		r, err := resolvePath("/f", stat)
		require.NoError(t, err)
		groups := []accessGroup{{gid: 33, name: "www-data", membersUnknown: true}}
		_, err = evaluateAccess(r, accessTestUsers, groups)
		assert.ErrorContains(t, err, "www-data")
	})

	t.Run("a group with unknown members that no node names is ignored", func(t *testing.T) {
		// Synthetic.
		stat := fakeStat(map[string]string{"/": "0 0 41ed", "/f": "0 0 81a4"}, nil)
		r, err := resolvePath("/f", stat)
		require.NoError(t, err)
		groups := []accessGroup{{gid: 33, name: "www-data", membersUnknown: true}}
		_, err = evaluateAccess(r, accessTestUsers, groups)
		assert.NoError(t, err)
	})

	t.Run("relative path", func(t *testing.T) {
		_, err := resolvePath("etc/passwd", fakeStat(nil, nil))
		assert.Error(t, err)
	})
}

func TestParseStatOutput(t *testing.T) {
	// Measured: the GNU line format of `stat -c '%u %g %f'` on Ubuntu 24.04;
	// the error text is GNU stat's. Synthetic: the BSD octal line (`stat -f
	// '%u %g %Op'` format; no macOS host was available).
	out := "ok\t0 33 41fd\n" +
		"ok\t0 0 a1ff\t/tmp/mqlacc/opt/fb/backup.sh\n" +
		"err\tstat: cannot statx '/nope': No such file or directory\n" +
		"err\tstat: cannot statx '/root/x': Permission denied\n"
	res, err := parseStatOutput(out, []string{"/fb", "/link", "/nope", "/root/x"}, statGNU)
	require.NoError(t, err)
	assert.True(t, res["/fb"].node.isDir)
	assert.Equal(t, uint32(0o775), res["/fb"].node.mode)
	assert.Equal(t, int64(33), res["/fb"].node.gid)
	assert.True(t, res["/link"].node.isSymlink)
	assert.Equal(t, "/tmp/mqlacc/opt/fb/backup.sh", res["/link"].node.target)
	assert.False(t, res["/nope"].exists)
	assert.NoError(t, res["/nope"].err)
	assert.True(t, errors.Is(res["/root/x"].err, llx.ErrForbidden))

	bsd, err := parseStatOutput("ok\t501 20 41777\n", []string{"/tmp"}, statBSD)
	require.NoError(t, err)
	assert.True(t, bsd["/tmp"].node.isDir)
	assert.Equal(t, uint32(0o1777), bsd["/tmp"].node.mode)

	_, err = parseStatOutput("ok\t0 0 41ed\n", []string{"/a", "/b"}, statGNU)
	assert.True(t, errors.Is(err, llx.ErrMalformedData), "a missing line must not read as a result")
}

func TestStatScriptQuotesPaths(t *testing.T) {
	// Synthetic: a path with a quote and a space reaches the script as one argument.
	s := statScript([]string{"/a b/it's"}, statGNU)
	assert.True(t, strings.HasPrefix(s, `set -- '/a b/it'\''s'`), s)
	assert.Contains(t, s, `stat -c '%u %g %f'`)
	assert.Contains(t, statScript([]string{"/"}, statBSD), `stat -f '%u %g %Op'`)
}

func TestParseGetfacl(t *testing.T) {
	// Synthetic: the layout of `getfacl -n -p --skip-base` (acl 2.3) for the
	// ACLs measured above; getfacl was not installed on the measuring host.
	out := `# file: /tmp/mqlacc/aclf
# owner: 0
# group: 0
user::rw-
user:33:rw-			#effective:r--
group::r--
mask::r--
other::r--

# file: /tmp/dir\040x
# owner: 0
# group: 0
# flags: -s-
user::rwx
group::r-x
group:65534:rwx
mask::rwx
other::r-x
default:user::rwx
default:user:33:rwx
default:group::r-x
default:mask::rwx
default:other::r-x

`
	acls, err := parseGetfacl(out)
	require.NoError(t, err)
	require.Len(t, acls, 2)

	f := acls["/tmp/mqlacc/aclf"]
	require.NotNil(t, f)
	assert.Equal(t, uint8(6), f.users[33], "the entry's own permission, not the effective one")
	assert.True(t, f.hasMask)
	assert.Equal(t, uint8(4), f.mask)
	assert.Equal(t, uint8(4), f.groupObj)

	d := acls["/tmp/dir x"]
	require.NotNil(t, d, "octal escapes in the file name are decoded")
	assert.Equal(t, uint8(7), d.groups[65534])
	assert.Empty(t, d.users, "default entries are not access entries")

	_, err = parseGetfacl("# file: /x\nuser::rw-\nmask::r--\nother::r--\n")
	assert.Error(t, err, "an ACL without group:: cannot be evaluated")
	_, err = parseGetfacl("# file: /x\nuser:bob:rw-\ngroup::r--\n")
	assert.Error(t, err, "a non-numeric qualifier means -n was not honoured")
}

func TestParseLsModes(t *testing.T) {
	// Measured: GNU coreutils 9.4 `ls -ld` mode strings on Ubuntu 24.04 for a
	// file with an ACL (-rw-r--r--+) and without (drwxr-xr-x).
	paths := []string{"/tmp/mqlacc", "/tmp/mqlacc/aclf"}
	p, trusted, err := parseLsModes("gnu\ndrwxr-xr-x \n-rw-r--r--+\n", paths)
	require.NoError(t, err)
	assert.True(t, trusted)
	assert.Equal(t, "/tmp/mqlacc/aclf", p)

	p, trusted, err = parseLsModes("gnu\ndrwxr-xr-x \n-rw-r--r-- \n", paths)
	require.NoError(t, err)
	assert.True(t, trusted)
	assert.Empty(t, p)

	// Synthetic: BusyBox ls prints no marker at all.
	_, trusted, err = parseLsModes("other\ndrwxr-xr-x \n-rw-r--r-- \n", paths)
	require.NoError(t, err)
	assert.False(t, trusted)
}

// fakeRun answers scripts by their first word.
func fakeRun(answers map[string]func(script string) (string, string, int64)) runFunc {
	return func(script string) (string, string, int64, error) {
		for prefix, f := range answers {
			if strings.HasPrefix(script, prefix) || strings.Contains(script, "\n"+prefix) {
				out, errOut, exit := f(script)
				return out, errOut, exit, nil
			}
		}
		return "", "", 0, fmt.Errorf("unexpected script %q", script)
	}
}

func TestReadACLs(t *testing.T) {
	stat := fakeStat(measuredStat, nil)
	resolve := func(t *testing.T) *pathResolution {
		r, err := resolvePath("/tmp/mqlacc/aclf", stat)
		require.NoError(t, err)
		return r
	}
	notInstalled := func(string) (string, string, int64) {
		return "", "sh: 1: getfacl: not found\n", 127
	}

	t.Run("getfacl output is attached to its node", func(t *testing.T) {
		// Synthetic layout, measured entries (see TestParseGetfacl).
		r := resolve(t)
		a := &accessReader{getfacl: true, run: fakeRun(map[string]func(string) (string, string, int64){
			"getfacl": func(string) (string, string, int64) {
				return "# file: /tmp/mqlacc/aclf\nuser::rw-\nuser:33:rw-\ngroup::r--\nmask::r--\nother::r--\n\n", "", 0
			},
		})}
		require.NoError(t, a.readACLs(r))
		require.NotNil(t, r.nodes["/tmp/mqlacc/aclf"].acl)
		assert.Nil(t, r.nodes["/tmp"].acl)
	})

	t.Run("getfacl missing and ls shows an ACL: error, not a result", func(t *testing.T) {
		// Measured: ls -ld mode strings for these paths on Ubuntu 24.04.
		r := resolve(t)
		a := &accessReader{getfacl: true, run: fakeRun(map[string]func(string) (string, string, int64){
			"getfacl": notInstalled,
			"set --": func(string) (string, string, int64) {
				return "gnu\ndrwxr-xr-x \ndrwxrwxrwt \ndrwxr-xr-x \n-rw-r--r--+\n", "", 0
			},
		})}
		err := a.readACLs(r)
		assert.ErrorContains(t, err, "/tmp/mqlacc/aclf")
		assert.ErrorContains(t, err, "getfacl not installed")
	})

	t.Run("getfacl missing and GNU ls shows no ACL: no ACLs", func(t *testing.T) {
		// Synthetic.
		r := resolve(t)
		a := &accessReader{getfacl: true, run: fakeRun(map[string]func(string) (string, string, int64){
			"getfacl": notInstalled,
			"set --": func(string) (string, string, int64) {
				return "gnu\ndrwxr-xr-x \ndrwxrwxrwt \ndrwxr-xr-x \n-rw-r--r-- \n", "", 0
			},
		})}
		assert.NoError(t, a.readACLs(r))
	})

	t.Run("getfacl missing and an ls that cannot show ACLs: error", func(t *testing.T) {
		// Synthetic: BusyBox.
		r := resolve(t)
		a := &accessReader{getfacl: true, run: fakeRun(map[string]func(string) (string, string, int64){
			"getfacl": notInstalled,
			"set --": func(string) (string, string, int64) {
				return "other\ndrwxr-xr-x \ndrwxrwxrwt \ndrwxr-xr-x \n-rw-r--r-- \n", "", 0
			},
		})}
		assert.Error(t, a.readACLs(r))
	})

	t.Run("getfacl refused", func(t *testing.T) {
		// Synthetic.
		r := resolve(t)
		a := &accessReader{getfacl: true, run: fakeRun(map[string]func(string) (string, string, int64){
			"getfacl": func(string) (string, string, int64) {
				return "", "getfacl: /tmp/mqlacc/aclf: Permission denied\n", 1
			},
		})}
		err := a.readACLs(r)
		assert.True(t, errors.Is(err, llx.ErrForbidden), err)
	})
}

func TestParseMacACLs(t *testing.T) {
	// Synthetic: the `ls -lde` layout of macOS; no macOS host was available.
	paths := []string{"/Users/u", "/Users/u/x"}
	denyOnly := "--mql--\ndrwxr-xr-x+ 12 u  staff  384 Dec  8 10:00 /Users/u\n 0: group:everyone deny delete\n" +
		"--mql--\n-rw-r--r--  1 u  staff  0 Dec  8 10:00 /Users/u/x\n"
	assert.NoError(t, parseMacACLs(denyOnly, paths))

	allow := "--mql--\ndrwxr-xr-x+ 12 u  staff  384 Dec  8 10:00 /Users/u\n 0: user:bob allow write\n" +
		"--mql--\n-rw-r--r--  1 u  staff  0 Dec  8 10:00 /Users/u/x\n"
	assert.ErrorContains(t, parseMacACLs(allow, paths), "/Users/u")

	assert.Error(t, parseMacACLs("--mql--\nls: x: No such file\nERR\n--mql--\n-rw\n", paths))
}
