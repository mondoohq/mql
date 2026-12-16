// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"fmt"
	"math"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
)

// file.writableBy, file.writableByGroups, file.writableByOthers, file.readableBy,
// file.readableByGroups and file.readableByOthers.
//
// Who can change a file's content is decided by more than the file's own mode:
// anyone who can replace the file, or any directory above it, controls what the
// path holds. The evaluation reads the path's chain (every directory from / to
// the file, following symbolic links, plus each link) with one stat per node
// and the POSIX ACLs of those nodes, both through commands on the asset, and
// then applies the kernel's access check to every user.

// Permission bits as the kernel requests them.
const (
	permRead  uint8 = 4
	permWrite uint8 = 2
	permExec  uint8 = 1
)

// maxAccessSymlinkHops is the kernel's limit (MAXSYMLINKS) on links followed while
// resolving one path.
const maxAccessSymlinkHops = 40

// noUID is a uid no file and no account carries. A group's hypothetical member
// has it, so it never matches an owner or a named-user ACL entry.
const noUID = int64(math.MinInt64)

// Unix file type bits of st_mode.
const (
	sIFMT  = 0o170000
	sIFDIR = 0o040000
	sIFLNK = 0o120000
)

// posixACL is the access ACL of a node that has an extended ACL. The owner
// and other entries equal the mode's owner and other bits, which the kernel
// keeps in sync, so they are read from the mode. With an extended ACL the
// mode's group bits hold the mask, so the owning group's entry is kept here.
type posixACL struct {
	groupObj uint8
	hasMask  bool
	mask     uint8
	users    map[int64]uint8 // named user entries by uid
	groups   map[int64]uint8 // named group entries by gid
}

// nodeInfo is one node of a path's chain, read without following a link.
type nodeInfo struct {
	path      string
	uid, gid  int64
	mode      uint32 // permission and special bits (07777)
	isDir     bool
	isSymlink bool
	target    string    // link target, for a symlink
	acl       *posixACL // nil when the node has no extended ACL
}

// pathEdge is a directory and a child on the resolved path. Whoever can
// create, remove or rename that child changes what the path refers to.
type pathEdge struct {
	dir         string
	child       string
	childExists bool
}

// pathResolution is everything that decides access to a path.
type pathResolution struct {
	nodes map[string]*nodeInfo
	edges []pathEdge
	// final is the resolved path of the file, empty when it does not exist.
	final string
}

// principal is the user, or a group's hypothetical member, whose access is
// evaluated.
type principal struct {
	uid  int64
	gids map[int64]bool
}

func (p principal) inGroup(gid int64) bool {
	return p.gids[gid]
}

// allows reports whether p may access n for every bit of want, with the
// POSIX.1e check the Linux kernel applies (owner, named users, groups, other).
// A group match that does not grant want denies, without falling through to
// other.
func allows(n *nodeInfo, p principal, want uint8) bool {
	if p.uid == n.uid {
		return uint8(n.mode>>6)&want == want
	}
	other := uint8(n.mode) & 7
	if n.acl == nil {
		if p.inGroup(n.gid) {
			return uint8(n.mode>>3)&want == want
		}
		return other&want == want
	}

	acl := n.acl
	maskOK := !acl.hasMask || acl.mask&want == want
	if perm, ok := acl.users[p.uid]; ok {
		return perm&want == want && maskOK
	}
	found := false
	if p.inGroup(n.gid) {
		found = true
		if acl.groupObj&want == want && maskOK {
			return true
		}
	}
	for gid, perm := range acl.groups {
		if !p.inGroup(gid) {
			continue
		}
		found = true
		if perm&want == want && maskOK {
			return true
		}
	}
	if found {
		return false
	}
	return other&want == want
}

// owns reports whether p owns n.
func owns(n *nodeInfo, p principal) bool {
	return n.uid == p.uid
}

// canTraverse reports whether p can reach the node at nodePath: search
// permission on every directory above it, or ownership of that directory,
// since an owner can grant itself search permission.
func (r *pathResolution) canTraverse(nodePath string, p principal) (bool, error) {
	for dir := nodePath; dir != "/"; {
		dir = path.Dir(dir)
		n, ok := r.nodes[dir]
		if !ok {
			return false, errors.New("no stat result for " + dir)
		}
		if !n.isDir {
			return false, nil
		}
		if owns(n, p) {
			continue
		}
		if !allows(n, p, permExec) {
			return false, nil
		}
	}
	return true, nil
}

// canWrite reports whether p can change the content at the resolved path:
// write it in place, own it or any directory that decides it, or create,
// replace or remove an entry on the path.
func (r *pathResolution) canWrite(p principal) (bool, error) {
	check := func(nodePath string) (*nodeInfo, bool, error) {
		n, found := r.nodes[nodePath]
		if !found {
			return nil, false, errors.New("no stat result for " + nodePath)
		}
		reach, err := r.canTraverse(nodePath, p)
		return n, reach, err
	}

	ok := false
	if r.final != "" {
		n, reach, err := check(r.final)
		if err != nil {
			return false, err
		}
		if reach {
			want := permWrite
			if n.isDir {
				want |= permExec
			}
			if owns(n, p) || allows(n, p, want) {
				ok = true
			}
		}
	}

	for _, e := range r.edges {
		d, reach, err := check(e.dir)
		if err != nil {
			return false, err
		}
		if !reach {
			continue
		}
		if owns(d, p) {
			ok = true
			continue
		}
		if !allows(d, p, permWrite|permExec) {
			continue
		}
		if d.mode&0o1000 != 0 && e.childExists {
			c, found := r.nodes[e.child]
			if !found {
				return false, errors.New("no stat result for " + e.child)
			}
			if !owns(c, p) {
				continue
			}
		}
		ok = true
	}
	return ok, nil
}

// canRead reports whether p can read the content at the resolved path.
func (r *pathResolution) canRead(p principal) (bool, error) {
	if r.final == "" {
		return false, nil
	}
	n, found := r.nodes[r.final]
	if !found {
		return false, errors.New("no stat result for " + r.final)
	}
	reach, err := r.canTraverse(r.final, p)
	if err != nil || !reach {
		return false, err
	}
	if owns(n, p) {
		return true, nil
	}
	return allows(n, p, permRead), nil
}

// statResult is one node's lstat as the target reported it.
type statResult struct {
	exists bool
	err    error
	node   nodeInfo
}

// statFunc stats paths without following a final symlink and returns one
// result per path.
type statFunc func(paths []string) (map[string]statResult, error)

// splitPath splits an absolute or relative path into its components.
func splitPath(p string) []string {
	var res []string
	for c := range strings.SplitSeq(p, "/") {
		if c != "" && c != "." {
			res = append(res, c)
		}
	}
	return res
}

// resolvePath walks p from / the way the kernel resolves it, following every
// symbolic link, and records each directory and child on the way.
func resolvePath(p string, stat statFunc) (*pathResolution, error) {
	if !strings.HasPrefix(p, "/") {
		return nil, fmt.Errorf("path %q is not absolute", p)
	}
	r := &pathResolution{nodes: map[string]*nodeInfo{}}
	cache := map[string]statResult{}

	// fetch stats x and, in the same call, the lexical paths below it that
	// the remaining components name, so a path without links is read at once.
	fetch := func(x string, rest []string) (statResult, error) {
		if res, ok := cache[x]; ok {
			return res, nil
		}
		batch := []string{x}
		next := x
		for _, c := range rest {
			if c == ".." {
				break
			}
			next = path.Join(next, c)
			if _, ok := cache[next]; !ok {
				batch = append(batch, next)
			}
		}
		res, err := stat(batch)
		if err != nil {
			return statResult{}, err
		}
		for k, v := range res {
			cache[k] = v
		}
		got, ok := cache[x]
		if !ok {
			return statResult{}, llx.MalformedData(errors.New("no stat result for " + x))
		}
		return got, nil
	}

	root, err := fetch("/", splitPath(p))
	if err != nil {
		return nil, err
	}
	if root.err != nil {
		return nil, root.err
	}
	if !root.exists {
		return nil, errors.New("cannot stat /")
	}
	rootNode := root.node
	rootNode.path = "/"
	r.nodes["/"] = &rootNode

	comps := splitPath(p)
	cur := "/"
	hops := 0
	for len(comps) > 0 {
		c := comps[0]
		comps = comps[1:]
		if c == ".." {
			cur = path.Dir(cur)
			continue
		}
		child := path.Join(cur, c)
		res, err := fetch(child, comps)
		if err != nil {
			return nil, err
		}
		if res.err != nil {
			return nil, res.err
		}
		r.edges = append(r.edges, pathEdge{dir: cur, child: child, childExists: res.exists})
		if !res.exists {
			return r, nil
		}
		node := res.node
		node.path = child
		r.nodes[child] = &node

		if node.isSymlink {
			hops++
			if hops > maxAccessSymlinkHops {
				return nil, llx.MalformedData(fmt.Errorf("symlink loop resolving %s", p))
			}
			if node.target == "" {
				return nil, llx.MalformedData(fmt.Errorf("cannot read the target of symlink %s", child))
			}
			if strings.HasPrefix(node.target, "/") {
				cur = "/"
			}
			comps = append(splitPath(node.target), comps...)
			continue
		}
		if !node.isDir && len(comps) > 0 {
			// The path continues below a file that is not a directory: it
			// does not exist (ENOTDIR), and only replacing that file
			// changes it.
			return r, nil
		}
		cur = child
	}
	r.final = cur
	return r, nil
}

// aclTargets returns the existing nodes whose ACL decides access: every node
// but the links, which carry no ACL of their own.
func (r *pathResolution) aclTargets() []string {
	res := make([]string, 0, len(r.nodes))
	for p, n := range r.nodes {
		if !n.isSymlink {
			res = append(res, p)
		}
	}
	sort.Strings(res)
	return res
}

// accessUser is one account access is evaluated for.
type accessUser struct {
	uid  int64
	gid  int64
	name string
}

// accessGroup is one group of the asset.
type accessGroup struct {
	gid            int64
	name           string
	members        []string
	membersUnknown bool
}

// accessResult holds the indexes of the users and groups with access.
type accessResult struct {
	writers      []int
	writerGroups []int
	// unlistedWriterGroups are the gids of writer groups the group list does
	// not hold: a group named by the path's nodes only.
	unlistedWriterGroups []int64
	readers              []int
	readerGroups         []int
	// unlistedReaderGroups are the gids of reader groups the group list does
	// not hold, like unlistedWriterGroups.
	unlistedReaderGroups []int64
	// writableByOthers and readableByOthers report access for an account
	// that matches no user and no group entry on the path.
	writableByOthers bool
	readableByOthers bool
}

// pathGIDs returns every gid the path's permission checks name: the owning
// group of each node and the named group entries of its ACL.
func (r *pathResolution) pathGIDs() []int64 {
	seen := map[int64]bool{}
	for _, n := range r.nodes {
		if n.isSymlink {
			continue
		}
		seen[n.gid] = true
		if n.acl != nil {
			for gid := range n.acl.groups {
				seen[gid] = true
			}
		}
	}
	res := make([]int64, 0, len(seen))
	for gid := range seen {
		res = append(res, gid)
	}
	slices.Sort(res)
	return res
}

// evaluateAccess applies the access check to every user (except uid 0), to an
// account outside every user and group entry of the path, and to a
// hypothetical member of every group, those of the group list and those only
// the path names.
func evaluateAccess(r *pathResolution, users []accessUser, groups []accessGroup) (*accessResult, error) {
	membership := map[string]map[int64]bool{}
	unknown := map[int64]string{}
	listed := map[int64]bool{}
	for _, g := range groups {
		listed[g.gid] = true
		if g.membersUnknown {
			unknown[g.gid] = g.name
			continue
		}
		for _, m := range g.members {
			if membership[m] == nil {
				membership[m] = map[int64]bool{}
			}
			membership[m][g.gid] = true
		}
	}
	// A group whose members are unknown decides nothing unless the path's
	// nodes name it; when they do, the answer cannot be known.
	for _, n := range r.nodes {
		if n.isSymlink {
			continue
		}
		if name, ok := unknown[n.gid]; ok {
			return nil, fmt.Errorf("cannot read the members of group %s, which owns %s", name, n.path)
		}
		if n.acl != nil {
			for gid := range n.acl.groups {
				if name, ok := unknown[gid]; ok {
					return nil, fmt.Errorf("cannot read the members of group %s, named in the ACL of %s", name, n.path)
				}
			}
		}
	}

	res := &accessResult{}
	for i, u := range users {
		if u.uid <= 0 {
			continue
		}
		gids := map[int64]bool{u.gid: true}
		for gid := range membership[u.name] {
			gids[gid] = true
		}
		p := principal{uid: u.uid, gids: gids}
		w, err := r.canWrite(p)
		if err != nil {
			return nil, err
		}
		if w {
			res.writers = append(res.writers, i)
		}
		rd, err := r.canRead(p)
		if err != nil {
			return nil, err
		}
		if rd {
			res.readers = append(res.readers, i)
		}
	}

	var err error
	others := principal{uid: noUID}
	if res.writableByOthers, err = r.canWrite(others); err != nil {
		return nil, err
	}
	if res.readableByOthers, err = r.canRead(others); err != nil {
		return nil, err
	}

	// A group is a writer group when its membership is what gives the write:
	// a member of that group alone can write, and an account outside every
	// group cannot. Whether the group supplies the write bit or the search
	// permission on the way makes no difference. Reader groups are the same
	// for reading.
	if !res.writableByOthers {
		if res.writerGroups, res.unlistedWriterGroups, err = groupsGranting(r, groups, listed, r.canWrite); err != nil {
			return nil, err
		}
	}
	if !res.readableByOthers {
		if res.readerGroups, res.unlistedReaderGroups, err = groupsGranting(r, groups, listed, r.canRead); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// groupsGranting returns the groups whose member alone gets the access check
// grants: the indexes of those in the group list, and the gids of those the
// path names but the list does not hold. Only a group the path names can
// differ from an account outside every group.
func groupsGranting(r *pathResolution, groups []accessGroup, listed map[int64]bool, check func(principal) (bool, error)) ([]int, []int64, error) {
	granting := map[int64]bool{}
	var unlisted []int64
	for _, gid := range r.pathGIDs() {
		ok, err := check(principal{uid: noUID, gids: map[int64]bool{gid: true}})
		if err != nil {
			return nil, nil, err
		}
		if !ok {
			continue
		}
		granting[gid] = true
		if !listed[gid] {
			unlisted = append(unlisted, gid)
		}
	}
	var idx []int
	for i, g := range groups {
		if granting[g.gid] {
			idx = append(idx, i)
		}
	}
	return idx, unlisted, nil
}

// statStyle picks the stat dialect of the target.
type statStyle int

const (
	statGNU statStyle = iota // GNU coreutils and BusyBox: stat -c, st_mode in hex
	statBSD                  // macOS and the BSDs: stat -f, st_mode in octal
)

// shellArgs renders paths as a `set --` line, so the script reads them as
// "$@" whatever characters they hold.
func shellArgs(paths []string) string {
	var b strings.Builder
	b.WriteString("set --")
	for _, p := range paths {
		b.WriteString(" '")
		b.WriteString(strings.ReplaceAll(p, "'", `'\''`))
		b.WriteString("'")
	}
	return b.String()
}

// statScript returns a script that prints one line per path: "ok", a tab,
// "<uid> <gid> <st_mode>" and, for a link, a tab and its target; or "err", a
// tab and stat's message; or "nostat" when the shell could not run stat at
// all (exit status 126 or 127), which says nothing about the path. The link
// target is read with a sentinel so that the shell does not strip newlines
// that end it.
func statScript(paths []string, style statStyle) string {
	format := `stat -c '%u %g %f'`
	if style == statBSD {
		format = `stat -f '%u %g %Op'`
	}
	return shellArgs(paths) + `
for p do
  if s=$(` + format + ` -- "$p" 2>&1); then
    if [ -L "$p" ]; then t=$(readlink -- "$p"; printf x); t=${t%x}; printf 'ok\t%s\t%s\n' "$s" "${t%?}"; else printf 'ok\t%s\n' "$s"; fi
  else
    rc=$?
    if [ "$rc" -ge 126 ]; then st=nostat; else st=err; fi
    printf '%s\t%s\n' "$st" "$(printf '%s' "$s" | tr '\n' ' ')"
  fi
done`
}

// parseStatOutput reads statScript's output for paths.
func parseStatOutput(out string, paths []string, style statStyle) (map[string]statResult, error) {
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if out == "" {
		lines = nil
	}
	if len(lines) != len(paths) {
		return nil, llx.MalformedData(fmt.Errorf("stat printed %d lines for %d paths", len(lines), len(paths)))
	}
	res := make(map[string]statResult, len(paths))
	for i, line := range lines {
		p := paths[i]
		status, rest, _ := strings.Cut(line, "\t")
		switch status {
		case "nostat":
			return nil, llx.NotApplicable(fmt.Errorf("the stat command cannot be run on the asset: %s", strings.TrimSpace(rest)))
		case "err":
			res[p] = statErrorResult(p, rest)
		case "ok":
			fields, target, _ := strings.Cut(rest, "\t")
			n, err := parseStatFields(fields, style)
			if err != nil {
				return nil, llx.MalformedData(fmt.Errorf("cannot parse stat of %s: %w", p, err))
			}
			n.path = p
			n.target = target
			res[p] = statResult{exists: true, node: n}
		default:
			return nil, llx.MalformedData(fmt.Errorf("unexpected stat line %q", line))
		}
	}
	return res, nil
}

// statErrorResult classifies stat's message by the error text the C library
// prints, which every stat implementation includes.
func statErrorResult(p string, msg string) statResult {
	switch {
	case strings.Contains(msg, "No such file or directory"), strings.Contains(msg, "Not a directory"):
		return statResult{exists: false}
	case strings.Contains(msg, "Permission denied"), strings.Contains(msg, "Operation not permitted"):
		return statResult{err: llx.Forbidden(fmt.Errorf("cannot stat %s: %s", p, strings.TrimSpace(msg)))}
	default:
		return statResult{err: fmt.Errorf("cannot stat %s: %s", p, strings.TrimSpace(msg))}
	}
}

func parseStatFields(s string, style statStyle) (nodeInfo, error) {
	f := strings.Fields(s)
	if len(f) != 3 {
		return nodeInfo{}, fmt.Errorf("want 3 fields, got %q", s)
	}
	uid, err := strconv.ParseInt(f[0], 10, 64)
	if err != nil {
		return nodeInfo{}, err
	}
	gid, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return nodeInfo{}, err
	}
	base := 16
	if style == statBSD {
		base = 8
	}
	mode, err := strconv.ParseUint(f[2], base, 32)
	if err != nil {
		return nodeInfo{}, err
	}
	return nodeInfo{
		uid:       uid,
		gid:       gid,
		mode:      uint32(mode) & 0o7777,
		isDir:     mode&sIFMT == sIFDIR,
		isSymlink: mode&sIFMT == sIFLNK,
	}, nil
}

// parsePerm reads an "rwx" triple.
func parsePerm(s string) (uint8, error) {
	if len(s) != 3 {
		return 0, fmt.Errorf("invalid permission %q", s)
	}
	var p uint8
	for i, want := range []byte{'r', 'w', 'x'} {
		switch s[i] {
		case want:
			p |= 1 << (2 - i)
		case '-':
		default:
			return 0, fmt.Errorf("invalid permission %q", s)
		}
	}
	return p, nil
}

// unescapeGetfacl undoes getfacl's escapes in a file name: \\ for a backslash
// and \ooo (octal) for a newline or carriage return.
func unescapeGetfacl(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) && s[i+1] == '\\' {
			b.WriteByte('\\')
			i++
			continue
		}
		if s[i] == '\\' && i+4 <= len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+4], 8, 8); err == nil {
				b.WriteByte(byte(v))
				i += 3
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parseGetfacl reads `getfacl -n -p --skip-base` output: one block per file
// with an extended ACL. Default entries (default:...) apply to new files only
// and are skipped.
func parseGetfacl(out string) (map[string]*posixACL, error) {
	res := map[string]*posixACL{}
	var cur *posixACL
	var curPath string
	groupObjSeen := false
	finish := func() error {
		if cur == nil {
			return nil
		}
		if !groupObjSeen {
			return fmt.Errorf("ACL of %s has no owning group entry", curPath)
		}
		res[curPath] = cur
		cur = nil
		return nil
	}
	for line := range strings.SplitSeq(out, "\n") {
		if name, ok := strings.CutPrefix(line, "# file: "); ok {
			if err := finish(); err != nil {
				return nil, err
			}
			curPath = unescapeGetfacl(name)
			cur = &posixACL{users: map[int64]uint8{}, groups: map[int64]uint8{}}
			groupObjSeen = false
			continue
		}
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "default:") {
			continue
		}
		if cur == nil {
			return nil, fmt.Errorf("ACL entry %q before a file header", line)
		}
		// An entry may be followed by "#effective:r--" after whitespace.
		entry := strings.Fields(line)[0]
		parts := strings.Split(entry, ":")
		if len(parts) != 3 {
			return nil, fmt.Errorf("invalid ACL entry %q", line)
		}
		perm, err := parsePerm(parts[2])
		if err != nil {
			return nil, err
		}
		tag, qual := parts[0], parts[1]
		switch {
		case tag == "user" && qual == "":
		case tag == "other" && qual == "":
		case tag == "group" && qual == "":
			cur.groupObj = perm
			groupObjSeen = true
		case tag == "mask" && qual == "":
			cur.hasMask = true
			cur.mask = perm
		case tag == "user" || tag == "group":
			id, err := strconv.ParseInt(qual, 10, 64)
			if err != nil {
				return nil, fmt.Errorf("ACL entry %q is not numeric", line)
			}
			if tag == "user" {
				cur.users[id] = perm
			} else {
				cur.groups[id] = perm
			}
		default:
			return nil, fmt.Errorf("invalid ACL entry %q", line)
		}
	}
	if err := finish(); err != nil {
		return nil, err
	}
	return res, nil
}

// lsModesScript prints, per path, the first 11 characters of `ls -ld` (the
// mode string and the alternate access marker), or "ERR". The first line says
// whether ls is GNU coreutils, the only ls whose marker is relied on here.
func lsModesScript(paths []string) string {
	return shellArgs(paths) + `
if ls --version 2>/dev/null | grep -q 'GNU coreutils'; then echo gnu; else echo other; fi
for p do
  if m=$(ls -ld -- "$p" 2>/dev/null); then printf '%.11s\n' "$m"; else echo ERR; fi
done`
}

// parseLsModes returns the first path whose mode string carries a `+` (an
// ACL), and whether the listing can be trusted to show one.
func parseLsModes(out string, paths []string) (aclPath string, trusted bool, err error) {
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	if len(lines) != len(paths)+1 {
		return "", false, llx.MalformedData(fmt.Errorf("ls printed %d lines for %d paths", len(lines)-1, len(paths)))
	}
	trusted = lines[0] == "gnu"
	for i, m := range lines[1:] {
		if m == "ERR" {
			return "", trusted, fmt.Errorf("cannot list %s", paths[i])
		}
		if len(m) == 11 && m[10] == '+' {
			return paths[i], trusted, nil
		}
	}
	return "", trusted, nil
}

// macACLScript lists each path with its extended ACL entries, after a marker.
func macACLScript(paths []string) string {
	return shellArgs(paths) + `
for p do
  echo '--mql--'
  ls -lde -- "$p" 2>&1 || echo 'ERR'
done`
}

// parseMacACLs returns an error naming the first path whose ACL has an allow
// entry. Deny entries can only remove access, so a node with deny entries only
// is evaluated by its mode, which over-approximates who has access.
func parseMacACLs(out string, paths []string) error {
	blocks := strings.Split(out, "--mql--\n")
	if len(blocks) > 0 && strings.TrimSpace(blocks[0]) == "" {
		blocks = blocks[1:]
	}
	if len(blocks) != len(paths) {
		return llx.MalformedData(fmt.Errorf("ls printed %d listings for %d paths", len(blocks), len(paths)))
	}
	for i, b := range blocks {
		lines := strings.Split(strings.TrimSuffix(b, "\n"), "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "ERR" {
			return fmt.Errorf("cannot list %s: %s", paths[i], strings.Join(lines[:len(lines)-1], " "))
		}
		for _, l := range lines[1:] {
			f := strings.Fields(l)
			// " 0: group:everyone deny delete"
			// " 0: user:daemon inherited allow write"
			if len(f) < 3 || !strings.HasSuffix(f[0], ":") {
				continue
			}
			kind := f[2]
			if kind == "inherited" && len(f) >= 4 {
				kind = f[3]
			}
			// Anything but a deny entry may grant access.
			if kind != "deny" {
				return llx.NotApplicable(fmt.Errorf("macOS ACL with allow entries on %s is not evaluated", paths[i]))
			}
		}
	}
	return nil
}

// runFunc runs a shell script on the asset and returns its output.
type runFunc func(script string) (stdout string, stderr string, exit int64, err error)

// accessCache holds what was read about path nodes, so the directories many
// files share (/, /etc, /etc/cron.d) are read once.
type accessCache struct {
	mu    sync.Mutex
	stats map[string]statResult
	// acls holds every node whose ACL state was read; nil is "no extended ACL".
	acls map[string]*posixACL
}

func newAccessCache() *accessCache {
	return &accessCache{stats: map[string]statResult{}, acls: map[string]*posixACL{}}
}

// fileAccessCaches holds one accessCache per runtime, which is one per
// connection. It is keyed by the runtime rather than the connection ID, which
// is not unique across connections in every setup. The os provider has no
// Disconnect hook, so entries live as long as the process.
var fileAccessCaches sync.Map // map[*plugin.Runtime]*accessCache

// accessReader reads a path's chain and ACLs on one kind of system.
type accessReader struct {
	run    runFunc
	style  statStyle
	darwin bool
	// getfacl reports whether the target's getfacl takes the Linux options.
	getfacl bool
	cache   *accessCache
}

func (a *accessReader) stat(paths []string) (map[string]statResult, error) {
	res := make(map[string]statResult, len(paths))
	var unread []string
	a.cache.mu.Lock()
	for _, p := range paths {
		if v, ok := a.cache.stats[p]; ok {
			res[p] = v
		} else {
			unread = append(unread, p)
		}
	}
	a.cache.mu.Unlock()
	if len(unread) == 0 {
		return res, nil
	}

	out, stderr, exit, err := a.run(statScript(unread, a.style))
	if err != nil {
		return nil, err
	}
	if exit != 0 {
		return nil, fmt.Errorf("cannot stat the path's directories (exit %d): %s", exit, strings.TrimSpace(stderr))
	}
	read, err := parseStatOutput(out, unread, a.style)
	if err != nil {
		return nil, err
	}
	a.cache.mu.Lock()
	for p, v := range read {
		a.cache.stats[p] = v
		res[p] = v
	}
	a.cache.mu.Unlock()
	return res, nil
}

// readACLs sets the ACL of every node that has one. Any ACL that may be
// present and cannot be read is an error: unread never means "no ACL".
func (a *accessReader) readACLs(r *pathResolution) error {
	var unread []string
	a.cache.mu.Lock()
	for _, p := range r.aclTargets() {
		if acl, ok := a.cache.acls[p]; ok {
			r.nodes[p].acl = acl
		} else {
			unread = append(unread, p)
		}
	}
	a.cache.mu.Unlock()
	if len(unread) == 0 {
		return nil
	}

	acls, err := a.fetchACLs(unread)
	if err != nil {
		return err
	}
	a.cache.mu.Lock()
	for _, p := range unread {
		a.cache.acls[p] = acls[p]
		r.nodes[p].acl = acls[p]
	}
	a.cache.mu.Unlock()
	return nil
}

// fetchACLs reads the ACLs of paths. A path missing from the result has no
// extended ACL.
func (a *accessReader) fetchACLs(paths []string) (map[string]*posixACL, error) {
	if a.darwin {
		out, _, _, err := a.run(macACLScript(paths))
		if err != nil {
			return nil, err
		}
		return nil, parseMacACLs(out, paths)
	}

	if a.getfacl {
		quoted := make([]string, len(paths))
		for i, p := range paths {
			quoted[i] = "'" + strings.ReplaceAll(p, "'", `'\''`) + "'"
		}
		out, stderr, exit, err := a.run("getfacl -n -p --skip-base -- " + strings.Join(quoted, " "))
		if err != nil {
			return nil, err
		}
		switch exit {
		case 0:
			acls, err := parseGetfacl(out)
			if err != nil {
				return nil, llx.MalformedData(err)
			}
			for p := range acls {
				if !slices.Contains(paths, p) {
					return nil, llx.MalformedData(fmt.Errorf("getfacl printed an ACL for %s, which was not asked for", p))
				}
			}
			return acls, nil
		case 127:
			// getfacl is not installed; fall through to ls.
		default:
			msg := strings.TrimSpace(stderr)
			if strings.Contains(msg, "Permission denied") {
				return nil, llx.Forbidden(fmt.Errorf("cannot read POSIX ACLs: %s", msg))
			}
			return nil, fmt.Errorf("cannot read POSIX ACLs (exit %d): %s", exit, msg)
		}
	}

	// No ACL reader: ls marks a file with an ACL by a trailing `+` in its mode
	// string. Only GNU ls is relied on for that; with any other ls the
	// absence of the marker proves nothing.
	out, _, _, err := a.run(lsModesScript(paths))
	if err != nil {
		return nil, err
	}
	aclPath, trusted, err := parseLsModes(out, paths)
	if err != nil {
		return nil, err
	}
	if aclPath != "" {
		return nil, llx.NotApplicable(fmt.Errorf("the POSIX ACL on %s cannot be read: getfacl is not installed on the asset", aclPath))
	}
	if !trusted {
		return nil, llx.NotApplicable(errors.New("POSIX ACLs cannot be read on the asset: getfacl is not installed and ls is not GNU coreutils, the only ls relied on to mark a file that has an ACL"))
	}
	return nil, nil
}

// fileAccess is the evaluated access of one file, shared by its fields.
type fileAccess struct {
	// exists is false when the path does not resolve to a file.
	exists           bool
	writers          []any
	writerGroups     []any
	readers          []any
	readerGroups     []any
	writableByOthers bool
	readableByOthers bool
}

func (s *mqlFile) loadAccess() (*fileAccess, error) {
	s.accessLock.Lock()
	defer s.accessLock.Unlock()
	if s.access != nil || s.accessErr != nil {
		return s.access, s.accessErr
	}
	s.access, s.accessErr = s.computeAccess()
	return s.access, s.accessErr
}

func (s *mqlFile) computeAccess() (*fileAccess, error) {
	conn := s.MqlRuntime.Connection.(shared.Connection)
	asset := conn.Asset()
	if asset != nil && asset.Platform != nil && asset.Platform.IsFamily("windows") {
		return nil, llx.NotApplicable(errors.New("file access by user is not evaluated on Windows, use file.acl"))
	}
	if !conn.Capabilities().Has(shared.Capability_RunCommand) {
		return nil, llx.NotApplicable(errors.New("file access cannot be evaluated on an asset that cannot run commands, which reading POSIX ACLs needs"))
	}

	cache, _ := fileAccessCaches.LoadOrStore(s.MqlRuntime, newAccessCache())
	reader := &accessReader{run: s.runScript, cache: cache.(*accessCache)}
	if asset != nil && asset.Platform != nil {
		p := asset.Platform
		reader.darwin = p.IsFamily("darwin")
		if reader.darwin || p.IsFamily("bsd") {
			reader.style = statBSD
		}
	}
	reader.getfacl = reader.style == statGNU

	// The path is resolved as the kernel resolves it: cleaning it first would
	// take `..` after a symbolic link lexically.
	res, err := resolvePath(s.Path.Data, reader.stat)
	if err != nil {
		return nil, err
	}
	if err := reader.readACLs(res); err != nil {
		return nil, err
	}

	rawUsers, err := CreateResource(s.MqlRuntime, "users", nil)
	if err != nil {
		return nil, err
	}
	userList := rawUsers.(*mqlUsers).GetList()
	if userList.Error != nil {
		return nil, userList.Error
	}
	rawGroups, err := CreateResource(s.MqlRuntime, "groups", nil)
	if err != nil {
		return nil, err
	}
	groupList := rawGroups.(*mqlGroups).GetList()
	if groupList.Error != nil {
		return nil, groupList.Error
	}

	users := make([]accessUser, len(userList.Data))
	userRes := make([]*mqlUser, len(userList.Data))
	for i, raw := range userList.Data {
		u := raw.(*mqlUser)
		userRes[i] = u
		users[i] = accessUser{uid: u.Uid.Data, gid: u.Gid.Data, name: u.Name.Data}
	}
	groups := make([]accessGroup, len(groupList.Data))
	groupRes := make([]*mqlGroup, len(groupList.Data))
	for i, raw := range groupList.Data {
		g := raw.(*mqlGroup)
		groupRes[i] = g
		groups[i] = accessGroup{gid: g.Gid.Data, name: g.Name.Data, members: g.membersArr, membersUnknown: g.membersUnknown}
	}

	eval, err := evaluateAccess(res, users, groups)
	if err != nil {
		return nil, err
	}

	byUID := func(idx []int) []any {
		sort.SliceStable(idx, func(a, b int) bool {
			ua, ub := users[idx[a]], users[idx[b]]
			if ua.uid != ub.uid {
				return ua.uid < ub.uid
			}
			return ua.name < ub.name
		})
		out := make([]any, 0, len(idx))
		for _, i := range idx {
			out = append(out, userRes[i])
		}
		return out
	}

	// A group the group list does not hold (a directory service group, a
	// deleted group) is returned by its gid, without a name, and with its
	// members unknown.
	groupsOf := func(idx []int, unlisted []int64) ([]any, error) {
		out := make([]*mqlGroup, 0, len(idx)+len(unlisted))
		for _, i := range idx {
			out = append(out, groupRes[i])
		}
		for _, gid := range unlisted {
			raw, err := CreateResource(s.MqlRuntime, "group", map[string]*llx.RawData{
				"name": llx.NilData,
				"gid":  llx.IntData(gid),
				"sid":  llx.NilData,
			})
			if err != nil {
				return nil, err
			}
			g := raw.(*mqlGroup)
			g.membersUnknown = true
			out = append(out, g)
		}
		sort.SliceStable(out, func(a, b int) bool {
			return out[a].Gid.Data < out[b].Gid.Data
		})
		res := make([]any, len(out))
		for i, g := range out {
			res[i] = g
		}
		return res, nil
	}
	writerGroups, err := groupsOf(eval.writerGroups, eval.unlistedWriterGroups)
	if err != nil {
		return nil, err
	}
	readerGroups, err := groupsOf(eval.readerGroups, eval.unlistedReaderGroups)
	if err != nil {
		return nil, err
	}

	return &fileAccess{
		exists:           res.final != "",
		writers:          byUID(eval.writers),
		writerGroups:     writerGroups,
		readers:          byUID(eval.readers),
		readerGroups:     readerGroups,
		writableByOthers: eval.writableByOthers,
		readableByOthers: eval.readableByOthers,
	}, nil
}

// runScript runs script through `sh -c`, so that a sudo connection elevates
// the whole script, with the command resource.
func (s *mqlFile) runScript(script string) (string, string, int64, error) {
	o, err := CreateResource(s.MqlRuntime, "command", map[string]*llx.RawData{
		"command": llx.StringData("sh -c " + shared.ShellEscape(script)),
	})
	if err != nil {
		return "", "", 0, err
	}
	cmd := o.(*mqlCommand)
	exit := cmd.GetExitcode()
	if exit.Error != nil {
		return "", "", 0, exit.Error
	}
	stdout := cmd.GetStdout()
	if stdout.Error != nil {
		return "", "", 0, stdout.Error
	}
	stderr := cmd.GetStderr()
	if stderr.Error != nil {
		return "", "", 0, stderr.Error
	}
	return stdout.Data, stderr.Data, exit.Data, nil
}

func (s *mqlFile) writableBy() ([]any, error) {
	a, err := s.loadAccess()
	if err != nil {
		return nil, err
	}
	return a.writers, nil
}

func (s *mqlFile) writableByGroups() ([]any, error) {
	a, err := s.loadAccess()
	if err != nil {
		return nil, err
	}
	return a.writerGroups, nil
}

func (s *mqlFile) writableByOthers() (bool, error) {
	a, err := s.loadAccess()
	if err != nil {
		return false, err
	}
	return a.writableByOthers, nil
}

// readableBy is null for a path that does not exist: nothing is there to read.
func (s *mqlFile) readableBy() ([]any, error) {
	a, err := s.loadAccess()
	if err != nil {
		return nil, err
	}
	if !a.exists {
		s.ReadableBy = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	return a.readers, nil
}

// readableByGroups is null for a path that does not exist, like readableBy.
func (s *mqlFile) readableByGroups() ([]any, error) {
	a, err := s.loadAccess()
	if err != nil {
		return nil, err
	}
	if !a.exists {
		s.ReadableByGroups = plugin.TValue[[]any]{State: plugin.StateIsSet | plugin.StateIsNull}
		return nil, nil
	}
	return a.readerGroups, nil
}

func (s *mqlFile) readableByOthers() (bool, error) {
	a, err := s.loadAccess()
	if err != nil {
		return false, err
	}
	if !a.exists {
		s.ReadableByOthers = plugin.TValue[bool]{State: plugin.StateIsSet | plugin.StateIsNull}
		return false, nil
	}
	return a.readableByOthers, nil
}
