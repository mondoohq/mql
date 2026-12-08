// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"errors"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/spf13/afero"
	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/connection/shared"
	"go.mondoo.com/mql/providers/os/resources/nftables"
	"go.mondoo.com/mql/types"
)

// nftablesConfDefaults are the files the nftables service loads when no
// systemd unit names one, by platform. Red Hat's package loads
// /etc/sysconfig/nftables.conf, Alpine's OpenRC service /etc/nftables.nft,
// and Debian, SUSE and Arch use /etc/nftables.conf.
var nftablesConfDefaults = map[string]string{
	"redhat": "/etc/sysconfig/nftables.conf",
	"alpine": "/etc/nftables.nft",
}

// nftablesConfCandidates is the probe order when the platform's default is
// not on disk.
var nftablesConfCandidates = []string{
	"/etc/nftables.conf",
	"/etc/sysconfig/nftables.conf",
	"/etc/nftables.nft",
}

// nftablesOpenRCConf sets rules_file for Alpine's nftables service.
const nftablesOpenRCConf = "/etc/conf.d/nftables"

type mqlNftablesConfigInternal struct {
	// includePaths are the -I directories of the service's nft command line.
	includePaths []string

	lock     sync.Mutex
	loaded   bool
	cfg      *nftables.Config
	cfgError error
}

func initNftablesConfig(runtime *plugin.Runtime, args map[string]*llx.RawData) (map[string]*llx.RawData, plugin.Resource, error) {
	if x, ok := args["path"]; ok {
		path, ok := x.Value.(string)
		if !ok {
			return nil, nil, errors.New("wrong type for 'path' in nftables.config initialization, it must be a string")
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

func (c *mqlNftablesConfig) id() (string, error) {
	file := c.GetFile()
	if file.Error != nil {
		return "", file.Error
	}
	if file.Data == nil {
		return "nftables.config", nil
	}
	return "nftables.config/" + file.Data.Path.Data, nil
}

// nftablesConfDefault picks the platform's default entry file, falling back
// to the first candidate that exists.
func nftablesConfDefault(conn shared.Connection, afs *afero.Afero) string {
	preferred := ""
	if asset := conn.Asset(); asset != nil && asset.Platform != nil {
		if p, ok := nftablesConfDefaults[asset.Platform.Name]; ok {
			preferred = p
		} else {
			for _, family := range asset.Platform.Family {
				if p, ok := nftablesConfDefaults[family]; ok {
					preferred = p
					break
				}
			}
		}
	}
	if preferred == "/etc/nftables.nft" {
		if f := nftablesOpenRCRulesFile(afs); f != "" {
			return f
		}
	}
	if preferred != "" {
		if ok, _ := afs.Exists(preferred); ok {
			return preferred
		}
	}
	for _, c := range nftablesConfCandidates {
		if ok, _ := afs.Exists(c); ok {
			return c
		}
	}
	if preferred != "" {
		return preferred
	}
	return nftablesConfCandidates[0]
}

// nftablesOpenRCRulesFile returns the rules_file that /etc/conf.d/nftables
// sets, or "" when it sets none.
func nftablesOpenRCRulesFile(afs *afero.Afero) string {
	data, err := afs.ReadFile(nftablesOpenRCConf)
	if err != nil {
		return ""
	}
	return parseOpenRCRulesFile(string(data))
}

// parseOpenRCRulesFile reads the last uncommented rules_file= assignment of
// a shell-style conf.d file.
func parseOpenRCRulesFile(content string) string {
	file := ""
	for line := range strings.SplitSeq(content, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(line), "rules_file=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if uq, err := strconv.Unquote(v); err == nil {
			v = uq
		} else {
			v = strings.Trim(v, `'`)
		}
		file = v
	}
	return file
}

func (c *mqlNftablesConfig) file() (*mqlFile, error) {
	conn := c.MqlRuntime.Connection.(shared.Connection)
	afs := &afero.Afero{Fs: conn.FileSystem()}

	path := ""
	if argv := systemdServiceArgv(afs, systemdDropInDirs(c.MqlRuntime, afs), "nftables.service"); len(argv) > 1 &&
		filepath.Base(argv[0]) == "nft" {
		launch := nftables.LaunchFromArgs(argv[1:])
		path = launch.File
		c.includePaths = launch.IncludePaths
	}
	if path == "" {
		path = nftablesConfDefault(conn, afs)
	}
	f, err := CreateResource(c.MqlRuntime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

// load parses the entry file and its includes through the connection's
// filesystem, so this works on images and mounted snapshots as well.
func (c *mqlNftablesConfig) load(file *mqlFile) (*nftables.Config, error) {
	if file == nil {
		return nil, errors.New("no nftables configuration file to read")
	}
	c.lock.Lock()
	defer c.lock.Unlock()
	if c.loaded {
		return c.cfg, c.cfgError
	}
	conn := c.MqlRuntime.Connection.(shared.Connection)
	opts := nftables.Options{}
	if len(c.includePaths) > 0 {
		// nft searches its default path before the -I directories
		opts.IncludePaths = append([]string{nftables.DefaultIncludePath}, c.includePaths...)
	}
	c.cfg, c.cfgError = nftables.Load(conn.FileSystem(), file.Path.Data, opts)
	if errors.Is(c.cfgError, nftables.ErrLimitExceeded) {
		c.cfgError = llx.MalformedData(c.cfgError)
	}
	c.loaded = true
	return c.cfg, c.cfgError
}

func (c *mqlNftablesConfig) files(file *mqlFile) ([]any, error) {
	cfg, err := c.load(file)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(cfg.Files))
	for _, p := range cfg.Files {
		f, err := newFileResource(c.MqlRuntime, p)
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, nil
}

func newFileResource(runtime *plugin.Runtime, path string) (plugin.Resource, error) {
	return CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
}

func (c *mqlNftablesConfig) tables(file *mqlFile) ([]any, error) {
	cfg, err := c.load(file)
	if err != nil {
		return nil, err
	}
	// every id below carries the entry file, so two configurations read in
	// one scan do not share cached tables, chains or rules
	prefix := "nftables.config/" + file.Path.Data + "/"

	tables := make([]any, 0, len(cfg.Tables))
	for _, t := range cfg.Tables {
		chains := make([]any, 0, len(t.Chains))
		tableRules := []any{}
		for _, ch := range t.Chains {
			chainID := prefix + ch.Family + "/" + ch.Table + "/" + ch.Name
			rules := make([]any, 0, len(ch.Rules))
			for i, r := range ch.Rules {
				ruleFile, err := newFileResource(c.MqlRuntime, r.File)
				if err != nil {
					return nil, err
				}
				rule, err := CreateResource(c.MqlRuntime, "nftables.config.rule", map[string]*llx.RawData{
					"__id":          llx.StringData(chainID + "/" + strconv.Itoa(i)),
					"family":        llx.StringData(ch.Family),
					"table":         llx.StringData(ch.Table),
					"chain":         llx.StringData(ch.Name),
					"position":      llx.IntData(int64(i)),
					"text":          llx.StringData(r.Text),
					"verdict":       llx.StringData(r.Verdict),
					"verdictTarget": llx.StringData(r.VerdictTarget),
					"comment":       llx.StringData(r.Comment),
					"file":          llx.ResourceData(ruleFile, "file"),
					"line":          llx.IntData(int64(r.Line)),
				})
				if err != nil {
					return nil, err
				}
				rules = append(rules, rule)
			}
			tableRules = append(tableRules, rules...)

			prio, policy := llx.NilData, ""
			if ch.IsBase() {
				if ch.PriorityOK {
					prio = llx.IntData(ch.Priority)
				}
				policy = ch.Policy
				if policy == "" {
					policy = "accept"
				}
			}
			chainFile, err := newFileResource(c.MqlRuntime, ch.File)
			if err != nil {
				return nil, err
			}
			chain, err := CreateResource(c.MqlRuntime, "nftables.config.chain", map[string]*llx.RawData{
				"__id":        llx.StringData(chainID),
				"family":      llx.StringData(ch.Family),
				"table":       llx.StringData(ch.Table),
				"name":        llx.StringData(ch.Name),
				"type":        llx.StringData(ch.Type),
				"hook":        llx.StringData(ch.Hook),
				"prio":        prio,
				"policy":      llx.StringData(policy),
				"isBaseChain": llx.BoolData(ch.IsBase()),
				"rules":       llx.ArrayData(rules, types.Resource("nftables.config.rule")),
				"file":        llx.ResourceData(chainFile, "file"),
			})
			if err != nil {
				return nil, err
			}
			chains = append(chains, chain)
		}

		tableFile, err := newFileResource(c.MqlRuntime, t.File)
		if err != nil {
			return nil, err
		}
		table, err := CreateResource(c.MqlRuntime, "nftables.config.table", map[string]*llx.RawData{
			"__id":   llx.StringData(prefix + t.Family + "/" + t.Name),
			"family": llx.StringData(t.Family),
			"name":   llx.StringData(t.Name),
			"chains": llx.ArrayData(chains, types.Resource("nftables.config.chain")),
			"rules":  llx.ArrayData(tableRules, types.Resource("nftables.config.rule")),
			"file":   llx.ResourceData(tableFile, "file"),
		})
		if err != nil {
			return nil, err
		}
		tables = append(tables, table)
	}
	return tables, nil
}

func (c *mqlNftablesConfig) chains() ([]any, error) {
	tables := c.GetTables()
	if tables.Error != nil {
		return nil, tables.Error
	}
	out := []any{}
	for _, raw := range tables.Data {
		out = append(out, raw.(*mqlNftablesConfigTable).Chains.Data...)
	}
	return out, nil
}

func (c *mqlNftablesConfig) rules() ([]any, error) {
	tables := c.GetTables()
	if tables.Error != nil {
		return nil, tables.Error
	}
	out := []any{}
	for _, raw := range tables.Data {
		out = append(out, raw.(*mqlNftablesConfigTable).Rules.Data...)
	}
	return out, nil
}
