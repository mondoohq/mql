// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package resources

import (
	"strconv"
	"strings"

	"go.mondoo.com/mql/llx"
	"go.mondoo.com/mql/providers-sdk/v1/plugin"
	"go.mondoo.com/mql/providers/os/resources/bind9"
	"go.mondoo.com/mql/types"
)

// bind9TLSEphemeral is the built-in tls configuration: a self-signed
// certificate named generates at startup.
const bind9TLSEphemeral = "ephemeral"

// bind9TLSNone is the tls name that means no TLS.
const bind9TLSNone = "none"

// mqlBind9TlsConfigInternal carries the file paths resolved against the
// directory option, so file resources are created only when asked for.
type mqlBind9TlsConfigInternal struct {
	certPath    string
	keyPath     string
	caPath      string
	dhparamPath string
}

// bind9OptionalBool reads a yes/no statement, null when it is absent.
func bind9OptionalBool(stmts []bind9.Statement, name string) *llx.RawData {
	s := bind9.First(stmts, name)
	if s == nil || s.IsBlock() {
		return llx.BoolDataPtr(nil)
	}
	return llx.BoolData(bind9IsYes(s.Arg(0)))
}

func (b *mqlBind9) newBind9TlsConfig(name string, builtin bool, s *bind9.Statement) (*mqlBind9TlsConfig, error) {
	var block []bind9.Statement
	declaredIn := ""
	if s != nil {
		block = s.Block
		declaredIn = s.File
	}

	res, err := CreateResource(b.MqlRuntime, "bind9.tlsConfig", map[string]*llx.RawData{
		"__id":                llx.StringData(b.confPath + "/tls/" + name),
		"name":                llx.StringData(name),
		"builtin":             llx.BoolData(builtin),
		"protocols":           llx.ArrayData(bind9StringList(block, "protocols"), types.String),
		"ciphers":             llx.StringData(bind9.Value(block, "ciphers")),
		"cipherSuites":        llx.StringData(bind9.Value(block, "cipher-suites")),
		"preferServerCiphers": bind9OptionalBool(block, "prefer-server-ciphers"),
		"sessionTickets":      bind9OptionalBool(block, "session-tickets"),
		"remoteHostname":      llx.StringData(bind9.Value(block, "remote-hostname")),
	})
	if err != nil {
		return nil, err
	}
	tls := res.(*mqlBind9TlsConfig)
	// named runs in the directory option, so a relative file is read from
	// there.
	resolve := func(stmt string) string {
		return bind9ResolveZonePath(bind9.Value(block, stmt), b.baseDir, declaredIn)
	}
	tls.certPath = resolve("cert-file")
	tls.keyPath = resolve("key-file")
	tls.caPath = resolve("ca-file")
	tls.dhparamPath = resolve("dhparam-file")
	return tls, nil
}

func (b *mqlBind9) tlsConfigs() ([]any, error) {
	if err := b.parse(); err != nil {
		return nil, err
	}
	out := []any{}
	for _, s := range bind9.Find(b.cfg.Statements, "tls") {
		if !s.IsBlock() {
			continue
		}
		tls, err := b.newBind9TlsConfig(s.Arg(0), false, &s)
		if err != nil {
			return nil, err
		}
		out = append(out, tls)
	}
	return out, nil
}

// tlsConfigByName resolves the tls name a listener uses. nil means plain DNS.
func (b *mqlBind9) tlsConfigByName(name string) (*mqlBind9TlsConfig, error) {
	if name == "" || name == bind9TLSNone {
		return nil, nil
	}
	if name == bind9TLSEphemeral {
		return b.newBind9TlsConfig(name, true, nil)
	}
	declared := b.GetTlsConfigs()
	if declared.Error != nil {
		return nil, declared.Error
	}
	for _, t := range declared.Data {
		tls := t.(*mqlBind9TlsConfig)
		if tls.Name.Data == name {
			return tls, nil
		}
	}
	// named refuses to load a listener naming an undeclared tls statement.
	return nil, nil
}

// bind9OptionalFile returns the file at path, or marks the field null when
// the statement declares none.
func bind9OptionalFile(runtime *plugin.Runtime, field *plugin.TValue[*mqlFile], path string) (*mqlFile, error) {
	if path == "" {
		field.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	f, err := CreateResource(runtime, "file", map[string]*llx.RawData{
		"path": llx.StringData(path),
	})
	if err != nil {
		return nil, err
	}
	return f.(*mqlFile), nil
}

func (t *mqlBind9TlsConfig) certificateFile() (*mqlFile, error) {
	return bind9OptionalFile(t.MqlRuntime, &t.CertificateFile, t.certPath)
}

func (t *mqlBind9TlsConfig) keyFile() (*mqlFile, error) {
	return bind9OptionalFile(t.MqlRuntime, &t.KeyFile, t.keyPath)
}

func (t *mqlBind9TlsConfig) caFile() (*mqlFile, error) {
	return bind9OptionalFile(t.MqlRuntime, &t.CaFile, t.caPath)
}

func (t *mqlBind9TlsConfig) dhparamFile() (*mqlFile, error) {
	return bind9OptionalFile(t.MqlRuntime, &t.DhparamFile, t.dhparamPath)
}

func (t *mqlBind9TlsConfig) certificates() ([]any, error) {
	if t.certPath == "" {
		return []any{}, nil
	}
	return readCertificatesFromPath(t.MqlRuntime, t.certPath)
}

func (t *mqlBind9TlsConfig) caCertificates() ([]any, error) {
	if t.caPath == "" {
		return []any{}, nil
	}
	return readCertificatesFromPath(t.MqlRuntime, t.caPath)
}

type mqlBind9ListenerInternal struct {
	tlsName string
	server  *mqlBind9
}

func (b *mqlBind9) listeners() ([]any, error) {
	block, err := b.optionsBlock()
	if err != nil {
		return nil, err
	}
	out := []any{}
	for i, l := range bind9.Listeners(block) {
		addrs := make([]any, 0, len(l.Addresses))
		for _, a := range l.Addresses {
			addrs = append(addrs, a)
		}
		res, err := CreateResource(b.MqlRuntime, "bind9.listener", map[string]*llx.RawData{
			"__id":      llx.StringData(b.confPath + "/listener/" + strconv.Itoa(i)),
			"ipv6":      llx.BoolData(l.IPv6),
			"port":      llx.IntData(l.Port),
			"addresses": llx.ArrayData(addrs, types.String),
			"http":      llx.StringData(l.HTTP),
			"proxy":     llx.StringData(strings.ToLower(l.Proxy)),
		})
		if err != nil {
			return nil, err
		}
		listener := res.(*mqlBind9Listener)
		listener.tlsName = l.TLS
		listener.server = b
		out = append(out, listener)
	}
	return out, nil
}

func (l *mqlBind9Listener) tlsConfig() (*mqlBind9TlsConfig, error) {
	var tls *mqlBind9TlsConfig
	if l.server != nil {
		var err error
		tls, err = l.server.tlsConfigByName(l.tlsName)
		if err != nil {
			return nil, err
		}
	}
	if tls == nil {
		l.TlsConfig.State = plugin.StateIsSet | plugin.StateIsNull
		return nil, nil
	}
	return tls, nil
}
