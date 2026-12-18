// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package connection

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// Synthetic: a local TLS listener stands in for mongod; the handshake
// parameters are pinned on the server side so each one is known.
func startTLSListener(t *testing.T, cfg *tls.Config) (string, *x509.Certificate) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "mongod.example.test"},
		DNSNames:     []string{"mongod.example.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Certificates = []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}

	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.(*tls.Conn).Handshake()
				buf := make([]byte, 1)
				_, _ = c.Read(buf)
			}(c)
		}
	}()
	return ln.Addr().String(), leaf
}

func TestProbeTLS(t *testing.T) {
	t.Run("TLS 1.2 with a pinned suite and curve", func(t *testing.T) {
		addr, leaf := startTLSListener(t, &tls.Config{
			MinVersion:       tls.VersionTLS12,
			MaxVersion:       tls.VersionTLS12,
			CipherSuites:     []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384},
			CurvePreferences: []tls.CurveID{tls.CurveP384},
		})
		s, err := probeTLS(addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		if s.Version != "TLS 1.2" || s.CipherSuite != "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384" || s.KeyExchangeGroup != "secp384r1" {
			t.Errorf("session = %+v", s)
		}
		if len(s.Certificates) != 1 || !s.Certificates[0].Equal(leaf) {
			t.Errorf("certificates = %v", s.Certificates)
		}
	})

	t.Run("TLS 1.3 with the hybrid post-quantum group", func(t *testing.T) {
		addr, _ := startTLSListener(t, &tls.Config{
			MinVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		})
		s, err := probeTLS(addr, &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			t.Fatal(err)
		}
		if s.Version != "TLS 1.3" || s.KeyExchangeGroup != "X25519MLKEM768" {
			t.Errorf("session = %+v", s)
		}
	})

	t.Run("verification uses the driver's configuration", func(t *testing.T) {
		// The listener's certificate is self-signed, so a configuration that
		// verifies must refuse it, as the driver would.
		addr, _ := startTLSListener(t, &tls.Config{})
		if _, err := probeTLS(addr, &tls.Config{}); err == nil {
			t.Error("an untrusted certificate must fail the probe")
		}
	})

	t.Run("SNI defaults to the host", func(t *testing.T) {
		var gotSNI string
		addr, _ := startTLSListener(t, &tls.Config{
			GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
				gotSNI = hello.ServerName
				return nil, nil
			},
		})
		_, port, _ := net.SplitHostPort(addr)
		if _, err := probeTLS(net.JoinHostPort("localhost", port), &tls.Config{InsecureSkipVerify: true}); err != nil {
			t.Fatal(err)
		}
		if gotSNI != "localhost" {
			t.Errorf("SNI = %q, want localhost", gotSNI)
		}
	})
}

func TestKeyExchangeGroupName(t *testing.T) {
	for id, want := range map[tls.CurveID]string{
		0:                     "",
		tls.CurveP256:         "secp256r1",
		tls.CurveP384:         "secp384r1",
		tls.CurveP521:         "secp521r1",
		tls.X25519:            "x25519",
		tls.X25519MLKEM768:    "X25519MLKEM768",
		tls.SecP256r1MLKEM768: "SecP256r1MLKEM768",
	} {
		if got := keyExchangeGroupName(id); got != want {
			t.Errorf("%d: got %q, want %q", id, got, want)
		}
	}
}

// TLS is probed with the driver's configuration whichever way it was turned
// on, and only then.
func TestClientOptionsKeepsTLSProbeConfig(t *testing.T) {
	for name, tc := range map[string]struct {
		opts map[string]string
		want bool
	}{
		"--tls flag":           {map[string]string{OptionTLS: "true"}, true},
		"tls=true in the URI":  {map[string]string{OptionHost: "mongodb://db.example.com/?tls=true"}, true},
		"no TLS":               {map[string]string{}, false},
		"tls=false in the URI": {map[string]string{OptionHost: "mongodb://db.example.com/?tls=false"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			c := newTestConn(t, tc.opts)
			if _, err := c.clientOptions(); err != nil {
				t.Fatal(err)
			}
			if got := c.tlsProbeConfig != nil; got != tc.want {
				t.Errorf("probe config set = %v, want %v", got, tc.want)
			}
		})
	}
}

// Without TLS there is no session, and nothing is dialed.
func TestTLSSessionWithoutTLS(t *testing.T) {
	c := newTestConn(t, map[string]string{OptionHost: "127.0.0.1", OptionPort: "1"})
	_, ok, err := c.TLSSession()
	if err != nil || ok {
		t.Errorf("got ok=%v err=%v, want no session and no error", ok, err)
	}
}

// A TLS connection to one server reports the probed session.
func TestTLSSessionOneServer(t *testing.T) {
	addr, leaf := startTLSListener(t, &tls.Config{MinVersion: tls.VersionTLS13})
	host, port, _ := net.SplitHostPort(addr)
	c := newTestConn(t, map[string]string{OptionHost: host, OptionPort: port, OptionTLSInsecure: "true"})
	s, ok, err := c.TLSSession()
	if err != nil || !ok {
		t.Fatalf("got ok=%v err=%v", ok, err)
	}
	if s.Version != "TLS 1.3" || len(s.Certificates) != 1 || !s.Certificates[0].Equal(leaf) {
		t.Errorf("session = %+v", s)
	}
}

func TestReachesOneServer(t *testing.T) {
	for host, want := range map[string]bool{
		"db.example.com": true,
		"mongodb://db.example.com:27017/?tls=true":    true,
		"mongodb://a.example.com,b.example.com/?rs=0": false,
		"mongodb+srv://cluster.example.com/":          false,
	} {
		c := newTestConn(t, map[string]string{OptionHost: host})
		if got := c.reachesOneServer(); got != want {
			t.Errorf("%s: got %v, want %v", host, got, want)
		}
	}
}

// A connection string naming several hosts never reports a session, and does
// not dial to find out.
func TestTLSSessionSeveralHosts(t *testing.T) {
	c := newTestConn(t, map[string]string{OptionHost: "mongodb://a.invalid,b.invalid/?tls=true"})
	_, ok, err := c.TLSSession()
	if err != nil || ok {
		t.Errorf("got ok=%v err=%v, want no session and no error", ok, err)
	}
	if c.client != nil {
		t.Error("the client must not be dialed")
	}
}
