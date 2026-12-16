// Copyright © 2015 Jerry Jacobs <jerry.jacobs@xor-gate.org>.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package sftp

import (
	_rand "crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"github.com/stretchr/testify/assert"
	"io"
	"log"
	"net"
	"os"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"
)

type SftpFsContext struct {
	sshc   *ssh.Client
	sshcfg *ssh.ClientConfig
	sftpc  *sftp.Client
}

// TODO we only connect with hardcoded user+pass for now
// it should be possible to use $HOME/.ssh/id_rsa to login into the stub sftp server
func SftpConnect(user, password, host string) (*SftpFsContext, error) {
	/*
		pemBytes, err := os.ReadFile(os.Getenv("HOME") + "/.ssh/id_rsa")
		if err != nil {
			return nil,err
		}

		signer, err := ssh.ParsePrivateKey(pemBytes)
		if err != nil {
			return nil,err
		}

		sshcfg := &ssh.ClientConfig{
			User: user,
			Auth: []ssh.AuthMethod{
				ssh.Password(password),
				ssh.PublicKeys(signer),
			},
		}
	*/

	sshcfg := &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
		},
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	sshc, err := ssh.Dial("tcp", host, sshcfg)
	if err != nil {
		return nil, err
	}

	sftpc, err := sftp.NewClient(sshc)
	if err != nil {
		return nil, err
	}

	ctx := &SftpFsContext{
		sshc:   sshc,
		sshcfg: sshcfg,
		sftpc:  sftpc,
	}

	return ctx, nil
}

func (ctx *SftpFsContext) Disconnect() error {
	ctx.sftpc.Close()
	ctx.sshc.Close()
	return nil
}

// TODO for such a weird reason rootpath is "." when writing "file1" with afero sftp backend
func RunSftpServer() {
	debugStream := io.Discard

	// An SSH server is represented by a ServerConfig, which holds
	// certificate details and handles authentication of ServerConns.
	config := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			// Should use constant-time compare (or better, salt+hash) in
			// a production setting.
			fmt.Fprintf(debugStream, "Login: %s\n", c.User())
			if c.User() == "test" && string(pass) == "test" {
				return nil, nil
			}
			return nil, fmt.Errorf("password rejected for %q", c.User())
		},
	}

	privateBytes, err := os.ReadFile("./testdata/id_rsa")
	if err != nil {
		log.Fatal("Failed to load private key", err)
	}

	private, err := ssh.ParsePrivateKey(privateBytes)
	if err != nil {
		log.Fatal("Failed to parse private key", err)
	}

	config.AddHostKey(private)

	// Once a ServerConfig has been configured, connections can be
	// accepted.
	listener, err := net.Listen("tcp", "0.0.0.0:2022")
	if err != nil {
		log.Fatal("failed to listen for connection", err)
	}

	nConn, err := listener.Accept()
	if err != nil {
		log.Fatal("failed to accept incoming connection", err)
	}

	// Before use, a handshake must be performed on the incoming
	// net.Conn.
	conn, chans, reqs, err := ssh.NewServerConn(nConn, config)
	if err != nil {
		log.Fatal("failed to handshake", err)
	}
	defer conn.Close()

	// The incoming Request channel must be serviced.
	go ssh.DiscardRequests(reqs)

	// Service the incoming Channel channel.
	for newChannel := range chans {
		// Channels have a type, depending on the application level
		// protocol intended. In the case of an SFTP session, this is "subsystem"
		// with a payload string of "<length=4>sftp"
		fmt.Fprintf(debugStream, "Incoming channel: %s\n", newChannel.ChannelType())
		if newChannel.ChannelType() != "session" {
			err = newChannel.Reject(ssh.UnknownChannelType, "unknown channel type")
			if err != nil {
				fmt.Fprintf(debugStream, "failed to reject unknown channel type: %s\n", err.Error())
			}
			fmt.Fprintf(debugStream, "Unknown channel type: %s\n", newChannel.ChannelType())
			continue
		}
		channel, requests, err := newChannel.Accept()
		if err != nil {
			log.Fatal("could not accept channel.", err)
		}
		fmt.Fprintf(debugStream, "Channel accepted\n")

		// Sessions have out-of-band requests such as "shell",
		// "pty-req" and "env".  Here we handle only the
		// "subsystem" request.
		go func(in <-chan *ssh.Request) {
			for req := range in {
				fmt.Fprintf(debugStream, "Request: %v\n", req.Type)
				ok := false
				switch req.Type {
				case "subsystem":
					fmt.Fprintf(debugStream, "Subsystem: %s\n", req.Payload[4:])
					if string(req.Payload[4:]) == "sftp" {
						ok = true
					}
				}
				fmt.Fprintf(debugStream, " - accepted: %v\n", ok)
				if err = req.Reply(ok, nil); err != nil {
					fmt.Fprintf(debugStream, "Failed to send reply: %s\n", err.Error())
				}
			}
		}(requests)

		server, err := sftp.NewServer(channel, sftp.WithDebug(debugStream))
		if err != nil {
			log.Fatal(err)
		}
		_ = server.Serve()
		return
	}
}

// MakeSSHKeyPair make a pair of public and private keys for SSH access.
// Public key is encoded in the format for inclusion in an OpenSSH authorized_keys file.
// Private Key generated is PEM encoded
func MakeSSHKeyPair(bits int, pubKeyPath, privateKeyPath string) error {
	privateKey, err := rsa.GenerateKey(_rand.Reader, bits)
	if err != nil {
		return err
	}

	// generate and write private key as PEM
	privateKeyFile, err := os.Create(privateKeyPath)
	if err != nil {
		return err
	}
	defer privateKeyFile.Close()

	privateKeyPEM := &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(privateKey)}
	if err := pem.Encode(privateKeyFile, privateKeyPEM); err != nil {
		return err
	}

	// generate and write public key
	pub, err := ssh.NewPublicKey(&privateKey.PublicKey)
	if err != nil {
		return err
	}

	return os.WriteFile(pubKeyPath, ssh.MarshalAuthorizedKey(pub), 0o655)
}

func TestSftpCreate(t *testing.T) {
	// The sftp server under test serves from the package directory, so testdata
	// has to live at a fixed relative path rather than in t.TempDir(). Clear it
	// first and remove it afterwards: without this the directory survives the
	// run, and every subsequent invocation in the same working tree fails at
	// the Mkdir below with "file exists" before testing anything.
	//
	// That fixed path is shared state, so this test must not become parallel:
	// do not add t.Parallel() here, and do not add it to any other test in this
	// package that touches ./testdata. The RemoveAll below would delete the
	// directory out from under a concurrent test.
	require.NoError(t, os.RemoveAll("./testdata"))
	require.NoError(t, os.Mkdir("./testdata", 0o777))
	t.Cleanup(func() { _ = os.RemoveAll("./testdata") })
	require.NoError(t, MakeSSHKeyPair(1024, "./testdata/id_rsa.pub", "./testdata/id_rsa"))

	go RunSftpServer()
	time.Sleep(5 * time.Second)

	ctx, err := SftpConnect("test", "test", "localhost:2022")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ctx.Disconnect() }()

	fs := Fs{
		client: ctx.sftpc,
	}

	_ = fs.MkdirAll("testdata/dir1/dir2/dir3", os.FileMode(0o777))
	_ = fs.Mkdir("testdata/foo", os.FileMode(0o000))
	_ = fs.Chmod("testdata/foo", os.FileMode(0o700))
	_ = fs.Mkdir("testdata/bar", os.FileMode(0o777))

	file, err := fs.Create("testdata/file1")
	if err != nil {
		t.Error(err)
	}
	defer file.Close()

	_, _ = file.Write([]byte("hello "))
	_, _ = file.WriteString("world!\n")

	f1, err := fs.Open("testdata/file1")
	if err != nil {
		log.Fatalf("open: %v", err)
	}
	defer f1.Close()

	b := make([]byte, 100)

	_, _ = f1.Read(b)
	fmt.Println(string(b))

	fmt.Println("done")
	// TODO check here if "hello\tworld\n" is in buffer b
}

func TestIsProcfsFile(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		// Synthetic: procfs's own files report size 0 and are read with cat.
		{"/proc/cpuinfo", true},
		{"/proc/1/cmdline", true},
		{"/proc/self/status", true},
		{"/proc/4920/environ", true},
		{"/proc/4920/root", true},
		// Measured: on a Debian 13 host, 2026-12-16, sftp read
		// /proc/4920/exe (182952096 bytes) and the container's bind-mounted
		// /proc/4920/root/config/services.yml whole.
		{"/proc/4920/exe", false},
		{"/proc/4920/root/config/services.yml", false},
		{"/proc/4920/cwd/acme.json", false},
		{"/proc/4920/root/proc/cpuinfo", true},
		// Synthetic: paths that only look like procfs.
		{"/procfoo/bar", false},
		{"/etc/hosts", false},
		{"/proc/4920/root/../../cpuinfo", true},
	} {
		assert.Equal(t, tc.want, isProcfsFile(tc.path), tc.path)
	}
}
