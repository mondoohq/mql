// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package processes

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseFlags(t *testing.T) {
	cmd := "etcd --advertise-client-urls=https://192.168.99.101:2379 --cert-file=/var/lib/minikube/certs/etcd/server.crt --client-cert-auth=true --data-dir=/var/lib/minikube/etcd --initial-advertise-peer-urls=https://192.168.99.101:2380 --initial-cluster=m01=https://192.168.99.101:2380 --key-file=/var/lib/minikube/certs/etcd/server.key --listen-client-urls=https://127.0.0.1:2379,https://192.168.99.101:2379 --listen-metrics-urls=http://127.0.0.1:2381 --listen-peer-urls=https://192.168.99.101:2380 --name=m01 --peer-cert-file=/var/lib/minikube/certs/etcd/peer.crt --peer-client-cert-auth=true --peer-key-file=/var/lib/minikube/certs/etcd/peer.key --peer-trusted-ca-file=/var/lib/minikube/certs/etcd/ca.crt --snapshot-count=10000 --trusted-ca-file=/var/lib/minikube/certs/etcd/ca.crt"

	fs := FlagSet{}
	err := fs.ParseCommand(cmd)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"advertise-client-urls":       "https://192.168.99.101:2379",
		"cert-file":                   "/var/lib/minikube/certs/etcd/server.crt",
		"client-cert-auth":            "true",
		"data-dir":                    "/var/lib/minikube/etcd",
		"initial-advertise-peer-urls": "https://192.168.99.101:2380",
		"initial-cluster":             "m01=https://192.168.99.101:2380",
		"key-file":                    "/var/lib/minikube/certs/etcd/server.key",
		"listen-client-urls":          "https://127.0.0.1:2379,https://192.168.99.101:2379",
		"listen-metrics-urls":         "http://127.0.0.1:2381",
		"listen-peer-urls":            "https://192.168.99.101:2380",
		"name":                        "m01", "peer-cert-file": "/var/lib/minikube/certs/etcd/peer.crt",
		"peer-client-cert-auth": "true",
		"peer-key-file":         "/var/lib/minikube/certs/etcd/peer.key",
		"peer-trusted-ca-file":  "/var/lib/minikube/certs/etcd/ca.crt",
		"snapshot-count":        "10000",
		"trusted-ca-file":       "/var/lib/minikube/certs/etcd/ca.crt",
	}, fs.actual)
}

func TestParseShorthand(t *testing.T) {
	cmd := "go run apps/mondoo/mondoo.go shell -t ssh://docker@1.1.1.1 -i ~/.minikube/machines/minikube/id_rsa"
	fs := FlagSet{}
	err := fs.ParseCommand(cmd)
	require.NoError(t, err)
	assert.Equal(t, map[string]string{
		"t": "ssh://docker@1.1.1.1",
		"i": "~/.minikube/machines/minikube/id_rsa",
	}, fs.actual)
}

type testSet struct {
	cmd   string
	flags map[string]string
}

func TestFlagParser(t *testing.T) {
	tests := []testSet{
		{
			cmd: "/usr/local/bin/kube-proxy --config=/var/lib/kube-proxy/config.conf --hostname-override=minikube",
			flags: map[string]string{
				"config":            "/var/lib/kube-proxy/config.conf",
				"hostname-override": "minikube",
			},
		},
		{
			cmd: "/usr/bin/containerd-shim-runc-v2 -namespace moby -id 233b77262f559db23e3f663c21174dc346aaa025f39ef9643ba068fee0b87912 -address /var/run/docker/containerd/containerd.sock",
			flags: map[string]string{
				"namespace": "moby",
				"id":        "233b77262f559db23e3f663c21174dc346aaa025f39ef9643ba068fee0b87912",
				"address":   "/var/run/docker/containerd/containerd.sock",
			},
		},
		{
			cmd: "kube-apiserver --advertise-address=192.168.99.103 --allow-privileged=true --authorization-mode=Node,RBAC --client-ca-file=/var/lib/minikube/certs/ca.crt --enable-admission-plugins=NamespaceLifecycle,LimitRanger,ServiceAccount,DefaultStorageClass,DefaultTolerationSeconds,NodeRestriction,MutatingAdmissionWebhook,ValidatingAdmissionWebhook,ResourceQuota --enable-bootstrap-token-auth=true --etcd-cafile=/var/lib/minikube/certs/etcd/ca.crt --etcd-certfile=/var/lib/minikube/certs/apiserver-etcd-client.crt --etcd-keyfile=/var/lib/minikube/certs/apiserver-etcd-client.key --etcd-servers=https://127.0.0.1:2379 --insecure-port=0 --kubelet-client-certificate=/var/lib/minikube/certs/apiserver-kubelet-client.crt --kubelet-client-key=/var/lib/minikube/certs/apiserver-kubelet-client.key --kubelet-preferred-address-types=InternalIP,ExternalIP,Hostname --proxy-client-cert-file=/var/lib/minikube/certs/front-proxy-client.crt --proxy-client-key-file=/var/lib/minikube/certs/front-proxy-client.key --requestheader-allowed-names=front-proxy-client --requestheader-client-ca-file=/var/lib/minikube/certs/front-proxy-ca.crt --requestheader-extra-headers-prefix=X-Remote-Extra- --requestheader-group-headers=X-Remote-Group --requestheader-username-headers=X-Remote-User --secure-port=8443 --service-account-issuer=https://kubernetes.default.svc.cluster.local --service-account-key-file=/var/lib/minikube/certs/sa.pub --service-account-signing-key-file=/var/lib/minikube/certs/sa.key --service-cluster-ip-range=10.96.0.0/12 --tls-cert-file=/var/lib/minikube/certs/apiserver.crt --tls-private-key-file=/var/lib/minikube/certs/apiserver.key",
			flags: map[string]string{
				"advertise-address":                  "192.168.99.103",
				"allow-privileged":                   "true",
				"authorization-mode":                 "Node,RBAC",
				"client-ca-file":                     "/var/lib/minikube/certs/ca.crt",
				"enable-admission-plugins":           "NamespaceLifecycle,LimitRanger,ServiceAccount,DefaultStorageClass,DefaultTolerationSeconds,NodeRestriction,MutatingAdmissionWebhook,ValidatingAdmissionWebhook,ResourceQuota",
				"enable-bootstrap-token-auth":        "true",
				"etcd-cafile":                        "/var/lib/minikube/certs/etcd/ca.crt",
				"etcd-certfile":                      "/var/lib/minikube/certs/apiserver-etcd-client.crt",
				"etcd-keyfile":                       "/var/lib/minikube/certs/apiserver-etcd-client.key",
				"etcd-servers":                       "https://127.0.0.1:2379",
				"insecure-port":                      "0",
				"kubelet-client-certificate":         "/var/lib/minikube/certs/apiserver-kubelet-client.crt",
				"kubelet-client-key":                 "/var/lib/minikube/certs/apiserver-kubelet-client.key",
				"kubelet-preferred-address-types":    "InternalIP,ExternalIP,Hostname",
				"proxy-client-cert-file":             "/var/lib/minikube/certs/front-proxy-client.crt",
				"proxy-client-key-file":              "/var/lib/minikube/certs/front-proxy-client.key",
				"requestheader-allowed-names":        "front-proxy-client",
				"requestheader-client-ca-file":       "/var/lib/minikube/certs/front-proxy-ca.crt",
				"requestheader-extra-headers-prefix": "X-Remote-Extra-",
				"requestheader-group-headers":        "X-Remote-Group",
				"requestheader-username-headers":     "X-Remote-User",
				"secure-port":                        "8443",
				"service-account-issuer":             "https://kubernetes.default.svc.cluster.local",
				"service-account-key-file":           "/var/lib/minikube/certs/sa.pub",
				"service-account-signing-key-file":   "/var/lib/minikube/certs/sa.key",
				"service-cluster-ip-range":           "10.96.0.0/12",
				"tls-cert-file":                      "/var/lib/minikube/certs/apiserver.crt",
				"tls-private-key-file":               "/var/lib/minikube/certs/apiserver.key",
			},
		},
		{
			cmd: "/usr/bin/kubelet --cloud-provider aws --config /etc/kubernetes/kubelet/kubelet-config.json --kubeconfig /var/lib/kubelet/kubeconfig --container-runtime docker --network-plugin cni --node-ip=192.168.32.78 --pod-infra-container-image=1234567.dkr.ecr.us-east-2.amazonaws.com/eks/pause:3.1-eksbuild.1 --v=2 --node-labels=eks.amazonaws.com/sourceLaunchTemplateVersion=1,alpha.eksctl.io/nodegroup-name=ng-1c08897f,alpha.eksctl.io/cluster-name=cluster1,eks.amazonaws.com/nodegroup-image=ami-0656dd273bd6e9a2f,eks.amazonaws.com/capacityType=ON_DEMAND,eks.amazonaws.com/nodegroup=ng-1c08897f,eks.amazonaws.com/sourceLaunchTemplateId=lt-079b3a8f38d6aa1a9 --max-pods=29",
			flags: map[string]string{
				"cloud-provider":            "aws",
				"config":                    "/etc/kubernetes/kubelet/kubelet-config.json",
				"container-runtime":         "docker",
				"kubeconfig":                "/var/lib/kubelet/kubeconfig",
				"max-pods":                  "29",
				"network-plugin":            "cni",
				"node-ip":                   "192.168.32.78",
				"pod-infra-container-image": "1234567.dkr.ecr.us-east-2.amazonaws.com/eks/pause:3.1-eksbuild.1",
				"v":                         "2",
				"node-labels":               "eks.amazonaws.com/sourceLaunchTemplateVersion=1,alpha.eksctl.io/nodegroup-name=ng-1c08897f,alpha.eksctl.io/cluster-name=cluster1,eks.amazonaws.com/nodegroup-image=ami-0656dd273bd6e9a2f,eks.amazonaws.com/capacityType=ON_DEMAND,eks.amazonaws.com/nodegroup=ng-1c08897f,eks.amazonaws.com/sourceLaunchTemplateId=lt-079b3a8f38d6aa1a9",
			},
		},
		{
			cmd:   "tini -- fleetcontroller gitjob --gitjob-image rancher/fleet:v0.10.2",
			flags: map[string]string{},
		},
		{
			cmd: "/sbin/agetty -o -p -- \\u --noclear - linux",
			flags: map[string]string{
				"o": "",
				"p": "",
			},
		},
		{
			// FreeBSD periodic(8) runs as `#!/bin/sh -`; ps on 13.5 and 15.1
			// shows the lone "-" before the script path.
			cmd:   "/bin/sh - /usr/sbin/periodic daily",
			flags: map[string]string{},
		},
		{
			cmd:   "/bin/sh - /usr/local/etc/periodic/security/460.pkg-checksum",
			flags: map[string]string{},
		},
		{
			cmd: "/usr/bin/tool ---weird -=x --good=1",
			flags: map[string]string{
				"good": "1",
			},
		},
		{
			// ps prints argv unquoted, so an apostrophe leaves an unbalanced quote
			cmd: "/bin/sh -c echo don't --verbose",
			flags: map[string]string{
				"c":       "echo",
				"verbose": "",
			},
		},
	}

	for i := range tests {
		test := tests[i]
		fs := FlagSet{}
		err := fs.ParseCommand(test.cmd)
		require.NoError(t, err)
		assert.Equal(t, test.flags, fs.actual, test.cmd)
	}
}

// POSIX command lines keep shell-style splitting. Captured from Debian 12 and
// RHEL 9 EC2 instances, over SSH (ps) and on the host (/proc).
func TestParseCommandPOSIX(t *testing.T) {
	tests := []testSet{
		// a process without a command line has no flags
		{cmd: "", flags: map[string]string{}},
		{cmd: "   ", flags: map[string]string{}},
		// kernel threads: /proc falls back to comm, ps brackets the name
		{cmd: "kthreadd", flags: map[string]string{}},
		{cmd: "[kthreadd]", flags: map[string]string{}},
		{
			// a backslash escapes the next character, and -- ends the flags
			cmd:   `/sbin/agetty -o -p -- \u --noclear - linux`,
			flags: map[string]string{"o": "", "p": ""},
		},
		{
			cmd:   "/usr/bin/python3 -Es /usr/sbin/tuned -l -P",
			flags: map[string]string{"Es": "/usr/sbin/tuned", "l": "", "P": ""},
		},
		{
			// quotes group an argument that contains a space
			cmd:   `/usr/bin/tool --name "a b" C:\x`,
			flags: map[string]string{"name": "a b"},
		},
	}
	for _, test := range tests {
		fs := FlagSet{}
		require.NoError(t, fs.ParseCommand(test.cmd))
		assert.Equal(t, test.flags, fs.Map(), test.cmd)
	}
}

// A flag that carries its value after "=" takes no value from the next word,
// so that word stays an operand. The command lines are systemd's PID 1 on
// SLES 15 SP7 and openSUSE Leap 16.0, as /proc/1/cmdline reports them.
func TestParseFlagsEqualsValueKeepsNextWord(t *testing.T) {
	tests := []testSet{
		{
			cmd: "/usr/lib/systemd/systemd --switched-root --system --deserialize=35 dis_ucode_ldr",
			flags: map[string]string{
				"switched-root": "",
				"system":        "",
				"deserialize":   "35",
			},
		},
		{
			cmd: "/usr/lib/systemd/systemd --system --deserialize=30 dis_ucode_ldr",
			flags: map[string]string{
				"system":      "",
				"deserialize": "30",
			},
		},
		{
			cmd: "prog -o=1 operand",
			flags: map[string]string{
				"o": "1",
			},
		},
		{
			// without "=" the next word is still read as the value
			cmd: "prog --config /etc/prog.conf -v 2",
			flags: map[string]string{
				"config": "/etc/prog.conf",
				"v":      "2",
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.cmd, func(t *testing.T) {
			fs := FlagSet{}
			require.NoError(t, fs.ParseCommand(tc.cmd))
			assert.Equal(t, tc.flags, fs.Map())
		})
	}
}

// Flag names keep their case on POSIX systems, where -D and -d are different
// flags, and positional words are operands, not flags.
func TestParseCommandKeepsCase(t *testing.T) {
	tests := []testSet{
		{
			// Measured: Debian 13 and Ubuntu 24.04, `ps -eo args`, 2026-12-04
			cmd:   "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups",
			flags: map[string]string{"D": "[listener]"},
		},
		{
			// Measured: Debian 13 and Ubuntu 24.04, `ps -eo args`, 2026-12-04
			cmd:   "/usr/sbin/rsyslogd -n -iNONE",
			flags: map[string]string{"n": "", "iNONE": ""},
		},
		{
			// Measured: Ubuntu 24.04, `ps -eo args`, 2026-12-04
			cmd:   "/usr/sbin/cron -f -P",
			flags: map[string]string{"f": "", "P": ""},
		},
		{
			// Synthetic: -d and -D side by side stay two flags; no target showed this.
			cmd:   "/usr/sbin/sshd -d -D",
			flags: map[string]string{"d": "", "D": ""},
		},
		{
			// Synthetic: a POSIX word starting with "/" is a path operand, not a switch.
			cmd:   "/usr/bin/tool /C --Config=/etc/x",
			flags: map[string]string{"Config": "/etc/x"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.cmd, func(t *testing.T) {
			fs := FlagSet{}
			require.NoError(t, fs.ParseCommand(tc.cmd))
			assert.Equal(t, tc.flags, fs.Map())
		})
	}
}

// argv from /proc/<pid>/cmdline keeps an argument with spaces as one word,
// where the space-joined command splits it (captured on RHEL 9).
func TestParseArgv(t *testing.T) {
	argv := []string{"python3", "-c", "import time; time.sleep(100000)", "--cfg=/etc/x.conf", "operand1", "-v", "2", "--name", "two words", "--opt=a b"}
	fs := FlagSet{}
	require.NoError(t, fs.ParseArgv(argv))
	assert.Equal(t, map[string]string{
		"c":        "import time; time.sleep(100000)",
		"cfg":      "/etc/x.conf",
		"operand1": "",
		"v":        "2",
		"name":     "two words",
		"opt":      "a b",
	}, fs.Map())
}

// A flag that carries its value after "=" leaves the next word an operand
// (#11490), from argv too: systemd 25x's PID 1 on RHEL 10.
func TestParseArgv_EqualsValue(t *testing.T) {
	fs := FlagSet{}
	require.NoError(t, fs.ParseArgv([]string{"/usr/lib/systemd/systemd", "--switched-root", "--system", "--deserialize=30"}))
	assert.Equal(t, map[string]string{"switched-root": "", "system": "", "deserialize": "30"}, fs.Map())
}

// A process that rewrote its title into one string (sshd, nginx, postgres)
// has no argv boundaries left; its title is split like the command was.
func TestParseArgv_RewrittenTitle(t *testing.T) {
	fs := FlagSet{}
	require.NoError(t, fs.ParseArgv([]string{"sshd: /usr/sbin/sshd -D [listener] 0 of 200-300 startups"}))
	assert.Equal(t, "[listener]", fs.Map()["d"]) // names are lowercased
}

func TestParseArgv_Empty(t *testing.T) {
	fs := FlagSet{}
	require.NoError(t, fs.ParseArgv(nil))
	assert.Empty(t, fs.Map())
}

// agetty's unit passes `-o '-p -- \u'`: the value of -o starts with "-" but
// is no flag, and the "--" inside it does not end the options. argv captured
// on Ubuntu 24.04 (serial-getty@ttyS0 and getty@tty1).
func TestParseArgv_DashValueWithSpaces(t *testing.T) {
	fs := FlagSet{}
	require.NoError(t, fs.ParseArgv([]string{"/sbin/agetty", "-o", "-p -- \\u", "--keep-baud", "115200,57600,38400,9600", "-", "vt220"}))
	assert.Equal(t, map[string]string{
		"o":         "-p -- \\u",
		"keep-baud": "115200,57600,38400,9600",
		"-":         "",
		"vt220":     "",
	}, fs.Map())

	fs = FlagSet{}
	require.NoError(t, fs.ParseArgv([]string{"/sbin/agetty", "-o", "-p -- \\u", "--noclear", "-", "linux"}))
	assert.Equal(t, map[string]string{"o": "-p -- \\u", "noclear": "", "-": "", "linux": ""}, fs.Map())
}

// A "-" word with spaces where no flag precedes it is an operand, not a flag
// named "p -- \u".
func TestParseArgv_SpacedOperand(t *testing.T) {
	fs := FlagSet{}
	require.NoError(t, fs.ParseArgv([]string{"prog", "--x=1", "-p -- \\u"}))
	assert.Equal(t, map[string]string{"x": "1", "-p -- \\u": ""}, fs.Map())
}
