// Copyright Mondoo, Inc. 2024, 2026
// SPDX-License-Identifier: BUSL-1.1

package cloudcreds

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// kubeAuthProviderConfig declares the token keys of an auth-provider config
// for presence only. Every other key of the config is not declared.
type kubeAuthProviderConfig struct {
	IDToken      present `yaml:"id-token"`
	AccessToken  present `yaml:"access-token"`
	RefreshToken present `yaml:"refresh-token"`
}

// kubeExecEnv is one environment variable of an exec plugin: its name, and
// whether it has a value.
type kubeExecEnv struct {
	Name  string  `yaml:"name"`
	Value present `yaml:"value"`
}

// kubeUser declares only the keys of a kubeconfig user that are read.
type kubeUser struct {
	Token         present `yaml:"token"`
	TokenFile     present `yaml:"tokenFile"`
	ClientKeyData present `yaml:"client-key-data"`
	ClientKey     present `yaml:"client-key"`
	Password      present `yaml:"password"`
	AuthProvider  *struct {
		Config kubeAuthProviderConfig `yaml:"config"`
	} `yaml:"auth-provider"`
	Exec *struct {
		Args []string      `yaml:"args"`
		Env  []kubeExecEnv `yaml:"env"`
	} `yaml:"exec"`
}

// hasSecret reports whether the user holds a credential in the file or
// names a file that holds one: a token, client key or password, a token
// file or client key file, a token of an auth provider, or a secret handed
// to an exec plugin in its environment or arguments. An exec plugin that is
// given no secret obtains the credential by itself and counts as none.
func (u kubeUser) hasSecret() bool {
	if u.Token || u.TokenFile || u.ClientKeyData || u.ClientKey || u.Password {
		return true
	}
	if u.AuthProvider != nil {
		c := u.AuthProvider.Config
		if c.IDToken || c.AccessToken || c.RefreshToken {
			return true
		}
	}
	if u.Exec != nil {
		for _, env := range u.Exec.Env {
			if bool(env.Value) && secretNamePattern.MatchString(env.Name) {
				return true
			}
		}
		args := u.Exec.Args
		for i, a := range args {
			if !strings.HasPrefix(a, "-") {
				continue
			}
			flag, value, inline := strings.Cut(a, "=")
			if !secretNamePattern.MatchString(flag) {
				continue
			}
			if inline && value != "" {
				return true
			}
			if !inline && i+1 < len(args) && args[i+1] != "" && !strings.HasPrefix(args[i+1], "-") {
				return true
			}
		}
	}
	return false
}

// roleArn returns the IAM role an exec plugin assumes: the value of
// `--role-arn`, as `aws eks get-token` takes it, or of `--role` or `-r`, as
// `aws-iam-authenticator token` takes it, when it has the shape of a role
// ARN. Every other argument is dropped.
func (u kubeUser) roleArn() string {
	if u.Exec == nil {
		return ""
	}
	args := u.Exec.Args
	for i, a := range args {
		switch a {
		case "--role-arn", "--role", "-r":
			if i+1 < len(args) {
				if arn := roleArn(args[i+1]); arn != "" {
					return arn
				}
			}
		}
		for _, prefix := range []string{"--role-arn=", "--role="} {
			if v, ok := strings.CutPrefix(a, prefix); ok {
				if arn := roleArn(v); arn != "" {
					return arn
				}
			}
		}
	}
	return ""
}

type kubeconfig struct {
	Clusters []struct {
		Name    string `yaml:"name"`
		Cluster struct {
			Server string `yaml:"server"`
		} `yaml:"cluster"`
	} `yaml:"clusters"`
	Contexts []struct {
		Name    string `yaml:"name"`
		Context struct {
			Cluster string `yaml:"cluster"`
			User    string `yaml:"user"`
		} `yaml:"context"`
	} `yaml:"contexts"`
	Users []struct {
		Name string   `yaml:"name"`
		User kubeUser `yaml:"user"`
	} `yaml:"users"`
}

// ParseKubeconfig reads `~/.kube/config`. One entry per context: the
// context as name, its user as principal, its cluster's server without any
// user information, the role ARN of an exec plugin, and whether the user
// holds a secret. A user that no context names is an entry too, with the
// user as name and principal and no server, because its credential is in
// the file all the same.
func ParseKubeconfig(data []byte) ([]Entry, error) {
	var k kubeconfig
	if err := yaml.Unmarshal(data, &k); err != nil {
		return nil, yamlError(KindKubeconfig, err)
	}

	servers := map[string]string{}
	for _, c := range k.Clusters {
		if _, ok := servers[c.Name]; !ok {
			servers[c.Name] = endpoint(c.Cluster.Server)
		}
	}
	users := map[string]kubeUser{}
	for _, u := range k.Users {
		if _, ok := users[u.Name]; !ok {
			users[u.Name] = u.User
		}
	}

	res := make([]Entry, 0, len(k.Contexts))
	seen := map[string]bool{}
	referenced := map[string]bool{}
	for i, c := range k.Contexts {
		referenced[c.Context.User] = true
		name := identifier(c.Name)
		key := entryKey("context/", name, i)
		if seen[key] {
			continue
		}
		seen[key] = true
		u := users[c.Context.User]
		res = append(res, Entry{
			Kind:      KindKubeconfig,
			Key:       key,
			Name:      name,
			Principal: identifier(c.Context.User),
			Server:    servers[c.Context.Cluster],
			RoleArn:   u.roleArn(),
			HasSecret: u.hasSecret(),
		})
	}
	for i, u := range k.Users {
		if referenced[u.Name] {
			continue
		}
		name := identifier(u.Name)
		key := entryKey("user/", name, i)
		if seen[key] {
			continue
		}
		seen[key] = true
		res = append(res, Entry{
			Kind:      KindKubeconfig,
			Key:       key,
			Name:      name,
			Principal: name,
			RoleArn:   u.User.roleArn(),
			HasSecret: u.User.hasSecret(),
		})
	}
	return res, nil
}
