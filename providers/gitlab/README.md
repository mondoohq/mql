# GitLab Provider

Use the gitlab provider to query GitLab groups, projects and instances, and to scan the infrastructure as code files
that the repositories hold.

## Authentication

Pass a personal access token:

```
mql shell gitlab --group <group> --token <token>
```

Without `--token`, the provider uses `GITLAB_TOKEN`, then `GITLAB_ACCESS_TOKEN`, then the token that `glab auth login`
saved for the GitLab host. Use `--url` or `GITLAB_HOST` for a self-managed instance:

```
mql shell gitlab --url https://gitlab.example.com --group <group> --token <token>
```

## Cloning repositories

The discovery targets that scan files (`terraform`, `k8s-manifests`, `cloudformation`, `dockerfiles`, `bicep`, `helm`
and `kustomize`) clone each repository from the HTTP clone URL that GitLab reports for it, and use the GitLab token for
the clone.

The token is not sent over plain `http`. When GitLab reports an `http://` clone URL, the clone fails with an error that
names the host. Hosts on the local machine (`localhost`, `127.0.0.0/8`, `::1`) are allowed.

- If GitLab is reachable over `https`, set `external_url` (or the "Custom Git clone URL for HTTP(S)" setting) to an
  `https://` URL, so that GitLab reports `https` clone URLs. This is needed even when `--url` is an `https` URL, for
  example when a proxy in front of GitLab terminates TLS.
- If GitLab only speaks `http`, set `MONDOO_GIT_ALLOW_HTTP_TOKEN=true` in the environment of the scan. The token then
  goes over the network unencrypted.

The rule and the setting apply to every provider that clones a repository with a token, for example repositories that
the github provider discovers on a GitHub Enterprise Server.
