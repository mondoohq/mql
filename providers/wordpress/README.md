# WordPress Provider

The `wordpress` provider exposes the security-relevant configuration of a
WordPress site: `wp-config.php` constants, site options, the PHP runtime, a
summary of its users, and its plugins and themes. Users are only counted:
it never exposes logins, emails or secret values.

The same resources are filled in two ways:

- **Over the WordPress API.** The provider reads a live site from outside.
- **From a recording made inside the site.** Code running in WordPress
  writes every field with the same names, and the provider serves that
  recording without connecting anywhere.

A query or policy is written once and runs on both. A field one way cannot
read is an error that says why, never a guessed value.

## A live site

Sign in as an administrator with an
[application password](https://developer.wordpress.org/rest-api/using-the-rest-api/authentication/#basic-authentication-with-application-passwords):

```shell
export WORDPRESS_USER=alice
export WORDPRESS_APPLICATION_PASSWORD="abcd efgh ijkl mnop qrst uvwx"
mql shell wordpress https://www.example.com
```

`--user` and `--application-password` do the same as the environment
variables. The password is sent only over https, or to a site on this
machine. `--insecure` skips certificate verification, for lab sites only.

The provider reads the REST API, the Abilities API of WordPress 6.9 and later,
and a few pages any visitor can open. WordPress keeps `wp-config.php` and
`php.ini` out of its API, so some fields have no value on a live site and
report an error that says so:

| Field | Source on a live site |
|---|---|
| `url`, `siteUrl` | REST index (`home`, `url`) |
| `version` | `core/get-site-info` ability; else the generator of the home page or the feed |
| `multisite` | where `wp-login.php?action=register` sends a visitor |
| `environmentType` | `core/get-environment-info` ability |
| `registrationEnabled` | `wp-login.php?action=register` on a single site; a network's setting is not served |
| `xmlrpcEnabled` | a sign-in to `xmlrpc.php` with the application password (fault 405 means off) |
| `applicationPasswordsEnabled` | `application-passwords` in the REST index's `authentication` |
| `phpVersion` | `core/get-environment-info` ability; else `X-Powered-By` |
| `phpExposePhpEnabled` | `X-Powered-By: PHP/…` on the home page or the REST index |
| `administratorCount` | `/wp/v2/users?roles=administrator` total; a network's super admins are not served |
| `adminLoginExists` | `/wp/v2/users` search by username |
| `plugins` | `/wp/v2/plugins`; `autoUpdateEnabled` is not served |
| `themes` | `/wp/v2/themes`; `autoUpdateEnabled` is not served |
| the `wp-config.php` fields, `defaultRole`, `phpDisplayErrorsEnabled`, `phpAllowUrlIncludeEnabled` | not served |

Without credentials the provider reads only what a visitor can: the
addresses, the version if the site announces it, registration, application
password availability and `expose_php`.

Counts come from the lists, for example:

```shell
mql run wordpress https://www.example.com -c 'wordpress.plugins.where(active == false).length'
```

## A recording

A recording carries every field:

```shell
mql run wordpress --use-recording recording.json -c 'wordpress { version debugEnabled fileEditorEnabled administratorCount plugins { file version active } }'
```

The recorded asset carries the platform id
`//platformid.api.mondoo.app/runtime/wordpress/<host><path>`, the same one a
live read of the site gets. The recording holds one `wordpress` resource with
the id `wordpress`, one `wordpress.plugin` per plugin with its file as id
(`akismet/akismet.php`), and one `wordpress.theme` per theme with its
stylesheet as id. The `plugins` and `themes` fields of `wordpress` list those
ids. A recorded value always wins over a live one.
