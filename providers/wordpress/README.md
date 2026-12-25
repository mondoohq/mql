# WordPress Provider

The `wordpress` provider exposes the security-relevant configuration of a
WordPress site: `wp-config.php` constants, site settings, the PHP runtime and
a summary of its users. It exposes counts and booleans only, never user
logins, emails or secret values.

The provider has no live data source yet. Every value comes from a recording;
without one, each field returns `the wordpress provider reads only recorded data`.

## Usage

```shell
mql run wordpress --use-recording recording.json -c 'wordpress { version config { debug disallowFileEdit } users { administrators } }'
```

The recorded asset carries the platform id
`//platformid.api.mondoo.app/runtime/wordpress/local` and one resource per
singleton (`wordpress`, `wordpress.config`, `wordpress.settings`,
`wordpress.php`, `wordpress.users`), each with its resource name as its id.
