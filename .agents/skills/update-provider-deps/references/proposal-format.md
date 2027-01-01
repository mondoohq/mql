# Proposing what to add

Read during Phase 6. The output of this phase is a numbered list the user picks from, not
an implementation.

## Why numbered and ranked

An SDK major typically exposes more than anyone wants to build in one PR. Handing over an
unranked pile moves the sorting work onto the user; implementing your own favourites
without asking spends their review budget on your priorities; and silently leaving things
off the list makes the choice for them. A complete, ranked list with honest effort
estimates lets them say "1, 2, and 6" in one line, or "all of it".

## Gather

One pass over every upgraded module, majors and minors:

```bash
python3 $P/discover.py /tmp/probe.json > /tmp/discover.md
```

**Tier A: new fields on resources we already ship.** Every gained field marked `not in .lr`
on a type whose values the provider reads, whether it names the type or reaches it through
a response value. That includes values that already land in a `dict` the provider builds
from the SDK struct: propose them as typed fields. Ignore parser noise (a field whose type
reads like an English word is a misparsed comment).

**Tier B: new resources.** Every new readable operation (`List*`, `Get*`, `Describe*`, a
new client in a client factory), and every service or package the SDK has that the provider
does not model. The release notes' Features Added for a major usually name new clients
explicitly; `discover.py` prints them.

## Filter before listing

Every candidate stays on the list unless it fails one of these checks, and a candidate that
fails goes under "Considered and rejected" with the reason. These are the **only** reasons:

1. **Already a typed field.** `grep -i '<fieldname>' providers/<name>/resources/*.lr` finds
   it on the resource you mean (a name may exist on a different resource). A dict key
   holding the value is not this.
2. **Stub data.** See "Before you add anything" in `schema-additions.md`: gated behind a
   request flag we don't set, documented as reserved for future use, or never returned by
   the call that would read it.
3. **Not readable.** The service has only create/update/delete methods, so it cannot back a
   read-only resource (GitLab's security-attributes service: attractive in the diff,
   unbuildable without dropping to GraphQL).
4. **Not GA.** A beta-only module or a preview api-version the cloud does not serve.
5. **Request or plumbing type.** Inputs, options, paginators, patch bodies, mocks.

Not reasons: "it flows through a dict already", "we don't model that service", "minor
bump", "low value" (rank it low instead), "the provider doesn't name that type". Saying
"considered and rejected because" for each dropped candidate stops the same candidate being
re-proposed and lets the user overrule you.

## Rank

Order by **audit value per unit of effort**, not by size.

Audit value is highest for things that answer a question a policy would ask and currently
cannot: an unset webhook secret, a trigger that starts code from an external location, an
agent with standing access to data, a backup that dies with its cluster. Capability and
cost flags rank lower. "Would a security policy read this?" is the discriminator.

Effort is roughly: **S** = fields on an existing resource, no new call. **M** = a new
resource over one list endpoint, or fields needing a new call. **L** = a service with
sub-resources, pagination, and its own error semantics.

Keep the tiers visually separate so the user can take all of Tier A cheaply without
implicitly signing up for Tier B.

## Format

```markdown
### Tier A — new fields on existing resources

1. **<provider> · <short title>** [S]
   <One or two sentences: what it reports and which question it answers.>
   Fields: `fieldOne`, `fieldTwo`, `fieldThree`

2. ...

### Tier B — new resources

7. **<provider> · <short title>** [M]
   <What the service is and why it is worth modelling.>
   API: `ListThings` / `GetThing`

### Considered and rejected

- **<thing>** — <why: already exposed / stub data / no read method>
```

Then ask which numbers they want, and wait. Don't start implementing the obvious ones while
waiting — the point of the phase is that the choice is theirs.

## After they choose

Confirm the selection back in one line, then implement per `schema-additions.md`. If a
chosen item turns out to be unbuildable once you're in the code, say so and stop rather
than substituting something else.

The selection also decides the PR split (Phase 0). Each provider the user picks a field on
gets its own PR carrying both the schema work and that provider's SDK bump; the providers
nobody picked stay in the single combined dependency PR. This is why the combined PR cannot
be opened before the user answers.
