# Architecture decision records

Each file here records one decision: its context, the decision, its security
and performance implications, its consequences and the alternatives
considered.

## Naming: number at merge time

A merged ADR is `NNN-<slug>.md`, with the next free number after the highest
one on `main`. The Verify Sequences check refuses a new numbered ADR that is
not above that number, and two ADRs with the same number.

An open ADR does not claim a number. Name it `draft-<slug>.md`, with the
heading `# ADR: <title>`. Files without a leading number are not sequenced,
so a draft never collides with another PR, however long it stays open.

Just before the PR merges:

1. Rename the file to the next free number on `main`:
   `git mv docs/adr/draft-<slug>.md docs/adr/NNN-<slug>.md`.
2. Set the heading to `# ADR NNN: <title>`.
3. Point every reference to the draft at `ADR NNN`: links to
   `draft-<slug>.md`, and mentions in code comments and in the descriptions
   of PRs that implement it.

A PR that implements a draft ADR refers to it by its PR number until the ADR
has a number.
