# Architecture decision records

Each file here records one decision: its context, the decision, its security
and performance implications, its consequences and the alternatives
considered. The org-wide guide and template are in
[mondoohq/.github](https://github.com/mondoohq/.github/tree/main/docs/adr).

## Ids: the UTC minute the ADR was created

A new ADR is identified by the UTC minute its file was created, not by a
sequence number. Take the id once, when you create the file:

```bash
date -u +%Y%m%d%H%M   # 202611291542 -> docs/adr/ADR-202611291542-short-title.md
```

- The file is `ADR-YYYYMMDDHHMM-short-title.md` and its heading
  `# ADR-YYYYMMDDHHMM: Title`.
- Refer to it as `ADR-YYYYMMDDHHMM`, in prose, in code comments and in the
  descriptions of PRs that implement it. The id is final from the start, so
  nothing is renamed or rewritten when the PR merges.
- Do not add a new `NNN-` file. The three-digit sequence is closed.

**Why.** Until 2026-11-29 an ADR took the highest number on `main` plus one.
Every open PR computed the same number, so only the first to merge kept it
and the others had to renumber, along with every reference to them in code
comments and PR descriptions. A timestamp needs no coordination, and merge
order no longer matters.

**ADRs with a three-digit number keep it.** `ADR 046` still means
`046-structured-provider-errors.md`. Do not rename them: their numbers appear
in code comments, PR descriptions and other ADRs.

No sequence check covers `docs/adr/`.

## Drafts

A working document that is not yet proposed may be `draft-short-title.md`.
When it is proposed, give it an id as above, from the minute it is renamed.
