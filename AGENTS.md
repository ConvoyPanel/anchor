# AGENTS.md

## Changelog

Record each change an operator would notice in `CHANGELOG.md` under `## Unreleased`, in the section it belongs to
(`Added`, `Changed`, `Fixed`, `Removed`). A release takes its notes from that section; see
[docs/RELEASING.md](docs/RELEASING.md).

## Issue references

When a change has a GitHub issue, end both its changelog entry and its commit body with it:

- Changelog: `([#123](https://github.com/ConvoyPanel/anchor/issues/123))`, or `([#123](…), in part)` when the change
  covers only some of the issue.
- Commit body: `Closes #123` on its own last line, or `Refs #123` when the change covers only some of the issue.
