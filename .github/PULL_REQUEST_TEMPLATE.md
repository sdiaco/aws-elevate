<!-- Title: Conventional Commits, it becomes the squash commit message.
     <type>(<scope>): <subject>, for example fix(client): show the account name -->

## What and why



## Checklist

- [ ] One task, targeting `develop`.
- [ ] `make check` is green locally.
- [ ] A change to an API payload, the rules or an event starts in `contract/`.
- [ ] No real account ids, user names, e-mail addresses or secrets.
- [ ] Docs and `CHANGELOG.md` (Unreleased) updated when users see the change.
- [ ] End-to-end tests run on real AWS, or say they were not run (the maintainer runs them before a release).
