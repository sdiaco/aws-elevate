# Changelog

What changed in each release, for people who install and use aws-elevate. Versions follow [semantic versioning](https://semver.org). Every release is on the [releases page](https://github.com/sdiaco/aws-elevate/releases); update the client with `aws-elevate update` and the infrastructure from **Updates** in `aws elevate ui`.

## 0.2.0 (2026-12-04)

### Added
- A rule can name several approver groups. A member of any of them approves the request; requesters still cannot approve their own. In the interface, **Who approves** lists the groups to tick, with a search box.

### Changed
- API answers and events carry `approverGroups`, a list, in place of `approverGroup`. An EventBridge rule that matches `approverGroup.name` now matches `approverGroups.name`. Rules and requests saved by earlier versions keep working as they are.
- The Lambda functions run on arm64, and `api` has 1024 MB of memory, for a quicker first request after a quiet period.
- Client and infrastructure 0.2.0 work only together. Update the infrastructure first, from **Updates** in `aws elevate ui`; `aws-elevate update` then offers the new client.

## 0.1.3 (2026-12-02)

### Security
- Permission set names in rules follow the Identity Center naming format, checked by the service and by the client before they reach the AWS configuration file. Checking rules also compares each name with the permission set it points to, and the **Permissions** tab finds permission sets by ARN.
- Request reasons accept plain text only, and the client shows text written by other users as plain text in the terminal.
- When `aws-elevate update` cannot replace the executable, it keeps the checked download in a private temporary folder.

### Documentation
- The README states the project status.
- A code of conduct (Contributor Covenant 2.1).

## 0.1.2 (2026-12-01)

### Added
- Every release file has a signed build provenance; check it with `gh attestation verify`.

### Fixed
- The stack update command in **Updates** is left-aligned, one parameter per line, in the interface and in `admin updates`.

### Documentation
- The README says that a rule's permission set is the whole role for the task, not an addition to the requester's usual access.
- A comparison with AWS TEAM.
- An animated demo of the interface, in light and dark theme, replaces the old screenshots.

## 0.1.1 (2026-11-30)

### Changed
- Approval and alert e-mails are composed by a new `notify` function: a real subject (`aws-elevate: approval needed for <rule> on <account>`), plain lines, and the approve and reject commands ready to copy. Only `notify` may publish to the two topics.
- No e-mail is sent any more for an ignored rules version. The `elevate.config.rejected` event is still published.
- Requests, history and `status` name the rule; the account id is shown small under the account name.
- Edit and delete of rules are in an **Actions** menu.
- A rule that the service refuses shows the error under the field it is about.

### Fixed
- A reason containing quotes no longer stops the approval e-mail.
- The bottom panel scrollbar is thin.

### Documentation
- Who keeps standing access and why, the events Elevate publishes, and the e-mails it sends.

## 0.1.0 (2026-11-24)

### Changed
- Long choice lists in the terminal show eight rows at a time.

### Fixed
- Grants are listed before the first rules version is published.

### Documentation
- Security policy: how to report a vulnerability.

## 0.0.4 (2026-11-23)

### Added
- Optional customer KMS key for the history and the logs.
- Optional point-in-time recovery for the history, set at install.
- History retention is a stack parameter (13 months by default, up to 120).
- The optional guardrails keep the history and its backups to the deployers.

### Changed
- Releases are published in eu-west-1 and us-east-1.

### Documentation
- The README is one path from install to first use; details moved to `docs/`.

## 0.0.3 (2026-11-23)

### Added
- `aws-elevate uninstall` is split into `infra` and `client`.
- Advanced stack settings can be given to `install`.
- A hint against personal data and a character counter under the reason.

### Fixed
- Revocation starts only after the expiry deny applies.
- Clearer progress and next steps in install, setup, submit and uninstall.

## 0.0.2 (2026-11-18)

### Added
- `aws-elevate uninstall`: checks, export of the history and rules, then a guided removal.
- An optional organization name shown in the interface.
- A new look for the terminal commands.

## 0.0.1 (2026-11-18)

First release: requests with automatic or manual approval, expiry enforced by AWS, early revocation, rules published from the interface or a file, history and export, CLI and local interface.
