"""Who can do what on a grant."""

import pytest

from aws_elevate.core.authz import actions, can
from aws_elevate.core.models import (
    Approval,
    Grant,
    Group,
    Identity,
    PermissionSetRef,
    Principal,
    State,
)

REQUESTER = Principal(user_id="u-1", user_name="dev@example.com")
LEADS = Group(id="g-leads", name="leads")


def grant(state=State.PENDING, approver_groups=(LEADS,), requester=REQUESTER, task_token="tok"):
    return Grant(
        id="abcde23456",
        state=state,
        rule_id="backend-ssm-prod",
        approval=Approval.MANUAL if approver_groups else Approval.AUTO,
        config_version=1,
        requester=requester,
        approver_groups=approver_groups,
        source_ps=PermissionSetRef(arn="arn:aws:sso:::permissionSet/ssoins-1/ps-1", name="x"),
        account="111111111111",
        duration_seconds=3600,
        reason="incident",
        privileged=False,
        created_at="2026-11-15T10:00:00Z",
        task_token=task_token,
    )


def who(user_id="u-9", groups=(), admin=False, auditor=False):
    return Identity(
        user_id=user_id,
        user_name=f"{user_id}@example.com",
        group_ids=frozenset(groups),
        is_admin=admin,
        is_auditor=auditor,
    )


SELF = who("u-1")
LEAD = who("u-2", groups=["g-leads"])
ADMIN = who("u-3", admin=True)
ADMIN_IN_GROUP = who("u-4", groups=["g-leads"], admin=True)
AUDITOR = who("u-5", auditor=True)
STRANGER = who("u-6", groups=["g-other"])


@pytest.mark.parametrize(
    ("identity", "expected"),
    [
        (SELF, {"view", "cancel"}),
        (LEAD, {"view", "approve", "reject"}),
        (ADMIN, {"view"}),
        (ADMIN_IN_GROUP, {"view", "approve", "reject"}),
        (AUDITOR, {"view"}),
        (STRANGER, set()),
    ],
)
def test_pending(identity, expected):
    assert actions(identity, grant()) == expected


@pytest.mark.parametrize("identity", [SELF, LEAD, ADMIN_IN_GROUP, AUDITOR])
def test_pending_without_its_wait_token_is_starting_and_offers_no_decision(identity):
    # Approve, reject and cancel end the wait with its token: until the execution has
    # stored it, a decision could only fail with not_ready.
    assert actions(identity, grant(task_token=None)) == {"view"}


def test_approver_who_is_the_requester_cannot_approve():
    lead_requester = Principal(user_id="u-2", user_name="u-2@example.com")
    assert actions(LEAD, grant(requester=lead_requester)) == {"view", "cancel"}


@pytest.mark.parametrize("state", [State.ACTIVE, State.ACTIVATING])
@pytest.mark.parametrize(
    ("identity", "expected"),
    [
        (SELF, {"view", "revoke"}),
        (LEAD, {"view", "revoke"}),
        (ADMIN, {"view", "revoke"}),
        (AUDITOR, {"view"}),
        (STRANGER, set()),
    ],
)
def test_active(state, identity, expected):
    # activating is listed so api can answer 409 activating instead of 403.
    assert actions(identity, grant(state=state)) == expected


def test_auto_grant_has_no_approver():
    assert actions(LEAD, grant(state=State.ACTIVE, approver_groups=())) == set()


@pytest.mark.parametrize(
    ("identity", "expected"),
    [(SELF, {"view"}), (LEAD, {"view"}), (ADMIN, {"view", "redrive"}), (AUDITOR, {"view"})],
)
def test_revoke_failed_only_admin_redrives(identity, expected):
    assert actions(identity, grant(state=State.REVOKE_FAILED)) == expected


@pytest.mark.parametrize("state", [State.REVOKING, State.CLOSED])
def test_nothing_but_view_on_revoking_or_closed(state):
    for identity in (SELF, LEAD, ADMIN, AUDITOR):
        assert actions(identity, grant(state=state)) == {"view"}


def test_can():
    assert can(LEAD, "approve", grant())
    assert not can(AUDITOR, "approve", grant())


def test_a_member_of_any_approver_group_decides():
    security = Group(id="g-security", name="security")
    member = who("u-7", groups=["g-security"])
    assert actions(member, grant(approver_groups=(LEADS, security))) == {
        "view",
        "approve",
        "reject",
    }
    assert actions(LEAD, grant(approver_groups=(LEADS, security))) == {"view", "approve", "reject"}
    assert actions(STRANGER, grant(approver_groups=(LEADS, security))) == set()


def test_requester_in_an_approver_group_still_cannot_approve():
    own = grant(approver_groups=(Group(id="g-other", name="other"), LEADS))
    assert actions(who("u-1", groups=["g-leads"]), own) == {"view", "cancel"}
