from unittest.mock import MagicMock

import pytest

from app.core.exceptions import AppError
from app.models.enums import FindingStatus, Role
from app.models.finding import Finding
from app.services.findings import (
    actor_for,
    allowed_transitions,
    change_status,
    check_transition,
)

S = FindingStatus

ALLOWED = {
    S.new: {S.confirmed, S.false_positive},
    S.confirmed: {S.in_progress, S.false_positive},
    S.in_progress: {S.fixed, S.confirmed},
    S.fixed: {S.closed, S.confirmed},
    S.false_positive: {S.closed},
    S.closed: set(),
}


@pytest.mark.parametrize(
    ("current", "target"), [(c, t) for c, targets in ALLOWED.items() for t in targets]
)
def test_allowed_transitions_pass_for_staff(current: FindingStatus, target: FindingStatus) -> None:
    check_transition(current, target, "staff")


@pytest.mark.parametrize(
    ("current", "target"),
    [(S.new, S.closed), (S.new, S.new), (S.closed, S.confirmed), (S.confirmed, S.new)],
)
def test_forbidden_transitions_give_409_with_allowed_list(
    current: FindingStatus, target: FindingStatus
) -> None:
    with pytest.raises(AppError) as exc_info:
        check_transition(current, target, "staff")
    error = exc_info.value
    assert error.status_code == 409
    assert error.code == "FINDING_INVALID_STATUS_TRANSITION"
    assert error.details is not None
    assert set(error.details["allowed"]) == {s.value for s in ALLOWED[current]}


def test_owner_may_only_take_into_work_and_fix() -> None:
    assert allowed_transitions(S.confirmed, "owner") == [S.in_progress]
    assert S.fixed in allowed_transitions(S.in_progress, "owner")
    assert allowed_transitions(S.new, "owner") == []
    with pytest.raises(AppError) as exc_info:
        check_transition(S.new, S.confirmed, "owner")
    assert exc_info.value.status_code == 403


def test_actor_is_derived_from_role() -> None:
    assert actor_for(Role.admin) == "staff"
    assert actor_for(Role.analyst) == "staff"
    assert actor_for(Role.owner) == "owner"


def _finding(status: FindingStatus) -> Finding:
    finding = Finding()
    finding.status = status
    return finding


@pytest.mark.parametrize("comment", [None, "", "   ", "коротко"])
def test_fixed_requires_a_comment_of_ten_characters(comment: str | None) -> None:
    finding = _finding(S.in_progress)
    with pytest.raises(AppError) as exc_info:
        change_status(MagicMock(), finding, S.fixed, Role.analyst, comment)
    assert exc_info.value.status_code == 422
    assert exc_info.value.code == "FINDING_RESOLUTION_COMMENT_REQUIRED"
    assert finding.status == S.in_progress
