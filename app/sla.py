from datetime import date, datetime, timedelta

from app.models.enums import UNRESOLVED_STATUSES, FindingStatus, Severity

SLA_DAYS = {
    Severity.critical: 7,
    Severity.high: 30,
    Severity.medium: 90,
    Severity.low: 180,
    Severity.none: 180,
}


def due_date(first_detected_at: datetime, level: Severity) -> date:
    """Срок считается от первого обнаружения и повторным обнаружением не продлевается."""
    return first_detected_at.date() + timedelta(days=SLA_DAYS[level])


def is_overdue(due: date, status: FindingStatus, today: date) -> bool:
    return due < today and status in UNRESOLVED_STATUSES
