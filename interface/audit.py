"""Audit log bridge. Uses P2's sensing.db.audit when it exists, otherwise
just writes the entry to our log, so the interface works before P2 merges."""
import logging

log = logging.getLogger("audit")


def audit(actor: str, action: str, details: dict) -> None:
    try:
        from sensing.db import audit as db_audit
    except ImportError:
        log.info("[audit stub] %s %s %s", actor, action, details)
        return
    try:
        db_audit(actor, action, details)
    except Exception:  # auditing must never break the chat
        log.exception("audit write failed")
