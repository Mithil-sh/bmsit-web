from flask import current_app, g


def log_event(event_type, user_id=None, status="recorded", risk="low", details=""):
    """Persist concise event metadata without storing raw form submissions or credentials."""
    database = getattr(g, "db", None)
    if database is None:
        raise RuntimeError("Database connection is unavailable while recording security event")
    cursor = database.execute(
        "INSERT INTO security_events (user_id, event_type, request_details, status, risk_level) "
        "VALUES (?, ?, ?, ?, ?)",
        (str(user_id)[:80] if user_id is not None else None, event_type[:80],
         details[:500], status[:40], risk[:20] if risk else None),
    )
    if risk in ("medium", "high"):
        database.execute(
            "INSERT INTO security_alerts (event_id, title, severity) VALUES (?, ?, ?)",
            (cursor.lastrowid, f"{event_type.replace('_', ' ').title()} event", risk),
        )
    database.commit()
    current_app.logger.info("Security event recorded: type=%s status=%s risk=%s", event_type, status, risk)
    return cursor.lastrowid
