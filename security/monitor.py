from flask import g


def event_counts():
    db = g.db
    total = db.execute("SELECT COUNT(*) FROM security_events").fetchone()[0]
    successes = db.execute("SELECT COUNT(*) FROM security_events WHERE event_type='login_success'").fetchone()[0]
    failures = db.execute("SELECT COUNT(*) FROM security_events WHERE event_type='login_failure'").fetchone()[0]
    suspicious = db.execute(
        "SELECT COUNT(*) FROM security_events WHERE risk_level IN ('medium','high')"
    ).fetchone()[0]
    return {"total": total, "successes": successes, "failures": failures, "suspicious": suspicious}


def recent_events(limit=50):
    return g.db.execute(
        "SELECT id, timestamp, user_id, event_type, request_details, status, risk_level "
        "FROM security_events ORDER BY id DESC LIMIT ?", (min(max(int(limit), 1), 200),)
    ).fetchall()


def security_alerts():
    return g.db.execute(
        "SELECT a.id, a.title, a.severity, a.created_at, a.acknowledged, e.event_type, e.status "
        "FROM security_alerts a JOIN security_events e ON a.event_id=e.id ORDER BY a.id DESC LIMIT 100"
    ).fetchall()
