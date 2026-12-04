"""Persistent reviewer decision storage for PoC v1.0."""

import json
import os
import sqlite3

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path


DEFAULT_DB_PATH = (
    Path(__file__).resolve().parent
    / "review_data"
    / "review_decisions.sqlite3"
)

DEFAULT_RETENTION_DAYS = 90

VALID_DECISIONS = {
    "Approve",
    "Investigate",
    "Hold",
}


@contextmanager
def database_connection(db_path):
    """Open and safely close a database connection."""
    path = Path(db_path)
    path.parent.mkdir(parents=True, exist_ok=True)

    connection = sqlite3.connect(path, timeout=10)

    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database(db_path=DEFAULT_DB_PATH):
    """Create persistent reviewer decision storage."""

    with database_connection(db_path) as connection:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS review_decisions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                log_hash TEXT NOT NULL,
                record_index INTEGER NOT NULL,
                reviewed_at_utc TEXT NOT NULL,
                decision_json TEXT NOT NULL
            )
            """
        )

        connection.execute(
            """
            CREATE INDEX IF NOT EXISTS idx_review_lookup
            ON review_decisions (
                log_hash,
                record_index,
                id
            )
            """
        )


def save_review(review, db_path=DEFAULT_DB_PATH):
    """Persist a reviewer decision without overwriting history."""

    required_fields = (
        "log_hash",
        "record_index",
        "decision",
        "reviewer_id",
        "reviewer_notes",
    )

    for field in required_fields:
        if field not in review:
            raise ValueError(f"Missing required field: {field}")

    if review["decision"] not in VALID_DECISIONS:
        raise ValueError("Invalid review decision.")

    if not str(review["reviewer_id"]).strip():
        raise ValueError("Reviewer ID is required.")

    if not str(review["reviewer_notes"]).strip():
        raise ValueError("Reviewer justification is required.")

    saved_review = dict(review)

    saved_review["reviewed_at_utc"] = (
        datetime.now(timezone.utc).isoformat()
    )

    initialize_database(db_path)

    with database_connection(db_path) as connection:
        connection.execute(
            """
            INSERT INTO review_decisions (
                log_hash,
                record_index,
                reviewed_at_utc,
                decision_json
            )
            VALUES (?, ?, ?, ?)
            """,
            (
                saved_review["log_hash"],
                saved_review["record_index"],
                saved_review["reviewed_at_utc"],
                json.dumps(saved_review),
            ),
        )

    return saved_review


def load_review_history(
    log_hash,
    record_index,
    db_path=DEFAULT_DB_PATH,
):
    """Retrieve saved decisions for a specific log record."""

    initialize_database(db_path)

    with database_connection(db_path) as connection:
        rows = connection.execute(
            """
            SELECT decision_json
            FROM review_decisions
            WHERE log_hash = ?
            AND record_index = ?
            ORDER BY id DESC
            """,
            (log_hash, record_index),
        ).fetchall()

    return [json.loads(row[0]) for row in rows]


def load_latest_reviews(
    log_hash,
    db_path=DEFAULT_DB_PATH,
):
    """Retrieve the latest decision for each record in a log."""

    initialize_database(db_path)

    with database_connection(db_path) as connection:
        rows = connection.execute(
            """
            SELECT record_index, decision_json
            FROM review_decisions
            WHERE log_hash = ?
            ORDER BY id ASC
            """,
            (log_hash,),
        ).fetchall()

    reviews = {}

    for record_index, decision_json in rows:
        review_key = f"{log_hash}_{record_index}"
        reviews[review_key] = json.loads(decision_json)

    return reviews


def purge_expired_reviews(
    retention_days=None,
    db_path=DEFAULT_DB_PATH,
):
    """Remove decisions older than the retention period."""

    if retention_days is None:
        retention_days = int(
            os.getenv(
                "REVIEW_RETENTION_DAYS",
                str(DEFAULT_RETENTION_DAYS),
            )
        )

    if retention_days < 1:
        raise ValueError(
            "Retention period must be at least one day."
        )

    cutoff = (
        datetime.now(timezone.utc)
        - timedelta(days=retention_days)
    ).isoformat()

    initialize_database(db_path)

    with database_connection(db_path) as connection:
        cursor = connection.execute(
            """
            DELETE FROM review_decisions
            WHERE reviewed_at_utc < ?
            """,
            (cutoff,),
        )

        return cursor.rowcount
