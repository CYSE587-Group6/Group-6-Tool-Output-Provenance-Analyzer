"""Tests for persistent reviewer decision storage."""

import os
import sqlite3
import tempfile
import unittest

from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from review_storage import (
    initialize_database,
    save_review,
    load_latest_reviews,
    load_review_history,
    purge_expired_reviews,
)


class TestReviewStorage(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp_dir.cleanup)

        self.db_path = (
            Path(self.temp_dir.name) / "test_reviews.sqlite3"
        )

        self.review = {
            "log_hash": "a" * 64,
            "record_index": 11,
            "decision": "Hold",
            "reviewer_id": "SecurityLead-01",
            "reviewer_notes": "Verified content overlap.",
        }

    def test_database_creation(self):
        initialize_database(self.db_path)
        self.assertTrue(self.db_path.exists())

    def test_save_and_restore_review(self):
        saved = save_review(self.review, self.db_path)

        restored = load_latest_reviews(
            self.review["log_hash"],
            self.db_path,
        )

        key = f"{self.review['log_hash']}_11"

        self.assertEqual(restored[key], saved)

    def test_timestamp_is_utc(self):
        saved = save_review(self.review, self.db_path)

        timestamp = datetime.fromisoformat(
            saved["reviewed_at_utc"]
        )

        self.assertEqual(
            timestamp.utcoffset(),
            timedelta(0),
        )

    def test_decision_history_preserved(self):
        first = dict(self.review, decision="Investigate")
        second = dict(self.review, decision="Hold")

        save_review(first, self.db_path)
        save_review(second, self.db_path)

        history = load_review_history(
            self.review["log_hash"],
            11,
            self.db_path,
        )

        self.assertEqual(len(history), 2)
        self.assertEqual(history[0]["decision"], "Hold")
        self.assertEqual(
            history[1]["decision"],
            "Investigate",
        )

    def test_latest_decision_selected(self):
        save_review(self.review, self.db_path)

        updated = dict(
            self.review,
            decision="Investigate",
        )

        save_review(updated, self.db_path)

        latest = load_latest_reviews(
            self.review["log_hash"],
            self.db_path,
        )

        key = f"{self.review['log_hash']}_11"

        self.assertEqual(
            latest[key]["decision"],
            "Investigate",
        )

    def test_log_hash_isolation(self):
        save_review(self.review, self.db_path)

        unrelated = load_latest_reviews(
            "b" * 64,
            self.db_path,
        )

        self.assertEqual(unrelated, {})

    def test_record_index_isolation(self):
        save_review(self.review, self.db_path)

        unrelated = load_review_history(
            self.review["log_hash"],
            99,
            self.db_path,
        )

        self.assertEqual(unrelated, [])

    def test_missing_reviewer_id_rejected(self):
        invalid = dict(self.review)
        del invalid["reviewer_id"]

        with self.assertRaises(ValueError):
            save_review(invalid, self.db_path)

    def test_blank_reviewer_id_rejected(self):
        invalid = dict(
            self.review,
            reviewer_id="   ",
        )

        with self.assertRaises(ValueError):
            save_review(invalid, self.db_path)

    def test_blank_justification_rejected(self):
        invalid = dict(
            self.review,
            reviewer_notes="   ",
        )

        with self.assertRaises(ValueError):
            save_review(invalid, self.db_path)

    def test_invalid_decision_rejected(self):
        invalid = dict(
            self.review,
            decision="Pending",
        )

        with self.assertRaises(ValueError):
            save_review(invalid, self.db_path)

    def test_sql_special_characters_preserved(self):
        review = dict(
            self.review,
            reviewer_notes="Reviewer's evidence; SELECT *;",
        )

        save_review(review, self.db_path)

        history = load_review_history(
            review["log_hash"],
            11,
            self.db_path,
        )

        self.assertEqual(
            history[0]["reviewer_notes"],
            review["reviewer_notes"],
        )

    def test_expired_decisions_removed(self):
        save_review(self.review, self.db_path)

        expired = (
            datetime.now(timezone.utc)
            - timedelta(days=100)
        ).isoformat()

        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                """
                UPDATE review_decisions
                SET reviewed_at_utc = ?
                """,
                (expired,),
            )

        removed = purge_expired_reviews(
            retention_days=90,
            db_path=self.db_path,
        )

        self.assertEqual(removed, 1)

        self.assertEqual(
            load_latest_reviews(
                self.review["log_hash"],
                self.db_path,
            ),
            {},
        )

    def test_recent_decisions_retained(self):
        save_review(self.review, self.db_path)

        removed = purge_expired_reviews(
            retention_days=90,
            db_path=self.db_path,
        )

        self.assertEqual(removed, 0)

    def test_configurable_retention(self):
        save_review(self.review, self.db_path)

        expired = (
            datetime.now(timezone.utc)
            - timedelta(days=10)
        ).isoformat()

        with sqlite3.connect(self.db_path) as connection:
            connection.execute(
                """
                UPDATE review_decisions
                SET reviewed_at_utc = ?
                """,
                (expired,),
            )

        with patch.dict(
            os.environ,
            {"REVIEW_RETENTION_DAYS": "7"},
        ):
            removed = purge_expired_reviews(
                db_path=self.db_path,
            )

        self.assertEqual(removed, 1)

    def test_invalid_retention_rejected(self):
        with self.assertRaises(ValueError):
            purge_expired_reviews(
                retention_days=0,
                db_path=self.db_path,
            )


if __name__ == "__main__":
    unittest.main()
