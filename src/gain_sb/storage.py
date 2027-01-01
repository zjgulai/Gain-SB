"""Standard-library SQLite persistence layer for Gain-SB scan history."""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from gain_sb.models import (
    RISK_PRIORITY,
    CollectorRunResult,
    ExposureFinding,
    ExposureRegion,
    RegisteredService,
    RemediationStatus,
    RiskLevel,
    RunDiff,
    RunSummary,
    ScanReport,
)

_REGION_ORDER: dict[ExposureRegion, int] = {
    ExposureRegion.DOMESTIC: 0,
    ExposureRegion.OVERSEAS: 1,
    ExposureRegion.GLOBAL: 2,
}

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scan_runs (
    run_id TEXT PRIMARY KEY,
    generated_at TEXT NOT NULL,
    target_masked TEXT NOT NULL,
    results_json TEXT NOT NULL,
    total_findings INTEGER NOT NULL,
    high_count INTEGER NOT NULL,
    medium_count INTEGER NOT NULL,
    low_count INTEGER NOT NULL,
    info_count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS run_findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    finding_key TEXT NOT NULL,
    finding_json TEXT NOT NULL,
    region TEXT NOT NULL,
    risk_level TEXT NOT NULL,
    source_name TEXT NOT NULL,
    FOREIGN KEY(run_id) REFERENCES scan_runs(run_id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_run_findings_run_id
    ON run_findings(run_id);

CREATE INDEX IF NOT EXISTS idx_run_findings_finding_key
    ON run_findings(finding_key);

CREATE TABLE IF NOT EXISTS finding_states (
    finding_key TEXT PRIMARY KEY,
    status TEXT NOT NULL DEFAULT 'open',
    note TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS imap_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    captured_at TEXT NOT NULL,
    mailbox_masked TEXT NOT NULL,
    services_json TEXT NOT NULL
);
"""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _generate_run_id() -> str:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    return f"run_{stamp}_{uuid.uuid4().hex[:4]}"


def _finding_sort_key(finding: ExposureFinding) -> tuple[int, int, str, str]:
    return (
        RISK_PRIORITY[finding.risk_level],
        _REGION_ORDER[finding.region],
        finding.source_name,
        finding.title,
    )


def _load_run_report(conn: sqlite3.Connection, run_id: str) -> ScanReport | None:
    run_row = conn.execute(
        """
        SELECT generated_at, target_masked, results_json
        FROM scan_runs
        WHERE run_id = ?
        """,
        (run_id,),
    ).fetchone()
    if run_row is None:
        return None

    finding_rows = conn.execute(
        """
        SELECT finding_json
        FROM run_findings
        WHERE run_id = ?
        ORDER BY id ASC
        """,
        (run_id,),
    ).fetchall()

    results = [
        CollectorRunResult.model_validate(item)
        for item in json.loads(run_row["results_json"])
    ]
    findings = [
        ExposureFinding.model_validate_json(row["finding_json"])
        for row in finding_rows
    ]
    return ScanReport(
        target_masked=str(run_row["target_masked"]),
        generated_at=str(run_row["generated_at"]),
        results=results,
        findings=findings,
    )


class AuditStore:
    """Local SQLite store for scan runs, diffs, remediation states, and IMAP snapshots."""

    def __init__(self, db_path: Path = Path("data/gain_sb.db")) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            conn.execute("PRAGMA foreign_keys = ON")
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def save_scan_report(
        self, report: ScanReport, run_id: str | None = None
    ) -> str:
        """Persist a scan report, its findings, and default remediation states."""
        resolved_run_id = run_id or _generate_run_id()
        now = _utc_now_iso()
        counts = {level: 0 for level in RiskLevel}
        for finding in report.findings:
            counts[finding.risk_level] += 1

        results_json = json.dumps(
            [result.model_dump(mode="json") for result in report.results],
            ensure_ascii=False,
        )

        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scan_runs (
                    run_id, generated_at, target_masked, results_json,
                    total_findings, high_count, medium_count, low_count, info_count
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    resolved_run_id,
                    report.generated_at,
                    report.target_masked,
                    results_json,
                    len(report.findings),
                    counts[RiskLevel.HIGH],
                    counts[RiskLevel.MEDIUM],
                    counts[RiskLevel.LOW],
                    counts[RiskLevel.INFO],
                ),
            )
            for finding in report.findings:
                finding_key = finding.stable_key()
                finding_json = json.dumps(
                    finding.model_dump(mode="json"),
                    ensure_ascii=False,
                )
                conn.execute(
                    """
                    INSERT INTO run_findings (
                        run_id, finding_key, finding_json,
                        region, risk_level, source_name
                    )
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        resolved_run_id,
                        finding_key,
                        finding_json,
                        finding.region.value,
                        finding.risk_level.value,
                        finding.source_name,
                    ),
                )
                conn.execute(
                    """
                    INSERT OR IGNORE INTO finding_states (
                        finding_key, status, note, updated_at
                    )
                    VALUES (?, ?, '', ?)
                    """,
                    (finding_key, RemediationStatus.OPEN.value, now),
                )

        return resolved_run_id

    def save_imap_services(
        self, mailbox_masked: str, services: list[RegisteredService]
    ) -> int:
        """Persist a masked IMAP discovered-services snapshot and return its row id."""
        services_json = json.dumps(
            [service.model_dump(mode="json") for service in services],
            ensure_ascii=False,
        )
        with self._connect() as conn:
            cursor = conn.execute(
                """
                INSERT INTO imap_snapshots (captured_at, mailbox_masked, services_json)
                VALUES (?, ?, ?)
                """,
                (_utc_now_iso(), mailbox_masked, services_json),
            )
            if cursor.lastrowid is None:
                raise RuntimeError("SQLite did not return a rowid for imap_snapshots insert")
            return int(cursor.lastrowid)

    def get_latest_imap_services(
        self,
    ) -> tuple[str | None, list[RegisteredService]]:
        """Return the latest IMAP snapshot or (None, []) when no snapshot exists."""
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT mailbox_masked, services_json
                FROM imap_snapshots
                ORDER BY id DESC
                LIMIT 1
                """
            ).fetchone()

        if row is None:
            return (None, [])

        services = [
            RegisteredService.model_validate(item)
            for item in json.loads(row["services_json"])
        ]
        return (str(row["mailbox_masked"]), services)

    def list_runs(self, limit: int = 20) -> list[RunSummary]:
        """Return persisted scan run summaries ordered from newest to oldest."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    run_id, generated_at, target_masked, total_findings,
                    high_count, medium_count, low_count, info_count
                FROM scan_runs
                ORDER BY generated_at DESC, rowid DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

        return [
            RunSummary(
                run_id=str(row["run_id"]),
                generated_at=str(row["generated_at"]),
                target_masked=str(row["target_masked"]),
                total_findings=int(row["total_findings"]),
                high_count=int(row["high_count"]),
                medium_count=int(row["medium_count"]),
                low_count=int(row["low_count"]),
                info_count=int(row["info_count"]),
            )
            for row in rows
        ]

    def get_run_report(self, run_id: str) -> ScanReport | None:
        """Reconstruct a persisted ScanReport, or return None if run_id is absent."""
        with self._connect() as conn:
            return _load_run_report(conn, run_id)

    def diff_runs(self, base_run_id: str, target_run_id: str) -> RunDiff:
        """Compare two persisted scan runs by finding stable_key."""
        with self._connect() as conn:
            base_report = _load_run_report(conn, base_run_id)
            if base_report is None:
                raise KeyError(f"Unknown base run_id: {base_run_id}")
            target_report = _load_run_report(conn, target_run_id)
            if target_report is None:
                raise KeyError(f"Unknown target run_id: {target_run_id}")

        base_by_key = {
            finding.stable_key(): finding for finding in base_report.findings
        }
        target_by_key = {
            finding.stable_key(): finding for finding in target_report.findings
        }
        base_keys = set(base_by_key)
        target_keys = set(target_by_key)

        added = sorted(
            (target_by_key[key] for key in target_keys - base_keys),
            key=_finding_sort_key,
        )
        resolved = sorted(
            (base_by_key[key] for key in base_keys - target_keys),
            key=_finding_sort_key,
        )
        return RunDiff(
            base_run_id=base_run_id,
            target_run_id=target_run_id,
            added=added,
            resolved=resolved,
            unchanged_count=len(base_keys & target_keys),
        )

    def update_finding_status(
        self, finding_key: str, status: RemediationStatus, note: str = ""
    ) -> None:
        """Upsert remediation status and note for a finding stable key."""
        normalized_status = RemediationStatus(status).value
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO finding_states (finding_key, status, note, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(finding_key) DO UPDATE SET
                    status = excluded.status,
                    note = excluded.note,
                    updated_at = excluded.updated_at
                """,
                (finding_key, normalized_status, note, _utc_now_iso()),
            )

    def get_finding_states(self) -> dict[str, tuple[str, str]]:
        """Return all persisted remediation states keyed by finding_key."""
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT finding_key, status, note
                FROM finding_states
                """
            ).fetchall()

        return {
            str(row["finding_key"]): (str(row["status"]), str(row["note"]))
            for row in rows
        }
