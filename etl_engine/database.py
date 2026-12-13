"""
Module quản lý cơ sở dữ liệu SQLite cho hệ thống ETL Ẩn danh hóa và Che giấu dữ liệu.
Lưu trữ:
- raw_records: dữ liệu nguồn sau giai đoạn Extract
- processed_records: dữ liệu sạch sau giai đoạn Transform (Masking & Anonymization)
- token_vault: kho ánh xạ Token <-> Giá trị gốc đã mã hóa AES-256-GCM
- audit_logs: nhật ký kiểm toán các phiên chạy ETL và truy cập dữ liệu
"""

from contextlib import closing, contextmanager
import json
import os
import sqlite3
from datetime import datetime
from typing import Any, Dict, Iterator, List, Optional


class DatabaseManager:
    def __init__(self, db_path: str = "database.db"):
        self.db_path = db_path
        parent = os.path.dirname(os.path.abspath(db_path))
        if parent and not os.path.exists(parent):
            os.makedirs(parent, exist_ok=True)
        self.init_db()

    @contextmanager
    def get_connection(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_db(self) -> None:
        with self.get_connection() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS raw_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    record_code TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    cccd TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    bank_account TEXT NOT NULL,
                    age INTEGER NOT NULL,
                    gender TEXT NOT NULL,
                    district TEXT NOT NULL,
                    city TEXT NOT NULL,
                    income REAL NOT NULL,
                    diagnosis TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS processed_records (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    record_code TEXT NOT NULL,
                    full_name TEXT NOT NULL,
                    cccd TEXT NOT NULL,
                    email TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    bank_account TEXT NOT NULL,
                    age_group TEXT NOT NULL,
                    gender TEXT NOT NULL,
                    location TEXT NOT NULL,
                    income_dp REAL NOT NULL,
                    diagnosis TEXT NOT NULL,
                    suppressed INTEGER DEFAULT 0,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS token_vault (
                    token TEXT PRIMARY KEY,
                    field_name TEXT NOT NULL,
                    encrypted_value TEXT NOT NULL,
                    nonce TEXT NOT NULL,
                    tag TEXT NOT NULL,
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    run_id TEXT NOT NULL,
                    action TEXT NOT NULL,
                    record_count INTEGER NOT NULL,
                    k_target INTEGER DEFAULT 0,
                    k_achieved INTEGER DEFAULT 0,
                    epsilon REAL DEFAULT 0.0,
                    risk_before REAL DEFAULT 0.0,
                    risk_after REAL DEFAULT 0.0,
                    policy_json TEXT,
                    timestamp TEXT NOT NULL
                );
                """
            )
            conn.commit()

    def clear_raw_records(self) -> None:
        with self.get_connection() as conn:
            conn.execute("DELETE FROM raw_records")
            conn.commit()

    def insert_raw_records(self, records: List[Dict[str, Any]], replace: bool = True) -> int:
        with self.get_connection() as conn:
            if replace:
                conn.execute("DELETE FROM raw_records")
            conn.executemany(
                """
                INSERT INTO raw_records (
                    record_code, full_name, cccd, email, phone, bank_account,
                    age, gender, district, city, income, diagnosis
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        r["record_code"],
                        r["full_name"],
                        r["cccd"],
                        r["email"],
                        r["phone"],
                        r["bank_account"],
                        int(r["age"]),
                        r["gender"],
                        r["district"],
                        r["city"],
                        float(r["income"]),
                        r["diagnosis"],
                    )
                    for r in records
                ],
            )
            conn.commit()
        return len(records)

    def fetch_raw_records(self) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT record_code, full_name, cccd, email, phone, bank_account,
                       age, gender, district, city, income, diagnosis
                FROM raw_records
                ORDER BY id ASC
                """
            ).fetchall()
            return [dict(row) for row in rows]

    def save_processed_records(self, run_id: str, records: List[Dict[str, Any]]) -> int:
        with self.get_connection() as conn:
            conn.execute("DELETE FROM processed_records WHERE run_id = ?", (run_id,))
            conn.executemany(
                """
                INSERT INTO processed_records (
                    run_id, record_code, full_name, cccd, email, phone, bank_account,
                    age_group, gender, location, income_dp, diagnosis, suppressed
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        run_id,
                        r["record_code"],
                        r["full_name"],
                        r["cccd"],
                        r["email"],
                        r["phone"],
                        r["bank_account"],
                        str(r["age_group"]),
                        r["gender"],
                        r["location"],
                        float(r["income_dp"]),
                        r["diagnosis"],
                        int(r.get("suppressed", 0)),
                    )
                    for r in records
                ],
            )
            conn.commit()
        return len(records)

    def fetch_processed_records(self, run_id: Optional[str] = None) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            if run_id is None:
                latest = conn.execute(
                    "SELECT run_id FROM processed_records ORDER BY id DESC LIMIT 1"
                ).fetchone()
                if not latest:
                    return []
                run_id = latest["run_id"]
            rows = conn.execute(
                """
                SELECT run_id, record_code, full_name, cccd, email, phone, bank_account,
                       age_group, gender, location, income_dp, diagnosis, suppressed
                FROM processed_records
                WHERE run_id = ?
                ORDER BY id ASC
                """,
                (run_id,),
            ).fetchall()
            return [dict(row) for row in rows]

    def store_token(
        self, token: str, field_name: str, encrypted_value: str, nonce: str, tag: str
    ) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO token_vault (token, field_name, encrypted_value, nonce, tag)
                VALUES (?, ?, ?, ?, ?)
                """,
                (token, field_name, encrypted_value, nonce, tag),
            )
            conn.commit()

    def lookup_token(self, token: str) -> Optional[Dict[str, Any]]:
        with self.get_connection() as conn:
            row = conn.execute(
                "SELECT token, field_name, encrypted_value, nonce, tag, created_at FROM token_vault WHERE token = ?",
                (token,),
            ).fetchone()
            return dict(row) if row else None

    def list_tokens(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                "SELECT token, field_name, encrypted_value, created_at FROM token_vault ORDER BY created_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]

    def add_audit_log(
        self,
        run_id: str,
        action: str,
        record_count: int,
        k_target: int = 0,
        k_achieved: int = 0,
        epsilon: float = 0.0,
        risk_before: float = 0.0,
        risk_after: float = 0.0,
        policy: Optional[Dict[str, Any]] = None,
    ) -> None:
        with self.get_connection() as conn:
            conn.execute(
                """
                INSERT INTO audit_logs (
                    run_id, action, record_count, k_target, k_achieved, epsilon,
                    risk_before, risk_after, policy_json, timestamp
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    action,
                    record_count,
                    k_target,
                    k_achieved,
                    epsilon,
                    risk_before,
                    risk_after,
                    json.dumps(policy or {}, ensure_ascii=False),
                    datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                ),
            )
            conn.commit()

    def fetch_audit_logs(self, limit: int = 20) -> List[Dict[str, Any]]:
        with self.get_connection() as conn:
            rows = conn.execute(
                """
                SELECT id, run_id, action, record_count, k_target, k_achieved, epsilon,
                       risk_before, risk_after, policy_json, timestamp
                FROM audit_logs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
            return [dict(row) for row in rows]
