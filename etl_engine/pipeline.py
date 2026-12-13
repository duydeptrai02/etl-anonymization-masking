"""
Bộ điều phối Pipeline ETL tích hợp Ẩn danh hóa và Che giấu dữ liệu:
Extract (Trích xuất & Quét PII) -> Transform (Masking + Anonymization + DP) -> Evaluate -> Load (SQLite/CSV/JSON).
"""

import csv
import io
import json
import os
import uuid
from typing import Any, Dict, List, Optional

from .anonymization import DataAnonymizer
from .database import DatabaseManager
from .extract import (
    detect_pii_schema,
    extract_from_csv_file,
    extract_from_csv_text,
    generate_sample_dataset,
    save_records_to_csv,
)
from .masking import DataMasker
from .metrics import PrivacyMetricsEvaluator


DEFAULT_POLICY: Dict[str, Any] = {
    "masking": {
        "full_name": "pseudonymize",   # pseudonymize | substitute | shuffle | redact | none
        "cccd": "tokenize",            # tokenize | hmac | partial | redact | none
        "email": "partial",            # partial | hmac | redact | none
        "phone": "partial",            # partial | hmac | redact | none
        "bank_account": "partial",     # partial | tokenize | redact | none
    },
    "anonymization": {
        "k_target": 3,
        "age_level": 1,                # 0..3
        "location_level": 1,           # 0..3
        "auto_generalize": True,
        "allow_suppression": True,
    },
    "differential_privacy": {
        "enabled": True,
        "epsilon": 1.0,
        "sensitivity": 5.0,
    },
}


class ETLPipeline:
    """Pipeline ETL hoàn chỉnh cho bài toán Ẩn danh hóa & Che giấu dữ liệu."""

    def __init__(
        self,
        db_path: str = "database.db",
        secret_key: str = "HaUI-ATBMTT-2026-SecretKey",
        output_dir: str = "output",
    ):
        self.db = DatabaseManager(db_path)
        self.secret_key = secret_key
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)
        self.masker = DataMasker(secret_key=secret_key, db=self.db)
        self.anonymizer = DataAnonymizer()
        self.evaluator = PrivacyMetricsEvaluator()
        self.last_run: Optional[Dict[str, Any]] = None

    def load_sample_data(self, count: int = 60, sample_csv_path: Optional[str] = None) -> Dict[str, Any]:
        records = generate_sample_dataset(count=count)
        if sample_csv_path:
            save_records_to_csv(records, sample_csv_path)
        inserted = self.db.insert_raw_records(records, replace=True)
        schema = detect_pii_schema(records)
        self.db.add_audit_log(
            run_id="EXTRACT-SAMPLE",
            action=f"Trích xuất {inserted} bản ghi dữ liệu mẫu",
            record_count=inserted,
        )
        return {
            "count": inserted,
            "schema": schema,
            "preview": records[:10],
        }

    def ingest_csv_text(self, csv_text: str) -> Dict[str, Any]:
        records = extract_from_csv_text(csv_text)
        inserted = self.db.insert_raw_records(records, replace=True)
        schema = detect_pii_schema(records)
        self.db.add_audit_log(
            run_id="EXTRACT-CSV",
            action=f"Nạp và trích xuất {inserted} bản ghi từ CSV",
            record_count=inserted,
        )
        return {
            "count": inserted,
            "schema": schema,
            "preview": records[:10],
        }

    def ingest_csv_file(self, csv_path: str) -> Dict[str, Any]:
        records = extract_from_csv_file(csv_path)
        inserted = self.db.insert_raw_records(records, replace=True)
        schema = detect_pii_schema(records)
        return {"count": inserted, "schema": schema, "preview": records[:10]}

    def get_source_overview(self) -> Dict[str, Any]:
        records = self.db.fetch_raw_records()
        return {
            "count": len(records),
            "schema": detect_pii_schema(records) if records else [],
            "records": records,
        }

    def run_etl(self, policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Thực thi toàn bộ chu trình ETL: Extract -> Transform -> Evaluate -> Load."""
        merged_policy = {
            "masking": {**DEFAULT_POLICY["masking"], **(policy or {}).get("masking", {})},
            "anonymization": {**DEFAULT_POLICY["anonymization"], **(policy or {}).get("anonymization", {})},
            "differential_privacy": {
                **DEFAULT_POLICY["differential_privacy"],
                **(policy or {}).get("differential_privacy", {}),
            },
        }

        # 1. EXTRACT
        raw_records = self.db.fetch_raw_records()
        if not raw_records:
            raise ValueError("Chưa có dữ liệu nguồn. Vui lòng nạp dữ liệu mẫu hoặc tải lên file CSV.")

        run_id = f"ETL-{uuid.uuid4().hex[:8].upper()}"

        # 2. TRANSFORM - Bước A: Data Masking & Tokenization cho Direct Identifiers
        masked = self.masker.apply_masking_policy(raw_records, merged_policy["masking"])

        # 2. TRANSFORM - Bước B: Differential Privacy (Laplace Mechanism) cho thuộc tính số
        dp_cfg = merged_policy["differential_privacy"]
        with_dp = self.anonymizer.apply_differential_privacy(
            masked,
            epsilon=float(dp_cfg.get("epsilon", 1.0)),
            sensitivity=float(dp_cfg.get("sensitivity", 5.0)),
            enable=bool(dp_cfg.get("enabled", True)),
        )

        # 2. TRANSFORM - Bước C: Generalization, Suppression & k-Anonymity Enforcement
        anon_cfg = merged_policy["anonymization"]
        transformed, anon_summary = self.anonymizer.enforce_k_anonymity(
            with_dp,
            k_target=int(anon_cfg.get("k_target", 3)),
            age_level=int(anon_cfg.get("age_level", 1)),
            location_level=int(anon_cfg.get("location_level", 1)),
            auto_generalize=bool(anon_cfg.get("auto_generalize", True)),
            allow_suppression=bool(anon_cfg.get("allow_suppression", True)),
        )

        # 3. EVALUATE - Đo lường rủi ro tái định danh & độ hữu ích dữ liệu
        metrics = self.evaluator.evaluate(raw_records, transformed, anon_summary)

        # 4. LOAD - Lưu vào bảng processed_records, xuất file CSV/JSON sạch & ghi Audit Log
        self.db.save_processed_records(run_id, transformed)

        export_rows = [
            {
                "record_code": r["record_code"],
                "full_name": r["full_name"],
                "cccd": r["cccd"],
                "email": r["email"],
                "phone": r["phone"],
                "bank_account": r["bank_account"],
                "age_group": r["age_group"],
                "gender": r["gender"],
                "location": r["location"],
                "income_dp": r["income_dp"],
                "diagnosis": r["diagnosis"],
                "suppressed": r["suppressed"],
            }
            for r in transformed
        ]

        csv_out = os.path.join(self.output_dir, f"sanitized_{run_id}.csv")
        json_out = os.path.join(self.output_dir, f"sanitized_{run_id}.json")
        save_records_to_csv(export_rows, csv_out)
        with open(json_out, "w", encoding="utf-8") as jf:
            json.dump(export_rows, jf, ensure_ascii=False, indent=2)

        self.db.add_audit_log(
            run_id=run_id,
            action="Chạy ETL Ẩn danh hóa & Che giấu dữ liệu",
            record_count=len(export_rows),
            k_target=int(anon_cfg.get("k_target", 3)),
            k_achieved=int(anon_summary.get("k_achieved", 0)),
            epsilon=float(dp_cfg.get("epsilon", 1.0)) if dp_cfg.get("enabled", True) else 0.0,
            risk_before=float(metrics["before"]["avg_reid_risk_pct"]),
            risk_after=float(metrics["after"]["avg_reid_risk_pct"]),
            policy=merged_policy,
        )

        result = {
            "run_id": run_id,
            "policy": merged_policy,
            "anon_summary": anon_summary,
            "metrics": metrics,
            "raw_preview": raw_records[:15],
            "processed_preview": export_rows[:15],
            "all_processed": export_rows,
            "export_files": {"csv": csv_out, "json": json_out},
        }
        self.last_run = result
        return result

    def export_processed_csv_string(self, run_id: Optional[str] = None) -> str:
        rows = self.db.fetch_processed_records(run_id)
        if not rows:
            raise ValueError("Chưa có dữ liệu sau biến đổi để xuất.")
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        writer.writerows(rows)
        return output.getvalue()

    def detokenize_authorized(self, token: str, admin_key: str) -> Dict[str, Any]:
        if admin_key != self.secret_key:
            self.db.add_audit_log(
                run_id="VAULT-DENIED",
                action=f"Từ chối giải mã Token {token} (Sai Master Key)",
                record_count=0,
            )
            raise PermissionError("Master Key không hợp lệ. Từ chối quyền truy cập Token Vault.")
        res = self.masker.detokenize(token)
        if not res:
            raise KeyError(f"Không tìm thấy Token '{token}' trong Token Vault.")
        self.db.add_audit_log(
            run_id="VAULT-ACCESS",
            action=f"Giải mã hợp lệ Token {token} (cột {res['field_name']})",
            record_count=1,
        )
        return res
