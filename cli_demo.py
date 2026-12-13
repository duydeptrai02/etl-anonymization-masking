"""
Script chạy demo dòng lệnh (CLI) cho Pipeline ETL Ẩn danh hóa và Che giấu dữ liệu
và kiểm tra trực tiếp dữ liệu trong SQLite database.db.
"""

import os
import sqlite3
from etl_engine import DEFAULT_POLICY, ETLPipeline


def main() -> None:
    base_dir = os.path.dirname(os.path.abspath(__file__))
    db_path = os.path.join(base_dir, "database.db")
    sample_csv = os.path.join(base_dir, "data", "sample_patients.csv")
    output_dir = os.path.join(base_dir, "output")

    pipeline = ETLPipeline(
        db_path=db_path,
        secret_key="HaUI-ATBMTT-2026-SecretKey",
        output_dir=output_dir,
    )

    print("=== [1] EXTRACT: NAP DU LIEU NGUON & PHAT HIEN PII ===")
    load_res = pipeline.load_sample_data(count=100, sample_csv_path=sample_csv)
    print(f"Da trich xuat: {load_res['count']} ban ghi -> luu vao raw_records va {sample_csv}")
    print("Phan loai PII tu dong:")
    for col in load_res["schema"]:
        print(f"  - {col['column']:13s} | {col['category']:28s} | {col['detection_method']}")

    print("\n=== [2] TRANSFORM & LOAD: THUC THI PIPELINE ETL ===")
    result = pipeline.run_etl(policy=DEFAULT_POLICY)
    m = result["metrics"]
    print(f"Run ID          : {result['run_id']}")
    print(f"k muc tieu / dat: k_target={result['anon_summary']['k_target']} / k_achieved={m['after']['k_min']} (Dat={m['after']['k_satisfied']})")
    print(f"l-Diversity min : l_min={m['after']['l_min']}")
    print(f"So ban ghi an   : {m['suppressed_records']}/{m['total_records']}")
    print(f"Rui ro tai dinh danh TB: {m['before']['avg_reid_risk_pct']}% -> {m['after']['avg_reid_risk_pct']}% (Giam {m['after']['risk_reduction_pct']}%)")
    print(f"Thu nhap TB (DP epsilon=1.0): Truoc={m['before']['income_mean']} -> Sau={m['after']['income_mean']} (Sai lech {m['after']['income_mean_error_pct']}%)")
    print(f"Do bao toan huu ich du lieu : {m['after']['utility_retention_pct']}%")
    print(f"File xuat sach  : {result['export_files']['csv']}")

    print("\n=== [3] KIEM TRA DU LIEU TRONG CO SO DU LIEU SQLITE (database.db) ===")
    conn = sqlite3.connect(db_path)
    print("\n-- Bang raw_records (5 dong dau) --")
    print("ID | MA     | HO TEN            | CCCD         | SĐT        | TUOI | QUAN/TP")
    for row in conn.execute("SELECT id, record_code, full_name, cccd, phone, age, district, city FROM raw_records LIMIT 5"):
        print(f"{row[0]:2d} | {row[1]} | {row[2]:17s} | {row[3]} | {row[4]} | {row[5]:4d} | {row[6]}, {row[7]}")

    print("\n-- Bang processed_records (5 dong dau) --")
    print("MA     | HO TEN (PSEUDO) | CCCD (TOKEN)      | SĐT        | NHOM TUOI | VI TRI   | THU NHAP DP")
    for row in conn.execute(
        "SELECT record_code, full_name, cccd, phone, age_group, location, income_dp FROM processed_records WHERE run_id = ? LIMIT 5",
        (result["run_id"],),
    ):
        print(f"{row[0]} | {row[1]:15s} | {row[2]:17s} | {row[3]} | {row[4]:9s} | {row[5]:8s} | {row[6]}")

    print("\n-- Bang token_vault (3 dong dau - Ban ma AES-256-GCM) --")
    for row in conn.execute("SELECT token, field_name, substr(encrypted_value,1,24) FROM token_vault LIMIT 3"):
        print(f"  {row[0]} | {row[1]:12s} | AES-256-GCM: {row[2]}...")

    # Thu nghiem Detokenization hop le
    sample_token = result["processed_preview"][0]["cccd"]
    detok = pipeline.detokenize_authorized(sample_token, "HaUI-ATBMTT-2026-SecretKey")
    print(f"\n=== [4] GIAI MA TOKEN CO KIEM SOAT QUYEN (VAULT) ===")
    print(f"  Token: {detok['token']} -> CCCD goc: {detok['original_value']} (Cipher: {detok['cipher_suite']})")
    conn.close()


if __name__ == "__main__":
    main()
