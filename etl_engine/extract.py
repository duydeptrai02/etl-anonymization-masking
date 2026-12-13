"""
Giai đoạn 1 (Extract & PII Discovery):
- Sinh bộ dữ liệu mẫu y tế - khách hàng Việt Nam chân thực (60 bản ghi).
- Trích xuất dữ liệu từ file CSV hoặc bảng SQLite nguồn.
- Tự động quét và phân loại thuộc tính dữ liệu (PII Classification):
  + Direct Identifiers (Định danh trực tiếp): full_name, cccd, email, phone, bank_account
  + Quasi-Identifiers (Bán định danh - QI): age, gender, district, city
  + Sensitive Attributes (Thuộc tính nhạy cảm): income, diagnosis
"""

import csv
import io
import os
import random
import re
from typing import Any, Dict, List


PII_PATTERNS = {
    "cccd": re.compile(r"^\d{12}$"),
    "email": re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"),
    "phone": re.compile(r"^(0|\+84)(3|5|7|8|9)\d{8}$"),
    "bank_account": re.compile(r"^\d{4}-\d{4}-\d{4}-\d{4}$"),
}

COLUMN_CATALOG = {
    "record_code": {
        "label": "Mã hồ sơ",
        "category": "Metadata",
        "sensitivity": "Thấp",
        "recommended_technique": "Giữ nguyên hoặc Pseudonymization",
    },
    "full_name": {
        "label": "Họ và tên",
        "category": "Direct Identifier (PII)",
        "sensitivity": "Rất cao",
        "recommended_technique": "Pseudonymization / Substitution",
    },
    "cccd": {
        "label": "Số CCCD",
        "category": "Direct Identifier (PII)",
        "sensitivity": "Rất cao",
        "recommended_technique": "Tokenization (AES-256-GCM) / HMAC-SHA256",
    },
    "email": {
        "label": "Email",
        "category": "Direct Identifier (PII)",
        "sensitivity": "Cao",
        "recommended_technique": "Partial Masking (Redaction)",
    },
    "phone": {
        "label": "Số điện thoại",
        "category": "Direct Identifier (PII)",
        "sensitivity": "Cao",
        "recommended_technique": "Partial Masking (Giữ 3 đầu, 3 cuối)",
    },
    "bank_account": {
        "label": "Số thẻ / Tài khoản",
        "category": "Direct Identifier (PCI/PII)",
        "sensitivity": "Rất cao",
        "recommended_technique": "Format-Preserving Masking / Tokenization",
    },
    "age": {
        "label": "Tuổi",
        "category": "Quasi-Identifier (QI)",
        "sensitivity": "Trung bình",
        "recommended_technique": "Generalization (Khoảng tuổi k-Anonymity)",
    },
    "gender": {
        "label": "Giới tính",
        "category": "Quasi-Identifier (QI)",
        "sensitivity": "Trung bình",
        "recommended_technique": "Giữ nguyên / k-Anonymity QI",
    },
    "district": {
        "label": "Quận / Huyện",
        "category": "Quasi-Identifier (QI)",
        "sensitivity": "Trung bình",
        "recommended_technique": "Generalization lên Tỉnh/Thành phố hoặc Vùng",
    },
    "city": {
        "label": "Tỉnh / Thành phố",
        "category": "Quasi-Identifier (QI)",
        "sensitivity": "Trung bình",
        "recommended_technique": "Generalization lên Khu vực (Bắc/Trung/Nam)",
    },
    "income": {
        "label": "Thu nhập (triệu VNĐ/tháng)",
        "category": "Sensitive Attribute",
        "sensitivity": "Cao",
        "recommended_technique": "Differential Privacy (Nhiễu Laplace)",
    },
    "diagnosis": {
        "label": "Chẩn đoán bệnh lý",
        "category": "Sensitive Attribute (PHI)",
        "sensitivity": "Rất cao",
        "recommended_technique": "Bảo vệ bằng k-Anonymity & l-Diversity",
    },
}

REQUIRED_FIELDS = [
    "record_code",
    "full_name",
    "cccd",
    "email",
    "phone",
    "bank_account",
    "age",
    "gender",
    "district",
    "city",
    "income",
    "diagnosis",
]


def _remove_accents(text: str) -> str:
    table = str.maketrans(
        "áàảãạăắằẳẵặâấầẩẫậđéèẻẽẹêếềểễệíìỉĩịóòỏõọôốồổỗộơớờởỡợúùủũụưứừửữựýỳỷỹỵ"
        "ÁÀẢÃẠĂẮẰẲẴẶÂẤẦẨẪẬĐÉÈẺẼẸÊẾỀỂỄỆÍÌỈĨỊÓÒỎÕỌÔỐỒỔỖỘƠỚỜỞỠỢÚÙỦŨỤƯỨỪỬỮỰÝỲỶỸỴ",
        "aaaaaaaaaaaaaaaaadeeeeeeeeeeeiiiiiooooooooooooooooouuuuuuuuuuuyyyyy"
        "AAAAAAAAAAAAAAAAADEEEEEEEEEEEIIIIIOOOOOOOOOOOOOOOOOUUUUUUUUUUUYYYYY",
    )
    return text.translate(table)


def generate_sample_dataset(count: int = 60, seed: int = 2026) -> List[Dict[str, Any]]:
    """Sinh bộ dữ liệu khách hàng - bệnh nhân Việt Nam mô phỏng thực tế."""
    rng = random.Random(seed)
    last_names = [
        "Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Huỳnh",
        "Phan", "Vũ", "Võ", "Đặng", "Bùi", "Đỗ", "Hồ", "Ngô",
    ]
    middle_male = ["Văn", "Đức", "Minh", "Quang", "Hữu", "Tuấn", "Gia", "Hoàng"]
    middle_female = ["Thị", "Thu", "Ngọc", "Phương", "Quỳnh", "Thanh", "Minh", "Khánh"]
    first_male = ["An", "Bình", "Cường", "Dũng", "Hùng", "Khánh", "Long", "Nam", "Phong", "Quân", "Sơn", "Tuấn"]
    first_female = ["Anh", "Chi", "Dung", "Hà", "Hương", "Lan", "Linh", "Mai", "Ngọc", "Thảo", "Trang", "Yến"]

    locations = [
        ("Cầu Giấy", "Hà Nội"),
        ("Bắc Từ Liêm", "Hà Nội"),
        ("Đống Đa", "Hà Nội"),
        ("Hai Bà Trưng", "Hà Nội"),
        ("Quận 1", "TP.HCM"),
        ("Quận 3", "TP.HCM"),
        ("Quận 7", "TP.HCM"),
        ("Thủ Đức", "TP.HCM"),
        ("Hải Châu", "Đà Nẵng"),
        ("Thanh Khê", "Đà Nẵng"),
        ("Ngũ Hành Sơn", "Đà Nẵng"),
        ("Lê Chân", "Hải Phòng"),
    ]
    diagnoses = [
        "Tăng huyết áp",
        "Tiểu đường tuýp 2",
        "Viêm dạ dày",
        "Rối loạn mỡ máu",
        "Hen phế quản",
        "Đau cột sống thắt lưng",
    ]
    phone_prefixes = ["091", "098", "097", "096", "090", "093", "086", "038", "035"]
    email_domains = ["gmail.com", "haui.edu.vn", "outlook.com", "vnpt.vn"]

    records: List[Dict[str, Any]] = []
    for idx in range(1, count + 1):
        gender = rng.choice(["Nam", "Nữ"])
        ln = rng.choice(last_names)
        if gender == "Nam":
            mn = rng.choice(middle_male)
            fn = rng.choice(first_male)
        else:
            mn = rng.choice(middle_female)
            fn = rng.choice(first_female)
        full_name = f"{ln} {mn} {fn}"

        age = rng.randint(20, 68)
        birth_year = 2026 - age
        province_code = rng.choice(["001", "079", "048", "031", "036"])
        gender_digit = "0" if (gender == "Nam" and birth_year < 2000) else (
            "1" if (gender == "Nữ" and birth_year < 2000) else ("2" if gender == "Nam" else "3")
        )
        cccd = f"{province_code}{gender_digit}{str(birth_year)[-2:]}{rng.randint(100000, 999999)}"

        slug = _remove_accents(f"{fn}.{ln}").lower().replace(" ", "")
        email = f"{slug}{idx:02d}@{rng.choice(email_domains)}"
        phone = f"{rng.choice(phone_prefixes)}{rng.randint(1000000, 9999999)}"
        bank_account = (
            f"{rng.randint(4000, 5999)}-{rng.randint(1000, 9999)}-"
            f"{rng.randint(1000, 9999)}-{rng.randint(1000, 9999)}"
        )
        district, city = rng.choice(locations)
        income = round(rng.uniform(8.5, 48.0), 1)
        diagnosis = rng.choice(diagnoses)

        records.append(
            {
                "record_code": f"HS{idx:04d}",
                "full_name": full_name,
                "cccd": cccd,
                "email": email,
                "phone": phone,
                "bank_account": bank_account,
                "age": age,
                "gender": gender,
                "district": district,
                "city": city,
                "income": income,
                "diagnosis": diagnosis,
            }
        )
    return records


def save_records_to_csv(records: List[Dict[str, Any]], csv_path: str) -> str:
    parent = os.path.dirname(os.path.abspath(csv_path))
    if parent and not os.path.exists(parent):
        os.makedirs(parent, exist_ok=True)
    if not records:
        raise ValueError("Danh sách bản ghi rỗng, không thể xuất CSV.")
    fieldnames = list(records[0].keys())
    with open(csv_path, "w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(records)
    return csv_path


def extract_from_csv_text(csv_text: str) -> List[Dict[str, Any]]:
    """Trích xuất bản ghi từ nội dung chuỗi CSV (hỗ trợ UTF-8 BOM)."""
    cleaned = csv_text.lstrip("\ufeff")
    reader = csv.DictReader(io.StringIO(cleaned))
    if not reader.fieldnames:
        raise ValueError("File CSV không có dòng tiêu đề hợp lệ.")
    missing = [col for col in REQUIRED_FIELDS if col not in reader.fieldnames]
    if missing:
        raise ValueError(f"File CSV thiếu các cột bắt buộc: {', '.join(missing)}")

    records: List[Dict[str, Any]] = []
    for row in reader:
        if not any(str(v).strip() for v in row.values() if v is not None):
            continue
        records.append(
            {
                "record_code": str(row["record_code"]).strip(),
                "full_name": str(row["full_name"]).strip(),
                "cccd": str(row["cccd"]).strip(),
                "email": str(row["email"]).strip(),
                "phone": str(row["phone"]).strip(),
                "bank_account": str(row["bank_account"]).strip(),
                "age": int(float(str(row["age"]).strip())),
                "gender": str(row["gender"]).strip(),
                "district": str(row["district"]).strip(),
                "city": str(row["city"]).strip(),
                "income": round(float(str(row["income"]).strip()), 2),
                "diagnosis": str(row["diagnosis"]).strip(),
            }
        )
    if not records:
        raise ValueError("Không tìm thấy bản ghi hợp lệ nào trong file CSV.")
    return records


def extract_from_csv_file(csv_path: str) -> List[Dict[str, Any]]:
    with open(csv_path, "r", encoding="utf-8-sig") as f:
        return extract_from_csv_text(f.read())


def detect_pii_schema(records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Quét mẫu dữ liệu nguồn và phân loại các cột theo mức độ nhạy cảm PII
    kết hợp kiểm tra biểu thức chính quy (Regex Pattern Detection).
    """
    if not records:
        return []

    sample = records[: min(len(records), 50)]
    results: List[Dict[str, Any]] = []

    for col in records[0].keys():
        meta = COLUMN_CATALOG.get(
            col,
            {
                "label": col,
                "category": "Khác",
                "sensitivity": "Thấp",
                "recommended_technique": "Kiểm tra thủ công",
            },
        )
        matched_pattern = "Theo siêu dữ liệu cột"
        match_ratio = 100.0
        for pname, regex in PII_PATTERNS.items():
            hits = sum(1 for r in sample if regex.match(str(r.get(col, "")).strip()))
            if hits / len(sample) >= 0.8:
                matched_pattern = f"Regex ({pname.upper()})"
                match_ratio = round(hits / len(sample) * 100.0, 1)
                break

        sample_val = str(sample[0].get(col, ""))
        results.append(
            {
                "column": col,
                "label": meta["label"],
                "category": meta["category"],
                "sensitivity": meta["sensitivity"],
                "detection_method": matched_pattern,
                "confidence": match_ratio,
                "sample_value": sample_val,
                "recommended_technique": meta["recommended_technique"],
            }
        )
    return results
