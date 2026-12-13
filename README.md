# Hệ thống Ẩn danh hóa và Che giấu dữ liệu trong quá trình Trích xuất và Biến đổi dữ liệu (ETL)

Bài tập lớn học phần **An toàn và Bảo mật thông tin** — Trường Công nghệ Thông tin và Truyền thông, Đại học Công nghiệp Hà Nội (HaUI).

## 1. Giới thiệu
Hệ thống minh họa đầy đủ quy trình tích hợp các kỹ thuật **Che giấu dữ liệu (Data Masking)** và **Ẩn danh hóa dữ liệu (Data Anonymization)** ngay trong giai đoạn **Trích xuất và Biến đổi dữ liệu (Extract – Transform – Load / ETL)**:
- **Extract & PII Discovery**: Nạp dữ liệu mẫu hoặc file CSV, tự động quét và phân loại cột theo 3 nhóm: Định danh trực tiếp (Direct Identifiers), Bán định danh (Quasi-Identifiers) và Thuộc tính nhạy cảm (Sensitive Attributes).
- **Data Masking**: Partial Masking / Redaction (SĐT, Email, CCCD, Số thẻ), Pseudonymization (HMAC-SHA256), Synthetic Substitution, Shuffling và Vault Tokenization sử dụng mã hóa xác thực **AES-256-GCM**.
- **Data Anonymization**: Tổng quát hóa phân cấp (Hierarchy Generalization cho Tuổi & Địa lý), Suppression bản ghi ngoại lai, cưỡng chế chuẩn **k-Anonymity**, kiểm tra **l-Diversity** và **Differential Privacy (Laplace Mechanism)** trên dữ liệu số (Thu nhập).
- **Privacy & Utility Evaluation**: Đo lường rủi ro tái định danh (Prosecutor Risk, Average Re-identification Risk), độ mất mát thông tin (NCP) và sai số thống kê trung bình.
- **Load & Audit**: Lưu kết quả vào SQLite (`database.db`), xuất file sạch CSV/JSON, ghi nhận nhật ký kiểm toán (`audit_logs`) và hỗ trợ giải mã Token có kiểm soát quyền bằng Master Key.

## 2. Cấu trúc dự án
```text
etl-anonymization-masking/
├── app.py                   # Web Server (Client-Server, http://127.0.0.1:5000/)
├── cli_demo.py              # Script demo dòng lệnh & kiểm tra SQLite database.db
├── etl_engine/
│   ├── __init__.py
│   ├── extract.py           # Trích xuất dữ liệu, sinh mẫu & phát hiện PII
│   ├── masking.py           # Data Masking, HMAC-SHA256, Tokenization AES-256-GCM
│   ├── anonymization.py     # Generalization, Suppression, k-Anonymity, l-Diversity, Laplace DP
│   ├── metrics.py           # Đánh giá rủi ro tái định danh & độ hữu ích dữ liệu
│   ├── database.py          # Quản lý SQLite (raw_records, processed_records, token_vault, audit_logs)
│   └── pipeline.py          # Điều phối toàn bộ luồng ETL
├── templates/
│   └── index.html           # Giao diện web quản trị ETL
├── static/
│   ├── style.css
│   └── app.js
├── tests/
│   └── test_etl.py          # Bộ kiểm thử tự động (12 test cases)
├── data/                    # Dữ liệu nguồn mẫu (CSV)
├── output/                  # Dữ liệu sạch sau ETL (CSV/JSON)
└── requirements.txt
```

## 3. Hướng dẫn chạy hệ thống
1. (Tùy chọn) Cài đặt `pycryptodomex` để bật AES-256-GCM tăng tốc phần cứng:
   ```bash
   pip install -r requirements.txt
   ```
2. Khởi chạy Web Application:
   ```bash
   python app.py
   ```
   Mở trình duyệt truy cập `http://127.0.0.1:5000/`.
3. Chạy bản demo dòng lệnh (CLI):
   ```bash
   python cli_demo.py
   ```
4. Chạy bộ kiểm thử tự động:
   ```bash
   python -m unittest discover -s tests -v
   ```
