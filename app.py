"""
Web Server (Client - Server) cho Hệ thống Ẩn danh hóa và Che giấu dữ liệu trong quá trình ETL.
Khởi chạy bằng lệnh: python app.py
Truy cập trình duyệt tại: http://127.0.0.1:5000/
"""

import json
import mimetypes
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from etl_engine import DEFAULT_POLICY, ETLPipeline


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "database.db")
SAMPLE_CSV_PATH = os.path.join(BASE_DIR, "data", "sample_patients.csv")
OUTPUT_DIR = os.path.join(BASE_DIR, "output")
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")
STATIC_DIR = os.path.join(BASE_DIR, "static")

MASTER_KEY = os.environ.get("ETL_MASTER_KEY", "HaUI-ATBMTT-2026-SecretKey")

pipeline = ETLPipeline(db_path=DB_PATH, secret_key=MASTER_KEY, output_dir=OUTPUT_DIR)

# Tự động khởi tạo dữ liệu mẫu lần đầu nếu database còn trống
if pipeline.get_source_overview()["count"] == 0:
    pipeline.load_sample_data(count=100, sample_csv_path=SAMPLE_CSV_PATH)


class ETLRequestHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        print(f"[{self.log_date_time_string()}] {self.address_string()} - {format % args}")

    def _send_json(self, payload: dict, status: int = 200) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, filepath: str, content_type: str = None, download_name: str = None) -> None:
        if not os.path.isfile(filepath):
            self._send_json({"error": "Không tìm thấy tài nguyên."}, status=404)
            return
        with open(filepath, "rb") as f:
            data = f.read()
        if content_type is None:
            content_type, _ = mimetypes.guess_type(filepath)
            content_type = content_type or "application/octet-stream"
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        if download_name:
            self.send_header("Content-Disposition", f'attachment; filename="{download_name}"')
        self.end_headers()
        self.wfile.write(data)

    def _read_json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", 0))
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8")
        return json.loads(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path == "/" or path == "/index.html":
            self._send_file(os.path.join(TEMPLATES_DIR, "index.html"), "text/html; charset=utf-8")
            return

        if path.startswith("/static/"):
            rel = os.path.normpath(path[len("/static/"):]).lstrip("\\/")
            full = os.path.join(STATIC_DIR, rel)
            if os.path.commonpath([STATIC_DIR, full]) == STATIC_DIR:
                self._send_file(full)
            else:
                self._send_json({"error": "Truy cập không hợp lệ."}, status=403)
            return

        if path == "/api/source":
            overview = pipeline.get_source_overview()
            self._send_json(
                {
                    "count": overview["count"],
                    "schema": overview["schema"],
                    "preview": overview["records"][:15],
                    "default_policy": DEFAULT_POLICY,
                }
            )
            return

        if path == "/api/audit":
            logs = pipeline.db.fetch_audit_logs(limit=25)
            tokens = pipeline.db.list_tokens(limit=15)
            self._send_json({"logs": logs, "tokens": tokens})
            return

        if path == "/api/export/csv":
            run_id = qs.get("run_id", [None])[0]
            try:
                csv_str = pipeline.export_processed_csv_string(run_id)
                data = ("\ufeff" + csv_str).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/csv; charset=utf-8")
                self.send_header("Content-Disposition", 'attachment; filename="sanitized_etl_output.csv"')
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)
            return

        if path == "/api/export/json":
            run_id = qs.get("run_id", [None])[0]
            rows = pipeline.db.fetch_processed_records(run_id)
            if not rows:
                self._send_json({"error": "Chưa có dữ liệu sau biến đổi để xuất."}, status=400)
                return
            data = json.dumps(rows, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Disposition", 'attachment; filename="sanitized_etl_output.json"')
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        self._send_json({"error": "Endpoint không tồn tại."}, status=404)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        try:
            if path == "/api/load-sample":
                body = self._read_json_body()
                count = int(body.get("count", 60))
                count = max(10, min(500, count))
                res = pipeline.load_sample_data(count=count, sample_csv_path=SAMPLE_CSV_PATH)
                self._send_json({"status": "ok", **res})
                return

            if path == "/api/upload-csv":
                body = self._read_json_body()
                csv_text = body.get("csv_text", "")
                if not csv_text.strip():
                    self._send_json({"error": "Nội dung file CSV trống."}, status=400)
                    return
                res = pipeline.ingest_csv_text(csv_text)
                self._send_json({"status": "ok", **res})
                return

            if path == "/api/run-etl":
                body = self._read_json_body()
                policy = body.get("policy", DEFAULT_POLICY)
                result = pipeline.run_etl(policy=policy)
                self._send_json(
                    {
                        "status": "ok",
                        "run_id": result["run_id"],
                        "policy": result["policy"],
                        "anon_summary": result["anon_summary"],
                        "metrics": result["metrics"],
                        "raw_preview": result["raw_preview"],
                        "processed_preview": result["processed_preview"],
                        "export_files": result["export_files"],
                    }
                )
                return

            if path == "/api/detokenize":
                body = self._read_json_body()
                token = str(body.get("token", "")).strip()
                admin_key = str(body.get("admin_key", "")).strip()
                if not token:
                    self._send_json({"error": "Vui lòng nhập mã Token cần tra cứu."}, status=400)
                    return
                res = pipeline.detokenize_authorized(token=token, admin_key=admin_key)
                self._send_json({"status": "ok", "result": res})
                return

            self._send_json({"error": "Endpoint không tồn tại."}, status=404)
        except PermissionError as exc:
            self._send_json({"error": str(exc)}, status=403)
        except (ValueError, KeyError) as exc:
            self._send_json({"error": str(exc)}, status=400)
        except Exception as exc:
            self._send_json({"error": f"Lỗi xử lý hệ thống: {exc}"}, status=500)


def run_server(host: str = None, port: int = None) -> None:
    env_port = os.environ.get("PORT")
    if port is None:
        port = int(env_port) if env_port else 5000
    if host is None:
        # Tự động bind 0.0.0.0 khi deploy lên Render/Railway (có biến PORT), còn chạy máy local dùng 127.0.0.1
        host = os.environ.get("HOST", "0.0.0.0" if env_port else "127.0.0.1")

    server = ThreadingHTTPServer((host, port), ETLRequestHandler)
    print("=" * 68)
    print("  HE THONG AN DANH HOA VA CHE GIAU DU LIEU TRONG QUA TRINH ETL")
    print("=" * 68)
    print(f" * Server dang chay tai: http://{host}:{port}/")
    print(f" * Co so du lieu SQLite: {DB_PATH}")
    print(f" * Master Key demo     : {MASTER_KEY}")
    print(" * Nhan CTRL+C de dung server.")
    print("=" * 68)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nDang dong server...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
