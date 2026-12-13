"""
Module Che giấu dữ liệu (Data Masking) trong giai đoạn Transform của ETL:
- Partial Masking / Redaction (Che giấu một phần theo định dạng cho SĐT, Email, CCCD, Số thẻ)
- Pseudonymization / Synthetic Substitution (Biệt danh hóa nhất quán)
- Shuffling (Xáo trộn trong cột bảo toàn phân phối)
- HMAC-SHA256 Keyed Hashing (Băm có khóa bí mật một chiều chống Rainbow Table)
- Vault Tokenization kết hợp mã hóa AES-256-GCM (có khả năng giải mã kiểm soát quyền)
"""

import base64
import hashlib
import hmac
import random
from typing import Any, Dict, List, Optional, Tuple

try:
    from Cryptodome.Cipher import AES
    from Cryptodome.Random import get_random_bytes

    HAS_AES = True
except ImportError:
    HAS_AES = False
    import secrets

    def get_random_bytes(n: int) -> bytes:
        return secrets.token_bytes(n)


from .database import DatabaseManager


SYNTHETIC_LAST_NAMES = [
    "Nguyễn", "Trần", "Lê", "Phạm", "Hoàng", "Phan", "Vũ", "Đặng", "Bùi", "Đỗ"
]
SYNTHETIC_MID_NAMES = ["Minh", "Quang", "Thanh", "Phương", "Anh", "Gia", "Khánh", "Ngọc"]
SYNTHETIC_FIRST_NAMES = ["An", "Bình", "Châu", "Dương", "Hải", "Lâm", "Linh", "Mai", "Nam", "Trang"]


class DataMasker:
    """Thực thi các kỹ thuật Data Masking và Tokenization có kiểm soát."""

    def __init__(self, secret_key: str, db: Optional[DatabaseManager] = None):
        self.secret_key = secret_key.encode("utf-8")
        # Khóa 32-byte (256-bit) cho AES-256-GCM dẫn xuất bằng SHA-256
        self.aes_key = hashlib.sha256(self.secret_key).digest()
        self.db = db

    # --- 1. Partial Masking / Redaction ---
    @staticmethod
    def mask_phone(phone: str) -> str:
        s = str(phone).strip()
        if len(s) < 6:
            return "*" * len(s)
        return f"{s[:3]}{'*' * (len(s) - 6)}{s[-3:]}"

    @staticmethod
    def mask_email(email: str) -> str:
        s = str(email).strip()
        if "@" not in s:
            return "***"
        local, domain = s.split("@", 1)
        prefix = local[:2] if len(local) >= 2 else local[:1]
        return f"{prefix}***@{domain}"

    @staticmethod
    def mask_cccd(cccd: str) -> str:
        s = str(cccd).strip()
        if len(s) < 7:
            return "*" * len(s)
        return f"{s[:3]}{'*' * (len(s) - 6)}{s[-3:]}"

    @staticmethod
    def mask_bank_account(card: str) -> str:
        digits = "".join(ch for ch in str(card) if ch.isdigit())
        if len(digits) >= 4:
            return f"****-****-****-{digits[-4:]}"
        return "****-****-****-****"

    @staticmethod
    def redact_full(value: str) -> str:
        return "[REDACTED]"

    # --- 2. HMAC-SHA256 Keyed Pseudonymization ---
    def hmac_hash(self, value: str, length: int = 12, prefix: str = "H-") -> str:
        digest = hmac.new(self.secret_key, str(value).encode("utf-8"), hashlib.sha256).hexdigest()
        return f"{prefix}{digest[:length].upper()}"

    # --- 3. Deterministic Synthetic Substitution ---
    def substitute_name(self, original_name: str) -> str:
        digest = hmac.new(self.secret_key, str(original_name).encode("utf-8"), hashlib.sha256).digest()
        ln = SYNTHETIC_LAST_NAMES[digest[0] % len(SYNTHETIC_LAST_NAMES)]
        mn = SYNTHETIC_MID_NAMES[digest[1] % len(SYNTHETIC_MID_NAMES)]
        fn = SYNTHETIC_FIRST_NAMES[digest[2] % len(SYNTHETIC_FIRST_NAMES)]
        return f"{ln} {mn} {fn}"

    def pseudonymize_name(self, original_name: str) -> str:
        return self.hmac_hash(original_name, length=8, prefix="USR-")

    # --- 4. AES-256-GCM Encrypt / Decrypt cho Vault Tokenization ---
    def _encrypt_aes_gcm(self, plaintext: str) -> Tuple[str, str, str]:
        data = plaintext.encode("utf-8")
        if HAS_AES:
            nonce = get_random_bytes(12)
            cipher = AES.new(self.aes_key, AES.MODE_GCM, nonce=nonce)
            ciphertext, tag = cipher.encrypt_and_digest(data)
            return (
                base64.b64encode(ciphertext).decode("ascii"),
                base64.b64encode(nonce).decode("ascii"),
                base64.b64encode(tag).decode("ascii"),
            )
        # Fallback XOR stream + HMAC-SHA256 (khi không cài pycryptodomex)
        nonce = get_random_bytes(12)
        keystream = hashlib.pbkdf2_hmac("sha256", self.aes_key, nonce, 1000, dklen=len(data))
        ciphertext = bytes(a ^ b for a, b in zip(data, keystream))
        tag = hmac.new(self.aes_key, nonce + ciphertext, hashlib.sha256).digest()[:16]
        return (
            base64.b64encode(ciphertext).decode("ascii"),
            base64.b64encode(nonce).decode("ascii"),
            base64.b64encode(tag).decode("ascii"),
        )

    def _decrypt_aes_gcm(self, encrypted_b64: str, nonce_b64: str, tag_b64: str) -> str:
        ciphertext = base64.b64decode(encrypted_b64)
        nonce = base64.b64decode(nonce_b64)
        tag = base64.b64decode(tag_b64)
        if HAS_AES:
            cipher = AES.new(self.aes_key, AES.MODE_GCM, nonce=nonce)
            plaintext = cipher.decrypt_and_verify(ciphertext, tag)
            return plaintext.decode("utf-8")
        expected_tag = hmac.new(self.aes_key, nonce + ciphertext, hashlib.sha256).digest()[:16]
        if not hmac.compare_digest(tag, expected_tag):
            raise ValueError("Xác thực thẻ toàn vẹn (MAC tag) thất bại.")
        keystream = hashlib.pbkdf2_hmac("sha256", self.aes_key, nonce, 1000, dklen=len(ciphertext))
        plaintext = bytes(a ^ b for a, b in zip(ciphertext, keystream))
        return plaintext.decode("utf-8")

    def tokenize(self, field_name: str, value: str) -> str:
        """Tạo Token nhất quán và lưu bản mã AES-256-GCM vào Token Vault."""
        digest = hmac.new(
            self.secret_key, f"{field_name}:{value}".encode("utf-8"), hashlib.sha256
        ).hexdigest()
        prefix_map = {"cccd": "TOK-ID-", "bank_account": "TOK-BK-", "email": "TOK-EM-"}
        token = f"{prefix_map.get(field_name, 'TOK-')}{digest[:10].upper()}"
        if self.db is not None:
            enc_val, nonce, tag = self._encrypt_aes_gcm(str(value))
            self.db.store_token(token, field_name, enc_val, nonce, tag)
        return token

    def detokenize(self, token: str) -> Optional[Dict[str, str]]:
        """Giải mã Token (chỉ dành cho vai trò được ủy quyền kèm Master Key hợp lệ)."""
        if self.db is None:
            return None
        row = self.db.lookup_token(token.strip())
        if not row:
            return None
        plaintext = self._decrypt_aes_gcm(row["encrypted_value"], row["nonce"], row["tag"])
        return {
            "token": row["token"],
            "field_name": row["field_name"],
            "original_value": plaintext,
            "cipher_suite": "AES-256-GCM" if HAS_AES else "PBKDF2-XOR-HMAC",
            "created_at": row["created_at"],
        }

    # --- 5. Shuffling ---
    @staticmethod
    def shuffle_column(values: List[Any], seed: int = 42) -> List[Any]:
        copied = list(values)
        rng = random.Random(seed)
        rng.shuffle(copied)
        return copied

    # --- Áp dụng Masking theo chính sách cấu hình ---
    def apply_masking_policy(
        self, records: List[Dict[str, Any]], policy: Dict[str, Any]
    ) -> List[Dict[str, Any]]:
        name_mode = policy.get("full_name", "pseudonymize")
        cccd_mode = policy.get("cccd", "tokenize")
        email_mode = policy.get("email", "partial")
        phone_mode = policy.get("phone", "partial")
        bank_mode = policy.get("bank_account", "partial")

        masked_records: List[Dict[str, Any]] = []
        for rec in records:
            r = dict(rec)

            # Họ và tên
            if name_mode == "pseudonymize":
                r["full_name"] = self.pseudonymize_name(r["full_name"])
            elif name_mode == "substitute":
                r["full_name"] = self.substitute_name(r["full_name"])
            elif name_mode == "redact":
                r["full_name"] = self.redact_full(r["full_name"])

            # CCCD
            if cccd_mode == "tokenize":
                r["cccd"] = self.tokenize("cccd", r["cccd"])
            elif cccd_mode == "hmac":
                r["cccd"] = self.hmac_hash(r["cccd"], length=12, prefix="IDH-")
            elif cccd_mode == "partial":
                r["cccd"] = self.mask_cccd(r["cccd"])
            elif cccd_mode == "redact":
                r["cccd"] = self.redact_full(r["cccd"])

            # Email
            if email_mode == "partial":
                r["email"] = self.mask_email(r["email"])
            elif email_mode == "hmac":
                r["email"] = self.hmac_hash(r["email"], length=10, prefix="EM-") + "@masked.local"
            elif email_mode == "redact":
                r["email"] = self.redact_full(r["email"])

            # Số điện thoại
            if phone_mode == "partial":
                r["phone"] = self.mask_phone(r["phone"])
            elif phone_mode == "hmac":
                r["phone"] = self.hmac_hash(r["phone"], length=10, prefix="PH-")
            elif phone_mode == "redact":
                r["phone"] = self.redact_full(r["phone"])

            # Tài khoản ngân hàng
            if bank_mode == "partial":
                r["bank_account"] = self.mask_bank_account(r["bank_account"])
            elif bank_mode == "tokenize":
                r["bank_account"] = self.tokenize("bank_account", r["bank_account"])
            elif bank_mode == "redact":
                r["bank_account"] = self.redact_full(r["bank_account"])

            masked_records.append(r)

        # Hỗ trợ chế độ xáo trộn (Shuffling) nếu được chọn cho tên
        if name_mode == "shuffle":
            shuffled_names = self.shuffle_column([r["full_name"] for r in masked_records])
            for idx, r in enumerate(masked_records):
                r["full_name"] = shuffled_names[idx]

        return masked_records
