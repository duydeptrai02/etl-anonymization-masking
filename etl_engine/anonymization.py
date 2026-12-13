"""
Module Ẩn danh hóa dữ liệu (Data Anonymization) trong giai đoạn Transform của ETL:
- Generalization (Tổng quát hóa theo cây phân cấp cho Tuổi và Địa lý)
- Suppression (Ẩn/loại bỏ ngoại lai để đảm bảo chuẩn k-Anonymity)
- k-Anonymity Enforcement (Tự động nâng mức tổng quát hóa và/hoặc Suppression đến khi đạt k)
- l-Diversity Check (Đánh giá mức độ đa dạng thuộc tính nhạy cảm trong mỗi lớp tương đương)
- Differential Privacy – Laplace Mechanism (Bổ sung nhiễu vi phân Lap(Δf / ε) cho thuộc tính số)
"""

import math
import random
from collections import defaultdict
from typing import Any, Dict, List, Tuple


REGION_MAP = {
    "Hà Nội": "Miền Bắc",
    "Hải Phòng": "Miền Bắc",
    "Đà Nẵng": "Miền Trung",
    "TP.HCM": "Miền Nam",
}


class DataAnonymizer:
    """Thực thi các kỹ thuật Ẩn danh hóa dữ liệu và kiểm định quyền riêng tư."""

    @staticmethod
    def generalize_age(age: int, level: int = 1) -> str:
        """
        Phân cấp tổng quát hóa thuộc tính Tuổi:
        - level 0: giữ nguyên tuổi (VD: 27)
        - level 1: nhóm 10 năm (VD: [20-29], [30-39])
        - level 2: nhóm 20 năm (VD: [20-39], [40-59], [60-79])
        - level 3: tổng quát hoàn toàn (*)
        """
        if level <= 0:
            return str(age)
        if level == 1:
            low = (age // 10) * 10
            return f"[{low}-{low + 9}]"
        if level == 2:
            low = (age // 20) * 20
            return f"[{low}-{low + 19}]"
        return "*"

    @staticmethod
    def generalize_location(district: str, city: str, level: int = 1) -> str:
        """
        Phân cấp tổng quát hóa thuộc tính Địa lý:
        - level 0: Quận/Huyện, Tỉnh/Thành phố (VD: Cầu Giấy, Hà Nội)
        - level 1: Tỉnh/Thành phố (VD: Hà Nội)
        - level 2: Khu vực địa lý (VD: Miền Bắc, Miền Trung, Miền Nam)
        - level 3: Quốc gia (Việt Nam)
        """
        if level <= 0:
            return f"{district}, {city}"
        if level == 1:
            return city
        if level == 2:
            return REGION_MAP.get(city, "Khác")
        return "Việt Nam"

    @staticmethod
    def _laplace_noise(scale: float, rng: random.Random) -> float:
        """
        Sinh nhiễu ngẫu nhiên tuân theo phân phối Laplace(0, scale)
        bằng phương pháp biến đổi ngược: X = -b * sgn(U) * ln(1 - 2|U|), U ~ Uniform(-0.5, 0.5).
        """
        u = rng.uniform(-0.499999, 0.499999)
        sign = -1.0 if u < 0 else 1.0
        return -scale * sign * math.log(1.0 - 2.0 * abs(u))

    def apply_differential_privacy(
        self,
        records: List[Dict[str, Any]],
        epsilon: float = 1.0,
        sensitivity: float = 5.0,
        enable: bool = True,
        seed: int = 2026,
    ) -> List[Dict[str, Any]]:
        """
        Áp dụng cơ chế Laplace Differential Privacy vào cột thu nhập (income):
        income_dp = max(1.0, income + Lap(Δf / ε)).
        """
        rng = random.Random(seed)
        out: List[Dict[str, Any]] = []
        scale = sensitivity / max(epsilon, 0.05)

        for rec in records:
            r = dict(rec)
            base_income = float(r["income"])
            if enable:
                noisy = base_income + self._laplace_noise(scale, rng)
                r["income_dp"] = round(max(1.0, noisy), 2)
            else:
                r["income_dp"] = round(base_income, 2)
            out.append(r)
        return out

    @staticmethod
    def compute_equivalence_classes(
        records: List[Dict[str, Any]], qi_fields: Tuple[str, ...] = ("age_group", "gender", "location")
    ) -> Dict[Tuple[Any, ...], List[int]]:
        """Nhóm các bản ghi thành các lớp tương đương (Equivalence Classes) dựa trên tập QI."""
        classes: Dict[Tuple[Any, ...], List[int]] = defaultdict(list)
        for idx, r in enumerate(records):
            if r.get("suppressed", 0) == 1:
                continue
            key = tuple(r.get(f) for f in qi_fields)
            classes[key].append(idx)
        return dict(classes)

    def enforce_k_anonymity(
        self,
        records: List[Dict[str, Any]],
        k_target: int = 3,
        age_level: int = 1,
        location_level: int = 1,
        auto_generalize: bool = True,
        allow_suppression: bool = True,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        """
        Thực thi tổng quát hóa và đảm bảo chuẩn k-Anonymity:
        1. Áp dụng mức tổng quát hóa khởi tạo (age_level, location_level).
        2. Kiểm tra kích thước tối thiểu của các lớp tương đương.
        3. Nếu auto_generalize=True và k_min < k_target, tự động nâng dần cấp tổng quát hóa.
        4. Nếu vẫn còn lớp tương đương < k_target và allow_suppression=True, thực hiện Suppression
           (đánh dấu suppressed=1 và ẩn tập QI thành '*') đối với các bản ghi ngoại lai.
        """
        cur_age_lvl = max(0, min(3, int(age_level)))
        cur_loc_lvl = max(0, min(3, int(location_level)))
        k_target = max(1, int(k_target))

        def build_generalized(a_lvl: int, l_lvl: int) -> List[Dict[str, Any]]:
            built = []
            for rec in records:
                r = dict(rec)
                r["age_group"] = self.generalize_age(int(rec["age"]), a_lvl)
                r["location"] = self.generalize_location(rec["district"], rec["city"], l_lvl)
                r["suppressed"] = 0
                built.append(r)
            return built

        transformed = build_generalized(cur_age_lvl, cur_loc_lvl)
        classes = self.compute_equivalence_classes(transformed)
        k_min = min((len(idxs) for idxs in classes.values()), default=0)

        # Tự động tăng bậc tổng quát hóa (cân bằng giữa đạt k_target và giữ độ hữu ích dữ liệu)
        if auto_generalize:
            escalation_plan = [
                (cur_age_lvl, min(2, cur_loc_lvl + 1)),
                (min(2, cur_age_lvl + 1), cur_loc_lvl),
                (min(2, cur_age_lvl + 1), min(2, cur_loc_lvl + 1)),
                (min(2, cur_age_lvl + 1), min(3, cur_loc_lvl + 2)),
            ]
            max_suppress_allowed = max(3, int(0.10 * len(records))) if allow_suppression else 0
            for next_a, next_l in escalation_plan:
                if k_min >= k_target:
                    break
                cur_violating = sum(len(idxs) for idxs in classes.values() if len(idxs) < k_target)
                if allow_suppression and cur_violating <= max_suppress_allowed and cur_violating < len(records):
                    break
                candidate = build_generalized(next_a, next_l)
                cand_classes = self.compute_equivalence_classes(candidate)
                violating = sum(len(idxs) for idxs in cand_classes.values() if len(idxs) < k_target)
                cand_k_min = min((len(idxs) for idxs in cand_classes.values()), default=0)
                if cand_k_min >= k_target or violating <= max_suppress_allowed or violating < cur_violating:
                    transformed = candidate
                    classes = cand_classes
                    k_min = cand_k_min
                    cur_age_lvl, cur_loc_lvl = next_a, next_l
                    if cand_k_min >= k_target or (allow_suppression and violating <= max_suppress_allowed):
                        break

        # Suppression các bản ghi ngoại lai nếu vẫn còn lớp tương đương < k_target
        suppressed_count = 0
        if allow_suppression and k_min < k_target:
            for key, idxs in classes.items():
                if len(idxs) < k_target:
                    for i in idxs:
                        transformed[i]["age_group"] = "*"
                        transformed[i]["location"] = "*"
                        transformed[i]["gender"] = "*"
                        transformed[i]["suppressed"] = 1
                        suppressed_count += 1
            classes = self.compute_equivalence_classes(transformed)
            k_min = min((len(idxs) for idxs in classes.values()), default=0)

        # Đánh giá l-Diversity trên cột nhạy cảm diagnosis
        l_values = [
            len({transformed[i]["diagnosis"] for i in idxs})
            for idxs in classes.values()
        ]
        l_min = min(l_values) if l_values else 0

        summary = {
            "k_target": k_target,
            "k_achieved": k_min,
            "k_satisfied": k_min >= k_target if classes else False,
            "l_diversity_min": l_min,
            "equivalence_class_count": len(classes),
            "suppressed_count": suppressed_count,
            "final_age_level": cur_age_lvl,
            "final_location_level": cur_loc_lvl,
        }
        return transformed, summary
