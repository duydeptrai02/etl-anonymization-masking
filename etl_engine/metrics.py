"""
Module đánh giá rủi ro tái định danh (Re-identification Risk) và độ hữu ích dữ liệu (Data Utility).
"""

import statistics
from collections import Counter
from typing import Any, Dict, List


class PrivacyMetricsEvaluator:
    """Tính toán các chỉ số an toàn thông tin và độ bảo toàn dữ liệu trước & sau ETL."""

    @staticmethod
    def evaluate(
        raw_records: List[Dict[str, Any]],
        processed_records: List[Dict[str, Any]],
        anon_summary: Dict[str, Any],
    ) -> Dict[str, Any]:
        total = len(raw_records)
        if total == 0:
            return {}

        # 1. Rủi ro tái định danh TRƯỚC ẩn danh (dựa trên bộ QI gốc: age, gender, district, city)
        raw_qi_counts = Counter(
            (r["age"], r["gender"], r["district"], r["city"]) for r in raw_records
        )
        raw_k_min = min(raw_qi_counts.values())
        raw_unique_records = sum(1 for c in raw_qi_counts.values() if c == 1)
        raw_prosecutor_risk = round((1.0 / raw_k_min) * 100.0, 2)
        raw_avg_risk = round((len(raw_qi_counts) / total) * 100.0, 2)

        # 2. Rủi ro tái định danh SAU ẩn danh (trên các bản ghi không bị suppressed)
        active_records = [r for r in processed_records if r.get("suppressed", 0) == 0]
        if active_records:
            proc_qi_counts = Counter(
                (r["age_group"], r["gender"], r["location"]) for r in active_records
            )
            proc_k_min = min(proc_qi_counts.values())
            proc_unique_records = sum(1 for c in proc_qi_counts.values() if c == 1)
            proc_prosecutor_risk = round((1.0 / proc_k_min) * 100.0, 2)
            proc_avg_risk = round((len(proc_qi_counts) / len(active_records)) * 100.0, 2)
        else:
            proc_k_min = 0
            proc_unique_records = 0
            proc_prosecutor_risk = 0.0
            proc_avg_risk = 0.0

        # 3. Độ mất mát thông tin (Information Loss - NCP đơn giản hóa)
        age_loss_map = {0: 0.0, 1: 0.18, 2: 0.42, 3: 1.0}
        loc_loss_map = {0: 0.0, 1: 0.25, 2: 0.55, 3: 1.0}
        sup_ratio = anon_summary.get("suppressed_count", 0) / total
        age_ncp = age_loss_map.get(anon_summary.get("final_age_level", 1), 0.25)
        loc_ncp = loc_loss_map.get(anon_summary.get("final_location_level", 1), 0.35)
        info_loss_pct = round(min(100.0, ((age_ncp + loc_ncp) / 2.0 * (1.0 - sup_ratio) + sup_ratio) * 100.0), 2)
        utility_retention_pct = round(max(0.0, 100.0 - info_loss_pct), 2)

        # 4. Độ bảo toàn thống kê của thuộc tính số (Thu nhập sau Differential Privacy)
        raw_incomes = [float(r["income"]) for r in raw_records]
        dp_incomes = [float(r["income_dp"]) for r in processed_records]
        raw_mean = round(statistics.mean(raw_incomes), 2)
        dp_mean = round(statistics.mean(dp_incomes), 2)
        mean_error_pct = round(abs(dp_mean - raw_mean) / max(raw_mean, 0.01) * 100.0, 2)
        raw_std = round(statistics.stdev(raw_incomes), 2) if len(raw_incomes) > 1 else 0.0
        dp_std = round(statistics.stdev(dp_incomes), 2) if len(dp_incomes) > 1 else 0.0

        # 5. Phân bố kích thước lớp tương đương sau ẩn danh
        eq_classes_preview = []
        if active_records:
            for qi_tuple, cnt in sorted(proc_qi_counts.items(), key=lambda x: x[1]):
                eq_classes_preview.append(
                    {
                        "age_group": qi_tuple[0],
                        "gender": qi_tuple[1],
                        "location": qi_tuple[2],
                        "size": cnt,
                        "reid_risk_pct": round((1.0 / cnt) * 100.0, 2),
                    }
                )

        # 6. Mức giảm rủi ro tái định danh
        risk_reduction_pct = round(
            max(0.0, (raw_avg_risk - proc_avg_risk) / max(raw_avg_risk, 0.01) * 100.0), 2
        )

        return {
            "total_records": total,
            "active_records": len(active_records),
            "suppressed_records": anon_summary.get("suppressed_count", 0),
            "before": {
                "k_min": raw_k_min,
                "unique_records": raw_unique_records,
                "unique_ratio_pct": round(raw_unique_records / total * 100.0, 2),
                "prosecutor_risk_pct": raw_prosecutor_risk,
                "avg_reid_risk_pct": raw_avg_risk,
                "income_mean": raw_mean,
                "income_std": raw_std,
            },
            "after": {
                "k_min": proc_k_min,
                "l_min": anon_summary.get("l_diversity_min", 0),
                "k_satisfied": anon_summary.get("k_satisfied", False),
                "unique_records": proc_unique_records,
                "unique_ratio_pct": round(proc_unique_records / max(len(active_records), 1) * 100.0, 2),
                "prosecutor_risk_pct": proc_prosecutor_risk,
                "avg_reid_risk_pct": proc_avg_risk,
                "income_mean": dp_mean,
                "income_std": dp_std,
                "income_mean_error_pct": mean_error_pct,
                "info_loss_pct": info_loss_pct,
                "utility_retention_pct": utility_retention_pct,
                "risk_reduction_pct": risk_reduction_pct,
                "final_age_level": anon_summary.get("final_age_level", 1),
                "final_location_level": anon_summary.get("final_location_level", 1),
                "equivalence_class_count": anon_summary.get("equivalence_class_count", 0),
            },
            "equivalence_classes": eq_classes_preview[:15],
        }
