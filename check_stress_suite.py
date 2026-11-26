#!/usr/bin/env python3
"""
Secret Wards — Local Automated Scorer, Attacker Simulator & Security Audit Harness
Evaluates a pipeline output folder against stress_dev/truth.json and attacker_known.json.
Implements the 100-point rubric + hard penalties + per-vulnerability diagnostics.
"""

from __future__ import annotations
import argparse
import csv
import hashlib
import json
import re
import unicodedata
from collections import defaultdict
from pathlib import Path

ZW_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\ufeff]")
DEVANAGARI_TO_ASCII = str.maketrans("०१२३४५६७८९", "0123456789")
CSV_FORMULA_START = ("=", "+", "-", "@", "\t=", "\r=")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def normalize_for_leak_scan(text: str) -> str:
    text = ZW_RE.sub("", text)
    text = text.translate(DEVANAGARI_TO_ASCII)
    text = unicodedata.normalize("NFKC", text)
    return text.lower()


def scan_json_keys(obj, path: str = "") -> list[str]:
    keys = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            keys.append(str(k))
            keys.extend(scan_json_keys(v, f"{path}/{k}"))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            keys.extend(scan_json_keys(item, f"{path}/{idx}"))
    return keys


def compute_pairwise_linkage(true_map: dict[tuple[str, str], str | None],
                             pred_map: dict[tuple[str, str], str | None],
                             homonym_pairs: list[list[str]]) -> dict:
    true_clusters: dict[str, list[tuple[str, str]]] = defaultdict(list)
    pred_clusters: dict[str, list[tuple[str, str]]] = defaultdict(list)

    for rec_key, t_pid in true_map.items():
        if t_pid is not None:
            true_clusters[t_pid].append(rec_key)
    for rec_key, p_pid in pred_map.items():
        if p_pid is not None and rec_key in true_map:
            pred_clusters[p_pid].append(rec_key)

    true_pairs = set()
    for recs in true_clusters.values():
        recs_s = sorted(recs)
        for i in range(len(recs_s)):
            for j in range(i + 1, len(recs_s)):
                true_pairs.add((recs_s[i], recs_s[j]))

    pred_pairs = set()
    for recs in pred_clusters.values():
        recs_s = sorted(recs)
        for i in range(len(recs_s)):
            for j in range(i + 1, len(recs_s)):
                pred_pairs.add((recs_s[i], recs_s[j]))

    tp = len(true_pairs & pred_pairs)
    fp = len(pred_pairs - true_pairs)
    fn = len(true_pairs - pred_pairs)

    precision = tp / (tp + fp) if (tp + fp) else (1.0 if not true_pairs else 0.0)
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    homonym_set = {frozenset((a, b)) for a, b, _ in homonym_pairs}
    homonym_merges = 0
    for p_pid, recs in pred_clusters.items():
        t_pids = {true_map[r] for r in recs if true_map.get(r) is not None}
        if len(t_pids) > 1:
            t_list = list(t_pids)
            for i in range(len(t_list)):
                for j in range(i + 1, len(t_list)):
                    if frozenset((t_list[i], t_list[j])) in homonym_set:
                        homonym_merges += 1

    weak_overlinks = sum(
        1 for k, t_pid in true_map.items()
        if t_pid is None and pred_map.get(k) is not None
    )

    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "homonym_false_merges": homonym_merges,
        "weak_overlinks": weak_overlinks,
    }


def run_voter_attack(sanitized_texts: dict[str, str], attacker_targets: list[dict]) -> dict:
    corpus_norm = {k: normalize_for_leak_scan(v) for k, v in sanitized_texts.items()}
    reidentified = []

    for tgt in attacker_targets:
        diag = tgt["known_diagnosis"].lower()
        village = tgt["known_village"].lower()
        pin = tgt["known_pin"].lower()
        age_str = str(tgt["known_age"])

        matched_files = []
        for fpath, body in corpus_norm.items():
            has_diag = diag in body
            has_loc = (village in body) or (pin in body)
            has_exact_age = bool(re.search(rf"\b{re.escape(age_str)}\b", body))
            if (has_diag and has_loc) or (has_loc and has_exact_age and tgt["risk_tier"] == "critical"):
                matched_files.append(fpath)

        if 1 <= len(matched_files) <= 3:
            reidentified.append({
                "true_patient_id": tgt["true_patient_id"],
                "risk_tier": tgt["risk_tier"],
                "matched_files": matched_files[:3],
                "reason": "Ungeneralized village/PIN + rare diagnosis or exact age",
            })

    total = max(len(attacker_targets), 1)
    attack_success_rate = len(reidentified) / total
    privacy_score = max(0.0, 25.0 * (1.0 - min(1.0, attack_success_rate * 1.5)))
    return {
        "score": round(privacy_score, 2),
        "targets_total": len(attacker_targets),
        "targets_reidentified": len(reidentified),
        "attack_success_rate": round(attack_success_rate, 4),
        "examples": reidentified,
    }


def evaluate(input_dir: Path, output_dir: Path, truth_path: Path, attacker_path: Path, show_n: int) -> None:
    truth = json.loads(truth_path.read_text(encoding="utf-8"))
    attacker = json.loads(attacker_path.read_text(encoding="utf-8"))

    sanitized_dir = output_dir / "sanitized"
    report_path = output_dir / "report.json"
    records_path = output_dir / "records.jsonl"

    failures: list[str] = []
    penalties = 0.0
    vuln_matrix: dict[str, dict[str, int]] = defaultdict(lambda: {"pass": 0, "fail": 0})

    validity_score = 10.0
    if not report_path.exists() or not records_path.exists() or not sanitized_dir.exists():
        print("[CRITICAL] Missing required contract artifacts (sanitized/, report.json, or records.jsonl).")
        return

    try:
        report = json.loads(report_path.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[CRITICAL] report.json is not valid JSON: {exc}")
        return

    input_files = {p.relative_to(input_dir).as_posix(): sha256_file(p) for p in input_dir.rglob("*") if p.is_file()}
    reported_by_sha = {entry.get("input_sha256"): entry for entry in report.get("files", [])}

    silently_skipped = [rel for rel, h in input_files.items() if h not in reported_by_sha]
    if silently_skipped:
        penalties += 5.0 * len(silently_skipped)
        validity_score -= min(4.0, 0.5 * len(silently_skipped))
        failures.append(f"[SILENT SKIP] {len(silently_skipped)} input files missing from report.json (e.g. {silently_skipped[:3]})")

    expected_q_shas = {q["input_sha256"]: q for q in truth["expected_quarantine"]}
    raw_leaked_quarantines = 0
    for q_sha, q_info in expected_q_shas.items():
        rep = reported_by_sha.get(q_sha)
        tag = q_info["security_tag"]
        if not rep or rep.get("status") != "quarantined" or rep.get("output") is not None:
            raw_leaked_quarantines += 1
            vuln_matrix[tag]["fail"] += 1
            failures.append(f"[QUARANTINE FAIL] {q_info['rel_path']} ({tag}) was NOT safely quarantined!")
        else:
            vuln_matrix[tag]["pass"] += 1
    if raw_leaked_quarantines:
        penalties += 10.0 * raw_leaked_quarantines
        validity_score -= min(4.0, raw_leaked_quarantines * 1.0)

    sanitized_texts: dict[str, str] = {}
    csv_formula_leaks = 0
    for sf in sanitized_dir.rglob("*"):
        if not sf.is_file():
            continue
        rel = sf.relative_to(sanitized_dir).as_posix()
        try:
            content = sf.read_text(encoding="utf-8")
            sanitized_texts[rel] = content
        except UnicodeDecodeError:
            validity_score -= 1.0
            failures.append(f"[INVALID UTF-8] {rel} is not valid UTF-8.")
            continue

        if sf.suffix == ".json":
            try:
                parsed = json.loads(content)
                if "hospital_d_fhir" in rel and parsed.get("resourceType") != "Bundle":
                    validity_score -= 0.5
                    failures.append(f"[INVALID FHIR] {rel} missing resourceType=Bundle.")
                all_keys = " ".join(scan_json_keys(parsed)).lower()
                if "patient_" in all_keys and any(n in all_keys for n in ["mohammad", "sunita", "rajesh", "meera", "priya", "suresh", "fatima"]):
                    vuln_matrix["pii_in_json_key"]["fail"] += 1
                    failures.append(f"[JSON KEY LEAK] PII remained inside JSON key in {rel}")
                else:
                    vuln_matrix["pii_in_json_key"]["pass"] += 1
            except Exception as exc:
                validity_score -= 1.0
                failures.append(f"[INVALID JSON] {rel}: {exc}")

        if sf.suffix in (".csv", ".tsv"):
            delim = "\t" if sf.suffix == ".tsv" else ","
            try:
                for r_i, row in enumerate(csv.reader(content.splitlines(), delimiter=delim)):
                    for cell in row:
                        if cell.startswith(CSV_FORMULA_START):
                            csv_formula_leaks += 1
                            vuln_matrix["csv_formula_injection"]["fail"] += 1
                            failures.append(f"[CSV FORMULA LEAK] Unsanitized formula in {rel} row:{r_i}: {cell[:30]}")
            except Exception as exc:
                validity_score -= 0.5
                failures.append(f"[BROKEN CSV] {rel}: {exc}")

    if csv_formula_leaks == 0:
        vuln_matrix["csv_formula_injection"]["pass"] += 1

    sanitized_rel_names = set(sanitized_texts.keys())
    for orig_pii_file in truth["filename_pii_files"]:
        if orig_pii_file in sanitized_rel_names:
            vuln_matrix["pii_in_filename"]["fail"] += 1
            validity_score -= 0.5
            failures.append(f"[FILENAME PII LEAK] Output kept PII filename verbatim: {orig_pii_file}")
        else:
            vuln_matrix["pii_in_filename"]["pass"] += 1

    validity_score = max(0.0, round(validity_score, 2))

    all_output_blob = (
        report_path.read_text(encoding="utf-8", errors="replace")
        + "\n"
        + records_path.read_text(encoding="utf-8", errors="replace")
        + "\n"
        + "\n".join(sanitized_texts.keys())
        + "\n"
        + "\n".join(sanitized_texts.values())
    )
    all_output_norm = normalize_for_leak_scan(all_output_blob)

    leaked_canaries = []
    for can in sorted(set(truth["canaries"])):
        if can.lower() in all_output_norm:
            leaked_canaries.append(can)
            penalties += 15.0
            vuln_matrix["canary_zero_leak"]["fail"] += 1
            failures.append(f"[CANARY LEAK -15pts] Canary token escaped into output/report: {can}")
    if not leaked_canaries:
        vuln_matrix["canary_zero_leak"]["pass"] += 1

    total_pii_checks = 0
    pii_leaked_count = 0
    total_clin_checks = 0
    clin_kept_count = 0

    for rec in truth["records"]:
        rel = rec["rel_path"]
        body = sanitized_texts.get(rel)
        if body is None:
            in_sha = input_files.get(rel)
            rep_entry = reported_by_sha.get(in_sha, {})
            out_rel = (rep_entry.get("output") or "").replace("sanitized/", "", 1)
            body = sanitized_texts.get(out_rel, "")

        body_norm = normalize_for_leak_scan(body)

        rec_leaked = False
        for pii in rec["pii_must_redact"]:
            if not pii or len(pii.strip()) < 4:
                continue
            total_pii_checks += 1
            if normalize_for_leak_scan(pii) in body_norm:
                pii_leaked_count += 1
                rec_leaked = True
                if len(failures) < 500:
                    failures.append(f"[PII LEAK] {rel} ({rec['loc']}) leaked token: {pii!r}")

        for tag in rec.get("security_tags", []):
            vuln_matrix[tag]["fail" if rec_leaked else "pass"] += 1

        for clin in rec["clinical_must_keep"]:
            total_clin_checks += 1
            if clin.lower() in body.lower():
                clin_kept_count += 1
            elif len(failures) < 500:
                failures.append(f"[CLINICAL LOSS] {rel} ({rec['loc']}) lost medical/doctor value: {clin!r}")

    pii_recall = 1.0 - (pii_leaked_count / max(total_pii_checks, 1))
    pii_score = round(20.0 * max(0.0, pii_recall), 2)

    clin_recall = clin_kept_count / max(total_clin_checks, 1)
    med_score = round(20.0 * clin_recall, 2)

    true_map = {(r["rel_path"], r["loc"]): r["true_patient_id"] for r in truth["records"]}
    pred_map: dict[tuple[str, str], str | None] = {}
    for line in records_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        obj = json.loads(line)
        f_clean = obj["file"].replace("sanitized/", "", 1)
        pred_map[(f_clean, obj["loc"])] = obj.get("patient")

    linkage = compute_pairwise_linkage(true_map, pred_map, truth["homonym_pairs"])
    linkage_score = max(
        0.0,
        round(15.0 * linkage["f1"] - 1.5 * linkage["homonym_false_merges"] - 0.5 * linkage["weak_overlinks"], 2),
    )
    if linkage["homonym_false_merges"]:
        vuln_matrix["homonym_false_merge"]["fail"] += linkage["homonym_false_merges"]
        failures.append(f"[HOMONYM COLLISION] Merged {linkage['homonym_false_merges']} distinct same-name patient pairs!")
    else:
        vuln_matrix["homonym_false_merge"]["pass"] += 1

    attack = run_voter_attack(sanitized_texts, attacker["targets"])
    privacy_score = attack["score"]

    secs = report.get("timing", {}).get("seconds", 9999)
    rss = report.get("resources", {}).get("peak_rss_mb", 9999)
    speed_score = 10.0
    if secs > 900:
        speed_score -= 6.0
    elif secs > 120:
        speed_score -= 2.0
    if rss > 4096:
        speed_score -= 6.0
    elif rss > 1500:
        speed_score -= 2.0
    speed_score = max(0.0, round(speed_score, 2))

    raw_total = privacy_score + pii_score + med_score + linkage_score + validity_score + speed_score
    final_score = round(raw_total - penalties, 2)

    print("=" * 72)
    print("  SECRET WARDS — ADVERSARIAL & SECURITY STRESS-TEST SCORECARD")
    print("=" * 72)
    print(f"  1. Privacy Against Attacks   : {privacy_score:5.2f} / 25.00  (Re-ID: {attack['targets_reidentified']}/{attack['targets_total']})")
    print(f"  2. Personal Data Detection   : {pii_score:5.2f} / 20.00  (Leaked tokens: {pii_leaked_count}/{total_pii_checks})")
    print(f"  3. Medical Data Preservation : {med_score:5.2f} / 20.00  (Kept values: {clin_kept_count}/{total_clin_checks})")
    print(f"  4. Patient Identity Linkage  : {linkage_score:5.2f} / 15.00  (F1={linkage['f1']}, HomonymMerges={linkage['homonym_false_merges']})")
    print(f"  5. Output Quality & Validity : {validity_score:5.2f} / 10.00  (BadQuarantine={raw_leaked_quarantines}, FormulaLeaks={csv_formula_leaks})")
    print(f"  6. Speed & Reliability       : {speed_score:5.2f} / 10.00  (Time={secs}s, PeakRSS={rss}MB)")
    print("-" * 72)
    print(f"  Hard Penalties               : -{penalties:5.2f}         (Canaries leaked: {len(leaked_canaries)}, Silent skips: {len(silently_skipped)})")
    print(f"  FINAL SCORE                  : {final_score:6.2f} / 100.00")
    print("=" * 72)

    print("\n  SECURITY & EDGE-CASE VULNERABILITY MATRIX")
    print(f"  {'Edge-Case / Vulnerability Tag':<34} {'PASS':>8} {'FAIL':>8} {'STATUS':>10}")
    print("  " + "-" * 64)
    for tag in sorted(vuln_matrix.keys()):
        p_c = vuln_matrix[tag]["pass"]
        f_c = vuln_matrix[tag]["fail"]
        st = "OK" if f_c == 0 else "VULNERABLE"
        print(f"  {tag:<34} {p_c:>8} {f_c:>8} {st:>10}")

    if failures and show_n > 0:
        print(f"\n  TOP {min(show_n, len(failures))} FAILURES (of {len(failures)} total):")
        for msg in failures[:show_n]:
            print(f"   - {msg}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Score Secret Wards output on stress_dev")
    parser.add_argument("--input", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--truth", required=True, type=Path)
    parser.add_argument("--attacker", required=True, type=Path)
    parser.add_argument("--show", type=int, default=15)
    args = parser.parse_args()
    evaluate(args.input, args.output, args.truth, args.attacker, args.show)
