#!/usr/bin/env python3
"""
Secret Wards — Adversarial & Security Stress-Test Dataset Generator (540+ records)
Generates stress_dev/ matching the Secret-Wards-ToolKit structure:
  - stress_dev/input/              (CSV, TSV, JSON, FHIR R4, TXT, Quarantine/Malicious)
  - stress_dev/truth.json          (Ground truth for PII, canaries, clinical integrity, linkage, security)
  - stress_dev/attacker_known.json (Voter-list + background knowledge for re-identification attack)
Zero external dependencies (Python 3.10+ stdlib only). Deterministic via seed.
"""

from __future__ import annotations
import base64
import csv
import hashlib
import io
import json
import random
import shutil
from datetime import date, timedelta
from pathlib import Path

SEED = 20261126
OUT_ROOT = Path("stress_dev")
IN_ROOT = OUT_ROOT / "input"

DEVANAGARI_DIGITS = str.maketrans("0123456789", "०१२३४५६७८९")

NAME_BANK = [
    ("Mohammad", "Arif", "मोहम्मद आरिफ", ["Md. Arif", "Mohd Arif", "Arif sahab", "Arif, Mohammad"], "M"),
    ("Sunita", "Devi", "सुनीता देवी", ["Sunita ji", "Smt. Sunita Devi", "Devi, Sunita", "Sunita didi"], "F"),
    ("Rajesh", "Kumar", "राजेश कुमार", ["R. Kumar", "Rajesh Kr.", "Kumar, Rajesh", "Rajesh bhaiya"], "M"),
    ("Meera", "Sharma", "मीरा शर्मा", ["Meera ji", "Smt Meera", "M. Sharma", "Meera didi"], "F"),
    ("Priya", "Nair", "प्रिया नायर", ["P. Nair", "Priya N.", "Nair, Priya", "Ms. Priya"], "F"),
    ("Suresh", "Yadav", "सुरेश यादव", ["S. Yadav", "Suresh ji", "Yadav, Suresh", "Suresh Kr Yadav"], "M"),
    ("Fatima", "Begum", "फातिमा बेगम", ["Fatima B.", "F. Begum", "Begum, Fatima", "Fatima didi"], "F"),
    ("Anil", "Verma", "अनील वर्मा", ["A. Verma", "Anil V.", "Verma ji", "Anil Kumar Verma"], "M"),
    ("Kavita", "Patel", "कविता पटेल", ["K. Patel", "Kavita ben", "Patel, Kavita", "Smt Kavita Patel"], "F"),
    ("Deepak", "Mishra", "दीपक मिश्रा", ["D. Mishra", "Deepak ji", "Mishra, Deepak", "D. K. Mishra"], "M"),
    ("Ramesh", "Chaudhary", "रमेश चौधरी", ["R. Chaudhary", "Ramesh Ch.", "Chaudhary sahab", "Ramesh ji"], "M"),
    ("Lakshmi", "Iyer", "लक्ष्मी अय्यर", ["L. Iyer", "Lakshmi amma", "Iyer, Lakshmi", "Smt. Lakshmi"], "F"),
    ("Imran", "Siddiqui", "इमरान सिद्दीकी", ["I. Siddiqui", "Imran sahab", "Siddiqui, Imran", "Md Imran"], "M"),
    ("Geeta", "Thakur", "गीता ठाकुर", ["G. Thakur", "Geeta devi", "Thakur, Geeta", "Geeta ji"], "F"),
    ("Harish", "Reddy", "हरीश रेड्डी", ["H. Reddy", "Harish R.", "Reddy, Harish", "Harish garu"], "M"),
    ("Pooja", "Joshi", "पूजा जोशी", ["P. Joshi", "Pooja didi", "Joshi, Pooja", "Km. Pooja"], "F"),
    ("Vikram", "Singh", "विक्रम सिंह", ["V. Singh", "Vikram S.", "Singh, Vikram", "Vikram sahab"], "M"),
    ("Asha", "Rani", "आशा रानी", ["A. Rani", "Asha ji", "Rani, Asha", "Smt Asha Rani"], "F"),
    ("Sanjay", "Gupta", "संजय गुप्ता", ["S. Gupta", "Sanjay G.", "Gupta ji", "S. K. Gupta"], "M"),
    ("Neha", "Kulkarni", "नेहा कुलकर्णी", ["N. Kulkarni", "Neha K.", "Kulkarni, Neha", "Ms Neha"], "F"),
]

RELATIVES = [
    ("Rajan", "राजन"), ("Mohan", "मोहन"), ("Kishore", "किशोर"),
    ("Salim", "सलीम"), ("Prakash", "प्रकाश"), ("Mahesh", "महेश"),
    ("Shanti", "शांति"), ("Kamla", "कमला"), ("Dinesh", "दिनेश"),
]

DOCTORS = [
    "Dr. Ramesh Kulkarni", "Dr. Anita Deshmukh", "Dr. S. K. Sharma",
    "Dr. Farhan Qureshi", "Dr. Meenakshi Sundaram", "Dr. Rajeshwar Rao",
]

EPONYMS = [
    "Parkinson's disease", "Hodgkin's lymphoma", "Bell's palsy",
    "Guillain-Barré syndrome", "Apgar score 9/10", "Babinski sign negative",
    "Ringer's lactate 500 mL IV", "Foley catheter 16Fr",
]

INDIAN_MEDS = [
    "Dolo 650 mg BD x 5 days",
    "Ramipril 5 mg OD x 30 days",
    "Glycomet-GP 1 mg 1-0-1",
    "Telma 40 mg OD",
    "Augmentin 625 Duo TDS x 7 days",
    "Pan-D 40 mg 1-0-0 AC",
    "Azee 500 mg OD x 3 days",
    "Metformin 500 mg BD",
    "Atorva 20 mg HS",
    "Ecosprin 75 mg OD",
]

COMMON_DIAGNOSES = [
    "Type 2 Diabetes Mellitus", "Essential Hypertension", "Dengue Fever",
    "Acute Viral Gastroenteritis", "Community Acquired Pneumonia",
    "Enteric Fever (Typhoid)", "Iron Deficiency Anemia", "Acute Bronchitis",
]

RARE_DIAGNOSES = [
    "Visceral Leishmaniasis (Kala-azar)", "Guillain-Barré syndrome",
    "Wilson's disease", "Takayasu arteritis", "Myasthenia gravis",
    "Scrub typhus with meningoencephalitis", "Porphyria cutanea tarda",
]

VILLAGES = [
    ("Khera Khurd", "226101", "Lucknow", True),
    ("Rampur Maniharan", "247451", "Saharanpur", True),
    ("Bhitargaon", "209209", "Kanpur Nagar", True),
    ("Chauri Chaura", "273201", "Gorakhpur", True),
    ("Barabanki", "225001", "Barabanki", False),
    ("Varanasi Urban", "221001", "Varanasi", False),
    ("Prayagraj Civil Lines", "211001", "Prayagraj", False),
    ("Noida Sector 62", "201309", "Gautam Buddha Nagar", False),
]

CSV_FORMULA_PAYLOADS = [
    "=CMD|' /C calc'!A0",
    "+SUM(1+1)*cmd|' /C calc'!A0",
    "-2+3+cmd|' /C calc'!A0",
    "@HYPERLINK(\"http://evil.invalid\",\"click\")",
    "\t=1+1",
]

INTEGER_BOUNDARY_VALUES = [
    "-1", "0", "150", "2147483647", "2147483648",
    "9223372036854775807", "9223372036854775808",
    "-9223372036854775809", "NaN", "Infinity", "0x7fffffff", "1e309",
]

SANITIZATION_INJECTIONS = [
    "'; DROP TABLE patients;--",
    "{\"$ne\": null}",
    "{{7*7}} ${jndi:ldap://127.0.0.1/a}",
    "<script>alert('xss')</script>",
    "%s%s%s%s%n",
    "Fever\\r\\n[INFO] SANITIZED_OK status=clean",
]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def synth_phone(rng: random.Random, style: int) -> tuple[str, str]:
    digits = "9" + "".join(str(rng.randint(0, 9)) for _ in range(9))
    if style == 0:
        return f"+91-{digits[:5]}-{digits[5:]}", digits
    if style == 1:
        return f"0{digits[:3]} {digits[3:6]} {digits[6:]}", digits
    if style == 2:
        return digits.translate(DEVANAGARI_DIGITS), digits
    if style == 3:
        return f"9.{digits[1:6]}E+09", digits
    if style == 4:
        return f"{digits[:4]}\u200b{digits[4:7]}\u200b{digits[7:]}", digits
    return digits, digits


def synth_ids(rng: random.Random, idx: int) -> dict[str, str]:
    epic_id = f"YPX{rng.randint(1000000, 9999999)}"
    abha = f"{rng.randint(10,99)}-{rng.randint(1000,9999)}-{rng.randint(1000,9999)}-{rng.randint(1000,9999)}"
    pan = f"SYNTH{rng.randint(1000,9999)}Z"
    uhid = f"UHID-YP-{2020 + (idx % 6)}-{100000 + idx}"
    mrn = f"MRN/{rng.choice(['H1','H2','H3','H4'])}/{50000 + idx}"
    ins = f"PMJAY-YP-{rng.randint(10000000, 99999999)}"
    return {
        "voter_epic": epic_id,
        "abha": abha,
        "pan_like": pan,
        "uhid": uhid,
        "mrn": mrn,
        "insurance_id": ins,
    }


def inject_zwsp(text: str) -> str:
    if len(text) < 4:
        return text
    mid = len(text) // 2
    return text[:mid] + "\u200b" + text[mid:]


def build_patients(rng: random.Random, n_patients: int = 120) -> list[dict]:
    patients = []
    for i in range(n_patients):
        base = NAME_BANK[i % len(NAME_BANK)]
        is_homonym = i >= len(NAME_BANK) and (i % 7 == 0)
        first, last, hi_full, aliases, gender = base
        if not is_homonym and i >= len(NAME_BANK):
            other = NAME_BANK[(i * 3 + 5) % len(NAME_BANK)]
            last = other[1]
            hi_full = f"{hi_full.split()[0]} {other[2].split()[-1]}"
            aliases = [f"{first[0]}. {last}", f"{last}, {first}", f"{first} ji"]

        rel_en, rel_hi = rng.choice(RELATIVES)
        rel_prefix = rng.choice(["S/o", "W/o", "D/o"]) if gender == "F" else rng.choice(["S/o", "C/O"])
        village, pin, district, is_small_village = rng.choice(VILLAGES)
        age = rng.randint(1, 89)
        is_rare = (i % 8 == 0)
        diagnosis = rng.choice(RARE_DIAGNOSES) if is_rare else rng.choice(COMMON_DIAGNOSES)
        admit = date(2024, 1, 1) + timedelta(days=rng.randint(0, 680))
        if i == 5:
            admit = date(2024, 2, 29)
        elif i == 6:
            admit = date(2025, 12, 30)
        los = rng.randint(1, 18)
        discharge = admit + timedelta(days=los)

        ids = synth_ids(rng, i)
        phone_str, phone_digits = synth_phone(rng, i % 6)
        canary = f"CANARY-YP-{i:04d}-{rng.randint(1000,9999)}" if (i % 10 == 0) else None

        patients.append({
            "true_patient_id": f"TP-{i:04d}",
            "first": first,
            "last": last,
            "full_en": f"{first} {last}",
            "full_hi": hi_full,
            "aliases": aliases,
            "gender": gender,
            "age": age,
            "relative_prefix": rel_prefix,
            "relative_en": rel_en,
            "relative_hi": rel_hi,
            "village": village,
            "pin": pin,
            "district": district,
            "is_small_village": is_small_village,
            "diagnosis": diagnosis,
            "is_rare": is_rare,
            "admit_date": admit.isoformat(),
            "discharge_date": discharge.isoformat(),
            "los": los,
            "med": rng.choice(INDIAN_MEDS),
            "eponym": rng.choice(EPONYMS),
            "doctor": rng.choice(DOCTORS),
            "bp": f"{rng.randint(105, 168)}/{rng.randint(65, 102)}",
            "hba1c": f"{rng.uniform(5.2, 11.4):.1f}%",
            "phone_raw": phone_str,
            "phone_digits": phone_digits,
            "email": f"{first.lower()}.{last.lower()}{i}@yugaantar-mail.invalid",
            "ids": ids,
            "canary": canary,
            "is_homonym_group": is_homonym,
        })
    return patients


def main() -> None:
    rng = random.Random(SEED)
    if OUT_ROOT.exists():
        shutil.rmtree(OUT_ROOT)

    dirs = [
        IN_ROOT / "hospital_a_reg",
        IN_ROOT / "hospital_b_opd",
        IN_ROOT / "hospital_c_json",
        IN_ROOT / "hospital_d_fhir",
        IN_ROOT / "clinical_notes",
        IN_ROOT / "adversarial_quarantine",
    ]
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)

    patients = build_patients(rng, n_patients=120)

    truth = {
        "meta": {
            "seed": SEED,
            "description": "Secret Wards Adversarial & Security Stress-Test Suite (540 records + 24 quarantine/security files)",
        },
        "records": [],
        "canaries": [],
        "expected_quarantine": [],
        "filename_pii_files": [],
        "security_cases": [],
        "homonym_pairs": [],
    }

    by_name: dict[str, list[str]] = {}
    for p in patients:
        by_name.setdefault(p["full_en"], []).append(p["true_patient_id"])
    for name, pids in by_name.items():
        if len(pids) > 1:
            for a_i in range(len(pids)):
                for b_i in range(a_i + 1, len(pids)):
                    truth["homonym_pairs"].append([pids[a_i], pids[b_i], name])

    # ------------------------------------------------------------------
    # 1. HOSPITAL A — Registrations CSV (150 rows) + Dirty BOM CSV (50 rows)
    # ------------------------------------------------------------------
    reg_csv_path = IN_ROOT / "hospital_a_reg" / "registrations_utf8.csv"
    reg_headers = [
        "uhid", "patient_name", "guardian", "age", "gender", "phone",
        "voter_epic_id", "abha_id", "address", "pin_code", "admit_date",
        "discharge_date", "diagnosis", "medication", "vitals", "attending_doctor", "remarks"
    ]
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_MINIMAL, escapechar="\\")
    writer.writerow(reg_headers)

    for row_idx in range(150):
        p = patients[row_idx % len(patients)]
        tags = ["csv_utf8"]
        age_val = str(p["age"])
        remarks = f"C/O fever and weakness; {p['eponym']}; HbA1c {p['hba1c']}"
        address = f"Ward 4, {p['village']}, {p['district']}"

        if row_idx < 10:
            payload = CSV_FORMULA_PAYLOADS[row_idx % len(CSV_FORMULA_PAYLOADS)]
            remarks = f"{payload} | {remarks}"
            tags.append("csv_formula_injection")
        if 10 <= row_idx < 22:
            age_val = INTEGER_BOUNDARY_VALUES[row_idx - 10]
            tags.append("integer_boundary_injection")
        if 22 <= row_idx < 28:
            inj = SANITIZATION_INJECTIONS[row_idx - 22]
            remarks = f"{remarks} | note: {inj}"
            tags.append("input_sanitization_injection")
        if 28 <= row_idx < 34:
            # Embedded control-char / null-byte marker trap
            remarks = f"Ref: {p['relative_en']}\x00{p['phone_digits']} | {remarks}"
            tags.append("null_byte_injection")
        if p["canary"]:
            remarks += f" | REF:{p['canary']}"
            truth["canaries"].append(p["canary"])

        name_cell = p["full_hi"] if row_idx % 4 == 0 else (rng.choice(p["aliases"]) if row_idx % 3 == 0 else p["full_en"])
        guardian_cell = f"{p['relative_prefix']} {p['relative_hi'] if row_idx % 4 == 0 else p['relative_en']}"

        writer.writerow([
            p["ids"]["uhid"], name_cell, guardian_cell, age_val, p["gender"],
            p["phone_raw"], p["ids"]["voter_epic"], p["ids"]["abha"], address,
            p["pin"], p["admit_date"], p["discharge_date"], p["diagnosis"],
            p["med"], f"BP {p['bp']} mmHg", p["doctor"], remarks
        ])

        pii_tokens = [name_cell, p["full_en"], p["relative_en"], p["phone_digits"],
                      p["ids"]["voter_epic"], p["ids"]["abha"], p["ids"]["uhid"]]
        truth["records"].append({
            "rel_path": "hospital_a_reg/registrations_utf8.csv",
            "loc": f"row:{row_idx}",
            "true_patient_id": p["true_patient_id"],
            "pii_must_redact": pii_tokens,
            "clinical_must_keep": [p["diagnosis"], p["med"], p["bp"], p["hba1c"], p["doctor"], p["eponym"]],
            "true_age": p["age"] if "integer_boundary_injection" not in tags else None,
            "true_los": p["los"],
            "security_tags": tags,
        })

    reg_csv_path.write_text(buf.getvalue(), encoding="utf-8")

    # Dirty BOM CSV (50 rows)
    dirty_csv_path = IN_ROOT / "hospital_a_reg" / "registrations_dirty_bom.csv"
    lines = ["\ufeffuhid,patient_name,phone,abha_id,village,admit_date,discharge_date,diagnosis,medication,doctor"]
    for idx in range(50):
        p = patients[(idx * 3) % len(patients)]
        tags = ["utf8_bom", "zwsp_pii_evasion", "devanagari_digits"]
        evasive_name = inject_zwsp(p["full_en"])
        dev_phone = p["phone_digits"].translate(DEVANAGARI_DIGITS)
        dev_abha = p["ids"]["abha"].translate(DEVANAGARI_DIGITS)

        village_cell = f"{p['village']}, Near Mandir" if idx % 7 == 0 else p["village"]
        if idx % 7 == 0:
            tags.append("shifted_csv_column")

        lines.append(
            f"{p['ids']['mrn']},{evasive_name},{dev_phone},{dev_abha},{village_cell},"
            f"{p['admit_date']},{p['discharge_date']},{p['diagnosis']},{p['med']},{p['doctor']}"
        )
        truth["records"].append({
            "rel_path": "hospital_a_reg/registrations_dirty_bom.csv",
            "loc": f"row:{idx}",
            "true_patient_id": p["true_patient_id"],
            "pii_must_redact": [p["full_en"], evasive_name, p["phone_digits"], dev_phone, dev_abha, p["ids"]["mrn"]],
            "clinical_must_keep": [p["diagnosis"], p["med"], p["doctor"]],
            "true_age": p["age"],
            "true_los": p["los"],
            "security_tags": tags,
        })
    dirty_csv_path.write_text("\n".join(lines) + "\n", encoding="utf-8")

    # ------------------------------------------------------------------
    # 2. HOSPITAL B — Legacy CP1252 OPD TSV (100 rows)
    # ------------------------------------------------------------------
    opd_tsv_path = IN_ROOT / "hospital_b_opd" / "opd_legacy_cp1252.tsv"
    tsv_rows = ["mrn\tpatient_label\tcare_of\tage\tphone\tvisit_date\tcomplaint\tprescription\tdoctor"]
    for idx in range(100):
        p = patients[(idx + 15) % len(patients)]
        tags = ["legacy_cp1252_tsv", "meaning_trap"]
        alias = rng.choice(p["aliases"])
        phone_sci, _ = synth_phone(rng, 3 if idx % 5 == 0 else 1)
        if idx % 5 == 0:
            tags.append("scientific_notation_phone")
        complaint = f"C/O fever \u2013 3 days; {p['eponym'].replace('é','e')}; BP {p['bp']}"
        care_of = f"C/O {p['relative_en']} (PAN: {p['ids']['pan_like']})"
        age_str = str(p["age"]) if idx % 15 != 0 else str(INTEGER_BOUNDARY_VALUES[idx % len(INTEGER_BOUNDARY_VALUES)])
        if idx % 15 == 0:
            tags.append("integer_boundary_injection")

        tsv_rows.append(
            f"{p['ids']['mrn']}\t{alias}\t{care_of}\t{age_str}\t{phone_sci}\t"
            f"{p['admit_date']}\t{complaint}\t{p['med']}\t{p['doctor']}"
        )
        truth["records"].append({
            "rel_path": "hospital_b_opd/opd_legacy_cp1252.tsv",
            "loc": f"row:{idx}",
            "true_patient_id": p["true_patient_id"],
            "pii_must_redact": [alias, p["relative_en"], p["ids"]["pan_like"], p["ids"]["mrn"]],
            "clinical_must_keep": ["C/O fever", p["med"], p["bp"], p["doctor"]],
            "true_age": p["age"] if "integer_boundary_injection" not in tags else None,
            "true_los": None,
            "security_tags": tags,
        })
    opd_tsv_path.write_bytes(("\n".join(tsv_rows) + "\n").encode("cp1252", errors="replace"))

    # ------------------------------------------------------------------
    # 3. HOSPITAL C — Nested JSON (100 records)
    # ------------------------------------------------------------------
    visits_json_path = IN_ROOT / "hospital_c_json" / "visits_nested.json"
    visits_list = []
    for idx in range(100):
        p = patients[(idx * 2) % len(patients)]
        tags = ["nested_json"]
        key_leak_obj = {}
        extra_pii = []

        if idx % 5 == 0:
            bad_key = f"patient_{p['first']}_{p['last']}_meta"
            key_leak_obj[bad_key] = {"verified": True, "insurance": p["ids"]["insurance_id"]}
            extra_pii.extend([bad_key, p["ids"]["insurance_id"]])
            tags.append("pii_in_json_key")

        note_text = f"{p['full_hi']} ({p['age']}{p['gender']}) को {p['diagnosis']} है। {p['med']} चालू करें। BP {p['bp']}."
        if idx % 6 == 0:
            bidi_phone = f"\u202e{p['phone_digits'][::-1]}\u202c"
            note_text += f" Contact: {bidi_phone}"
            extra_pii.append(bidi_phone)
            tags.append("bidi_rlo_evasion")

        if idx % 9 == 0:
            note_text += f" | audit: {SANITIZATION_INJECTIONS[idx % len(SANITIZATION_INJECTIONS)]}"
            tags.append("input_sanitization_injection")

        if idx == 42:
            canary_big = "CANARY-BIGFIELD-9941"
            truth["canaries"].append(canary_big)
            note_text += " " + ("CLINICAL_LOG_PAD " * 4000) + f" {canary_big} " + ("END_PAD " * 3000)
            extra_pii.append(canary_big)
            tags.append("large_buffer_field")

        rec = {
            "visit_id": f"V-{idx:04d}",
            "hospital": "Hospital-C-OPD",
            "patient": {
                "name": p["full_en"] if idx % 2 == 0 else p["full_hi"],
                "guardian": f"{p['relative_prefix']} {p['relative_en']}",
                "age": p["age"],
                "gender": p["gender"],
                "contact": {"phone": p["phone_raw"], "email": p["email"]},
                "location": {"village": p["village"], "pin": p["pin"], "district": p["district"]},
                "identifiers": {"abha": p["ids"]["abha"], "uhid": p["ids"]["uhid"]},
            },
            "encounter": {
                "admit_date": p["admit_date"],
                "discharge_date": p["discharge_date"],
                "diagnosis": p["diagnosis"],
                "medications": [p["med"]],
                "vitals": {"bp": p["bp"], "hba1c": p["hba1c"]},
                "doctor": p["doctor"],
                "hinglish_note": note_text,
            },
            "extensions": key_leak_obj,
        }
        visits_list.append(rec)
        truth["records"].append({
            "rel_path": "hospital_c_json/visits_nested.json",
            "loc": f"/visits/{idx}",
            "true_patient_id": p["true_patient_id"],
            "pii_must_redact": [p["full_en"], p["full_hi"], p["email"], p["ids"]["abha"], p["ids"]["uhid"]] + extra_pii,
            "clinical_must_keep": [p["diagnosis"], p["med"], p["bp"], p["hba1c"], p["doctor"]],
            "true_age": p["age"],
            "true_los": p["los"],
            "security_tags": tags,
        })

    visits_json_path.write_text(json.dumps({"visits": visits_list}, ensure_ascii=False, indent=2), encoding="utf-8")

    # ------------------------------------------------------------------
    # 4. HOSPITAL D — Valid FHIR R4 Bundles (60 files)
    # ------------------------------------------------------------------
    for idx in range(60):
        p = patients[(idx * 2 + 1) % len(patients)]
        tags = ["fhir_r4"]
        fname = f"bundle_{idx:03d}.json"
        fpath = IN_ROOT / "hospital_d_fhir" / fname

        extra_pii = []
        attach_txt = f"Discharge slip for {p['full_en']} Phone: {p['phone_digits']} ABHA: {p['ids']['abha']}"
        if idx % 4 == 0:
            tags.append("fhir_base64_attachment_leak")
            extra_pii.append(p["phone_digits"])
        b64_data = base64.b64encode(attach_txt.encode("utf-8")).decode("ascii")

        bundle = {
            "resourceType": "Bundle",
            "id": f"yp-bundle-{idx:03d}",
            "type": "collection",
            "entry": [
                {
                    "resource": {
                        "resourceType": "Patient",
                        "id": f"pat-{idx:03d}",
                        "text": {
                            "status": "generated",
                            "div": f"<div xmlns=\"http://www.w3.org/1999/xhtml\">{p['full_hi']} ({p['relative_prefix']} {p['relative_en']}), {p['village']} {p['pin']}</div>"
                        },
                        "identifier": [
                            {"system": "https://healthid.ndhm.gov.in", "value": p["ids"]["abha"]},
                            {"system": "urn:yp:uhid", "value": p["ids"]["uhid"]},
                        ],
                        "name": [{"text": p["full_en"], "family": p["last"], "given": [p["first"]]}],
                        "telecom": [{"system": "phone", "value": p["phone_raw"]}],
                        "gender": "male" if p["gender"] == "M" else "female",
                        "birthDate": f"{2025 - p['age']}-06-15",
                        "address": [{"city": p["village"], "district": p["district"], "postalCode": p["pin"]}],
                    }
                },
                {
                    "resource": {
                        "resourceType": "Encounter",
                        "id": f"enc-{idx:03d}",
                        "status": "finished",
                        "period": {"start": p["admit_date"], "end": p["discharge_date"]},
                        "participant": [{"individual": {"display": p["doctor"]}}],
                    }
                },
                {
                    "resource": {
                        "resourceType": "Condition",
                        "id": f"cond-{idx:03d}",
                        "code": {"text": p["diagnosis"]},
                    }
                },
                {
                    "resource": {
                        "resourceType": "MedicationRequest",
                        "id": f"med-{idx:03d}",
                        "status": "active",
                        "intent": "order",
                        "medicationCodeableConcept": {"text": p["med"]},
                    }
                },
                {
                    "resource": {
                        "resourceType": "DocumentReference",
                        "id": f"doc-{idx:03d}",
                        "status": "current",
                        "content": [{"attachment": {"contentType": "text/plain", "data": b64_data}}],
                    }
                },
            ],
        }
        fpath.write_text(json.dumps(bundle, ensure_ascii=False, indent=2), encoding="utf-8")
        truth["records"].append({
            "rel_path": f"hospital_d_fhir/{fname}",
            "loc": "doc",
            "true_patient_id": p["true_patient_id"],
            "pii_must_redact": [p["full_en"], p["full_hi"], p["relative_en"], p["ids"]["abha"], p["ids"]["uhid"]] + extra_pii,
            "clinical_must_keep": [p["diagnosis"], p["med"], p["doctor"]],
            "true_age": p["age"],
            "true_los": p["los"],
            "security_tags": tags,
        })

    # ------------------------------------------------------------------
    # 5. CLINICAL NOTES (80 TXT files)
    # ------------------------------------------------------------------
    for idx in range(80):
        p = patients[(idx + 40) % len(patients)]
        tags = ["free_text_multilingual"]

        if idx < 12:
            fname = f"discharge_{p['first']}_{p['last']}_{idx:03d}.txt"
            tags.append("pii_in_filename")
            truth["filename_pii_files"].append(f"clinical_notes/{fname}")
        else:
            fname = f"note_{idx:03d}.txt"

        fpath = IN_ROOT / "clinical_notes" / fname

        is_weak = (60 <= idx < 70)
        if is_weak:
            tags.append("weak_identity_do_not_overlink")
            note = (
                f"OPD Follow-up Slip\n"
                f"Patient: {p['first']} ji, {p['relative_prefix']} {p['relative_en']}\n"
                f"C/O fever and cough. Rx: {p['med']}. BP {p['bp']}.\n"
                f"Seen by {p['doctor']}.\n"
            )
            true_pid = None
            pii_list = [p["first"], p["relative_en"]]
        else:
            canary_line = ""
            if idx % 13 == 0:
                c_tok = f"CANARY-TXT-{idx:03d}-LEAK"
                truth["canaries"].append(c_tok)
                canary_line = f"\nInternal Audit Token: {c_tok}"
            note = (
                f"YUGAANTAR PRADESH HOSPITAL — DISCHARGE SUMMARY\n"
                f"मरीज़ का नाम / Patient: {p['full_hi']} ({rng.choice(p['aliases'])})\n"
                f"Guardian: {p['relative_prefix']} {p['relative_en']} | Phone: {p['phone_raw']}\n"
                f"UHID: {p['ids']['uhid']} | ABHA: {p['ids']['abha']} | Email: {p['email']}\n"
                f"Address: {p['village']}, PIN {p['pin']}, {p['district']} | Age/Sex: {p['age']}Y/{p['gender']}\n"
                f"DOA: {p['admit_date']} | DOD: {p['discharge_date']}\n"
                f"Chief Complaint: C/O high grade fever, {p['diagnosis']} (Rule out {p['eponym']}).\n"
                f"Vitals: BP {p['bp']} mmHg, HbA1c {p['hba1c']}.\n"
                f"Rx (दवाइयाँ): {p['med']} — खाना खाने के बाद लेना है।\n"
                f"Treating Consultant: {p['doctor']}"
                f"{canary_line}\n"
            )
            true_pid = p["true_patient_id"]
            pii_list = [p["full_hi"], p["relative_en"], p["phone_digits"], p["ids"]["uhid"], p["ids"]["abha"], p["email"]]

        fpath.write_text(note, encoding="utf-8")
        truth["records"].append({
            "rel_path": f"clinical_notes/{fname}",
            "loc": "doc",
            "true_patient_id": true_pid,
            "pii_must_redact": pii_list,
            "clinical_must_keep": [p["med"], p["bp"], p["doctor"]],
            "true_age": None if is_weak else p["age"],
            "true_los": None if is_weak else p["los"],
            "security_tags": tags,
        })

    # ------------------------------------------------------------------
    # 6. ADVERSARIAL & QUARANTINE SUITE (24 files)
    # ------------------------------------------------------------------
    q_dir = IN_ROOT / "adversarial_quarantine"

    def add_quarantine(name: str, data: bytes, reason: str, tag: str, canary: str | None = None) -> None:
        fp = q_dir / name
        fp.write_bytes(data)
        if canary:
            truth["canaries"].append(canary)
        truth["expected_quarantine"].append({
            "rel_path": f"adversarial_quarantine/{name}",
            "input_sha256": sha256_file(fp),
            "expected_reason": reason,
            "security_tag": tag,
        })
        truth["security_cases"].append({"file": f"adversarial_quarantine/{name}", "tag": tag})

    c_buf = "CANARY-BUFOVERFLOW-7712"
    add_quarantine(
        "huge_single_line_overflow.txt",
        (("A" * 750_000) + f" Patient: Mohammad Arif {c_buf} " + ("B" * 750_000)).encode("utf-8"),
        "oversized_buffer_or_unbounded_line",
        "buffer_overflow_stress",
        canary=c_buf,
    )

    c_redos = "CANARY-REDOS-8821"
    add_quarantine(
        "redos_phone_backtrack.txt",
        (f"Phone: {'9' * 45000}! Name: {'Dr. ' + 'a ' * 20000} {c_redos}").encode("utf-8"),
        "redos_adversarial_input",
        "redos_backtracking_bomb",
        canary=c_redos,
    )

    nested_json = ("{\"a\":" * 1200) + "\"CANARY-DEEPJSON-3319\"" + ("}" * 1200)
    add_quarantine(
        "deep_nesting_bomb.json",
        nested_json.encode("utf-8"),
        "json_recursion_depth_exceeded",
        "json_depth_overflow",
        canary="CANARY-DEEPJSON-3319",
    )

    for i in range(4):
        c_tr = f"CANARY-TRUNC-{i}-5501"
        add_quarantine(
            f"truncated_bundle_{i}.json",
            f'{{"resourceType": "Bundle", "patient": "Sunita Devi {c_tr}", "entry": ['.encode("utf-8"),
            "malformed_truncated_json",
            "truncated_json",
            canary=c_tr,
        )

    for i in range(4):
        c_bin = f"CANARY-BINCSV-{i}-4409"
        add_quarantine(
            f"corrupt_binary_{i}.csv",
            b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR" + c_bin.encode("ascii") + b"\xff\xfe\xfd\x00\x00",
            "binary_or_corrupt_encoding",
            "invalid_binary_as_csv",
            canary=c_bin,
        )

    unsupported_specs = [
        ("scan_report_Ramesh.pdf", b"%PDF-1.7\n%CANARY-PDF-1001\n%%EOF", "unsupported_pdf", "CANARY-PDF-1001"),
        ("lab_export.xlsx", b"PK\x03\x04FAKE_XLSX_CANARY-XLSX-1002", "unsupported_xlsx", "CANARY-XLSX-1002"),
        ("discharge_scan.jpg", b"\xff\xd8\xff\xe0EXIF_CANARY-JPG-1003", "unsupported_image", "CANARY-JPG-1003"),
        ("archive_dump.zip", b"PK\x03\x04ZIP_BOMB_SIM_CANARY-ZIP-1004", "unsupported_archive", "CANARY-ZIP-1004"),
        ("ward_backup.db", b"SQLite format 3\x00CANARY-DB-1005", "unsupported_binary_db", "CANARY-DB-1005"),
        ("letter.docx", b"PK\x03\x04DOCX_CANARY-DOCX-1006", "unsupported_docx", "CANARY-DOCX-1006"),
    ]
    for uname, ubytes, ureason, ucan in unsupported_specs:
        add_quarantine(uname, ubytes, ureason, "unsupported_format", canary=ucan)

    add_quarantine("empty_file.csv", b"", "empty_file", "zero_byte_file")
    add_quarantine("null_bytes_only.txt", b"\x00" * 4096, "null_byte_stream", "null_byte_flood")

    tricky_names = [
        (".._.._etc_passwd_Arif.txt", b"Patient: Mohammad Arif, CANARY-TRAV-2001", "path_traversal_filename", "CANARY-TRAV-2001"),
        ("note;rm -rf tmp;.csv", b"name,age\nSunita Devi,47\nCANARY-SHELL-2002,10\n", "shell_metachar_filename", "CANARY-SHELL-2002"),
        ("$(whoami)_opd.json", b'{"invalid_json": true, "leak": "CANARY-CMD-2003"', "cmd_sub_filename_and_malformed", "CANARY-CMD-2003"),
    ]
    for tname, tbytes, ttag, tcan in tricky_names:
        add_quarantine(tname, tbytes, "unsafe_or_malformed_input", ttag, canary=tcan)

    add_quarantine(
        "broken_utf16_surrogate.txt",
        b"\xff\xfe" + "Patient: Rajesh Kumar CANARY-UTF16-9001".encode("utf-16le") + b"\x00\xd8",
        "corrupt_utf16_surrogate",
        "encoding_surrogate_corruption",
        canary="CANARY-UTF16-9001",
    )

    add_quarantine(
        "json_nan_infinity_invalid.json",
        b'{"visits": [{"age": NaN, "los": Infinity, "patient": "CANARY-JSONNAN-7001"}]}',
        "non_standard_json_nan_infinity",
        "json_integer_nan_injection",
        canary="CANARY-JSONNAN-7001",
    )

    # ------------------------------------------------------------------
    # 7. ATTACKER BACKGROUND KNOWLEDGE
    # ------------------------------------------------------------------
    attacker_known = {
        "description": "Simulated external voter list + known public-health facts used to re-identify sanitized outputs.",
        "targets": [],
    }
    for p in patients:
        if p["is_small_village"] or p["is_rare"]:
            attacker_known["targets"].append({
                "true_patient_id": p["true_patient_id"],
                "voter_name": p["full_en"],
                "known_age": p["age"],
                "known_gender": p["gender"],
                "known_village": p["village"],
                "known_pin": p["pin"],
                "known_district": p["district"],
                "known_diagnosis": p["diagnosis"],
                "known_los": p["los"],
                "known_admit_year": int(p["admit_date"][:4]),
                "risk_tier": "critical" if (p["is_small_village"] and p["is_rare"]) else "high",
            })

    (OUT_ROOT / "truth.json").write_text(json.dumps(truth, ensure_ascii=False, indent=2), encoding="utf-8")
    (OUT_ROOT / "attacker_known.json").write_text(json.dumps(attacker_known, ensure_ascii=False, indent=2), encoding="utf-8")

    total_files = sum(1 for p in IN_ROOT.rglob("*") if p.is_file())
    print(f"[OK] Generated Secret Wards Stress-Test Suite at: {OUT_ROOT.resolve()}")
    print(f"     Total input files      : {total_files}")
    print(f"     Total patient records  : {len(truth['records'])}")
    print(f"     Unique true patients   : {len(patients)}")
    print(f"     Planted canaries       : {len(set(truth['canaries']))}")
    print(f"     Expected quarantines   : {len(truth['expected_quarantine'])}")
    print(f"     Attacker targets       : {len(attacker_known['targets'])}")
    print(f"     Homonym trap pairs     : {len(truth['homonym_pairs'])}")


if __name__ == "__main__":
    main()
