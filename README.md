# Secret Wards — Adversarial & Security Stress-Test Dataset (`dataset-2-test`)

A 100% synthetic, offline stress-test dataset and 100-point automated evaluation suite built for **Track 3: Secret Wards** (`Reinforce-SST/Secret-Wards-ToolKit`).

## Repository Structure

```text
.
├── generate_stress_suite.py        # Deterministic generator (Python 3.10+ stdlib only)
├── check_stress_suite.py           # 100-point scorer, voter-list attacker & security audit matrix
├── stress_dev/
│   ├── input/
│   │   ├── hospital_a_reg/         # 150 UTF-8 CSV rows + 50 dirty BOM CSV rows (ZWSP, Devanagari digits, shifted cols, CSV formula & int64 overflow)
│   │   ├── hospital_b_opd/         # 100 legacy CP1252 TSV rows (meaning traps, C/O vs complaint, Dr., eponyms, scientific-notation phones)
│   │   ├── hospital_c_json/        # 100 nested JSON visits (PII in JSON keys, Bidi RLO evasion, SQLi/XSS/JNDI, 120KB field bomb)
│   │   ├── hospital_d_fhir/        # 60 valid FHIR R4 Bundles (XHTML narrative & Base64 attachment leaks)
│   │   ├── clinical_notes/         # 80 English/Hindi/Hinglish notes (12 PII filenames, 10 weak-identity non-linkable notes)
│   │   └── adversarial_quarantine/ # 24 malicious/corrupt files (1.5MB single-line buffer overflow, ReDoS bomb, 1200-depth JSON, null bytes, unsupported binaries)
│   ├── truth.json                  # Ground truth: clusters, PII tokens, canaries, clinical values, homonyms, quarantine expectations
│   └── attacker_known.json         # Simulated voter list + known visit facts for re-identification testing
└── README.md
```

## Quick Start

```bash
# 1. (Optional) Regenerate stress_dev/ deterministically
python3 generate_stress_suite.py

# 2. Run your Secret Wards pipeline
RAKSHA_SECRET=stress_test_key python3 /path/to/your-repo/main.py \
  --input stress_dev/input \
  --output my_stress_output

# 3. Run the 100-point scorer & vulnerability matrix
python3 check_stress_suite.py \
  --input stress_dev/input \
  --output my_stress_output \
  --truth stress_dev/truth.json \
  --attacker stress_dev/attacker_known.json \
  --show 20
```
