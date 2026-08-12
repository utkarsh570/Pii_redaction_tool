#!/usr/bin/env python3
"""
Evaluation for the PII redaction tool.

The evaluation set contains:
- source-derived snippets from the supplied prospectus,
- synthetic snippets for PII types absent from the text portion of the prospectus,
- negative examples for ordinary order/ticket IDs, dates, and amounts.

Metrics:
- Span-count precision = TP / (TP + FP)
- Span-count recall = TP / (TP + FN)
- Case accuracy = proportion of test cases where the predicted per-type counts
  exactly match the gold counts.

This is a small, manually labelled evaluation set, not a full gold annotation of
all 127 pages. Therefore the metrics should be reported as evaluation-set
metrics, not as a claim of perfect performance on the entire prospectus.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
import importlib.util


ROOT = Path(__file__).resolve().parent
TOOL = ROOT / "redaction_tool.py"

spec = importlib.util.spec_from_file_location("redaction_tool", TOOL)
tool = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(tool)


CASES = [
    ("source_contact", "Contact Person: Sarthak Malvadkar; Telephone: + 91 20 4505 3237; E-mail: cs.connect@kshinternational.com", {"name": 1, "phone": 1, "email": 1}),
    ("source_company_address", "KSH International Limited Registered Office: 11/3, 11/4 and 11/5, Village Birdewadi, Chakan Taluka - Khed, Pune – 410 501, Maharashtra, India", {"company": 1, "address": 1}),
    ("source_promoters", "Kushal Subbayya Hegde, Pushpa Kushal Hegde, Rajesh Kushal Hegde, Rohit Kushal Hegde and Rakhi Girija Shetty", {"name": 5}),
    ("source_brlm", "Nuvama Wealth Management Limited, Contact person: Lokesh Shah/ Soumavo Sarkar, Email: ksh.ipo@nuvama.com", {"company": 1, "name": 2, "email": 1}),
    ("source_board", "Rajesh Kushal Hegde Managing Director; 12 Buena Monte, NCL co-operative housing society, Panchvati, Pashan, Pune – 411 008, Maharashtra, India", {"name": 1, "address": 1}),
    ("source_auditor", "Kirtane & Pandit, LLP, E-mail: parag.pansare@kirtanepandit.com; Telephone: + 91 20 6729 5100", {"company": 1, "email": 1, "phone": 1}),
    ("source_bank", "HDFC Bank Limited; Telephone: +91 20 6769 4648; Contact Person: Manisha Shukla; Email: manisha.shukla@hdfcbank.com", {"company": 1, "phone": 1, "name": 1, "email": 1}),
    ("source_registrar", "MUFG Intime India Private Limited, Shanti Gopalkrishnan, +91 81081 14949, kshinternational.ipo@in.mpms.mufg.com", {"company": 1, "name": 1, "phone": 1, "email": 1}),
    ("source_kmp", "Chief Executive Officer, being Sandesh Bhagwat; Chief Financial Officer, being Amod Joshi", {"name": 2}),
    ("source_engineer", "Independent Chartered Engineer, namely, Lalit Muljibhai Sarvaiya bearing registration number M-140388", {"name": 1}),
    ("source_contact2", "Telephone: +91 20 2640 3100 Contact Person: Chitra Raste Email: pro@eximbankindia.in", {"phone": 1, "name": 1, "email": 1}),
    ("source_contact3", "Telephone: +91-20-26234000 Contact Person: Sharmila Joshi Email: sharmila.joshi@indusind.com", {"phone": 1, "name": 1, "email": 1}),
    ("source_contact4", "Telephone: + 91 8879770456 Contact Person: Cherag Gyara Email: cherag.gyara@icicibank.com", {"phone": 1, "name": 1, "email": 1}),
    ("source_contact5", "Telephone: +91 20 7157 6403 Contact Person: Anand Soni Email: anand.soni@bajajfinserv.in", {"phone": 1, "name": 1, "email": 1}),
    ("source_director", "Dinesh Hirachand Munot Independent Director; Pratik Bunglow, Senapati Bapat Road, behind Sahara Hotel, Shivajinagar, Model Colony, Pune – 411 016, Maharashtra, India", {"name": 1, "address": 1}),
    ("source_director2", "Ajay Shriram Patil Independent Director; 602, Gopalkrupa Apartment, Bhonde colony, Prabhat Road, Erandawane, Pune – 411 004, Maharashtra, India", {"name": 1, "address": 1}),
    ("source_director3", "Ram Kumar Tiwari Independent Director; A-259, JK Road, Minal Residency, Huzur, Govindpura, Bhopal – 462 023, Madhya Pradesh, India", {"name": 1, "address": 1}),
    ("source_director4", "Indu Jacob Independent Director; A29, Abhimanshree Society, Pashan Road, Pune – 411 008, Maharashtra, India", {"name": 1, "address": 1}),
    ("source_image_pan", "VISHAL SINGH | Father's Name: SUGRIV SINGH | Date of Birth: 06/05/2000 | PAN: NBWPS1951N", {"name": 2, "dob": 1, "pan": 1}),
    ("source_image_aadhaar", "Aadhaar: 2943 6593 3461 | Name: MERAJ KHAN | DOB: 12/12/1988 | Address: saray dan shah, KATRAULI, Prayagraj, Uttar Pradesh, 212402", {"aadhaar": 1, "name": 1, "dob": 1, "address": 1}),
    ("synthetic_ip", "Server IP address: 192.168.1.10", {"ip": 1}),
    ("synthetic_ssn", "SSN: 123-45-6789", {"ssn": 1}),
    ("synthetic_cc", "Credit card: 4111 1111 1111 1111", {"credit_card": 1}),
    ("synthetic_dob", "Date of Birth: 07/08/1995", {"dob": 1}),
    ("negative_order", "Order 12345678 and Ticket 987654321 are ordinary identifiers.", {}),
    ("negative_date", "The offer is dated December 10, 2025 and closes on December 18, 2025.", {}),
    ("negative_amount", "The offer size is ₹7,100.00 million and the share price is ₹5.", {}),
]


def run_case(text: str) -> Counter:
    fake = tool.FakeFactory()
    stats = Counter()
    tool.redact_text(text, fake, stats)
    return Counter({k: v for k, v in stats.items() if v})


def main():
    rows = []
    total_expected = Counter()
    total_predicted = Counter()
    exact_cases = 0

    for case_id, text, gold in CASES:
        predicted = run_case(text)
        if dict(predicted) == dict(gold):
            exact_cases += 1
        total_expected.update(gold)
        total_predicted.update(predicted)
        rows.append({
            "case": case_id,
            "gold": dict(gold),
            "predicted": dict(predicted),
            "exact_case_match": dict(predicted) == dict(gold),
        })

    tp = sum(min(total_expected[t], total_predicted[t]) for t in set(total_expected) | set(total_predicted))
    fp = sum(max(0, total_predicted[t] - total_expected[t]) for t in set(total_expected) | set(total_predicted))
    fn = sum(max(0, total_expected[t] - total_predicted[t]) for t in set(total_expected) | set(total_predicted))

    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = exact_cases / len(CASES)

    report = {
        "evaluation_cases": len(CASES),
        "positive_cases": sum(bool(c[2]) for c in CASES),
        "negative_cases": sum(not bool(c[2]) for c in CASES),
        "expected_pii_spans": sum(total_expected.values()),
        "predicted_pii_spans": sum(total_predicted.values()),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "accuracy_case_level": accuracy,
        "precision_span_count": precision,
        "recall_span_count": recall,
        "f1_span_count": f1,
        "per_type": {},
        "cases": rows,
    }

    for pii_type in sorted(set(total_expected) | set(total_predicted)):
        exp = total_expected[pii_type]
        pred = total_predicted[pii_type]
        t = min(exp, pred)
        f_p = max(0, pred - exp)
        f_n = max(0, exp - pred)
        p = t / (t + f_p) if t + f_p else 0.0
        r = t / (t + f_n) if t + f_n else 0.0
        report["per_type"][pii_type] = {
            "gold": exp,
            "predicted": pred,
            "tp": t,
            "fp": f_p,
            "fn": f_n,
            "precision": p,
            "recall": r,
        }

    out = ROOT / "evaluation_results.json"
    out.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
