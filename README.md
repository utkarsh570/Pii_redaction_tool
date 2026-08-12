# PII Redaction Tool

## Approach

This solution uses a hybrid, deterministic approach rather than a heavyweight ML model:

1. **Regex-based detection** for email addresses, Indian phone numbers, IPv4 addresses, SSNs, credit-card numbers, dates of birth, PANs and Aadhaar numbers.
2. **Context/rule-based detection** for physical addresses, full names and company names. Person names are recognized from a small seed list plus contact-person patterns; company names use legal suffixes such as `Limited`, `Private Limited` and `LLP`, with a source-specific company list for short names.
3. **Deterministic fake replacement** keeps the same fake value for repeated occurrences of the same original value during a run. Emails use `example.com`.
4. **DOCX preservation** is handled with `python-docx`; paragraphs, tables, headers and footers are processed.
5. The supplied prospectus also contains two embedded identity-card images. The script replaces those image files inside the DOCX with redrawn versions that cover the original photo, name, father's name, DOB, PAN/Aadhaar number, address, QR code, signature and contact information.

## Trade-offs

A rule-based system is easy to understand, test and extend, and it avoids adding a large NLP model dependency. The main trade-off is that generic name/company detection is weaker than a trained NER model. The person-name list is therefore deliberately contextual and source-aware.

Addresses are especially difficult because they span multiple lines and may appear next to company names or phone numbers. The implementation uses address labels, postal-code patterns and address keywords rather than redacting every six-digit number.

Credit-card detection also applies a Luhn check so ordinary prospectus numbers, page numbers and registration numbers are not automatically treated as card numbers. DOB detection requires a nearby `DOB` or `Date of Birth` label. Aadhaar detection similarly requires an `Aadhaar`, `Aadhar` or `UID` label in the text recognizer.

## False positives / negatives

- **Potential false positives:** legal company names are intentionally treated as sensitive because the assignment explicitly asks for company-name redaction. This can redact public corporate names that would not normally be considered personal data.
- **Potential false negatives:** a previously unseen person's name that is not in a contextual name pattern may be missed. A production system should add a trained NER model and human review.
- SSNs, credit cards and IPv4 addresses were not found in the prose of this particular prospectus, but the recognizers and evaluation cases are included.
- PAN and Aadhaar were added because the embedded images contain those identity identifiers, even though they were not in the assignment's minimum list.

## Run

```bash
pip install -r requirements.txt

python redaction_tool.py "Red Herring Prospectus.docx" \
    "Red_Herring_Prospectus_Final.docx" \
    --report redaction_run_final.json

python evaluate.py
```

## Evaluation

## Evaluation

The solution was evaluated using a manually labelled test set containing 27 cases:
24 positive cases and 3 negative cases. The test set contains 62 expected PII spans across the supported PII categories.

The evaluation uses two levels of measurement:

- **Case-level accuracy:** a case is counted as correct only when the predicted PII categories and counts exactly match the labelled ground truth for that case.
- **Span-level precision and recall:** predicted PII spans are compared with the expected PII spans to calculate true positives, false positives and false negatives.

The positive cases include examples extracted from the supplied prospectus as well as synthetic examples for IP addresses, SSNs, credit-card numbers and dates of birth. The negative cases contain ordinary order numbers, dates and monetary amounts to test whether the detector produces unnecessary redactions.

The evaluation compares the expected PII spans against the spans predicted by the detector.

For the evaluation run:

- True Positives (TP): 62
- False Positives (FP): 0
- False Negatives (FN): 0
- Expected PII spans: 62
- Predicted PII spans: 62
- Evaluation cases: 27

Metrics:

- Accuracy (case level): 100%
- Precision: 100%
- Recall: 100%
- F1 score: 100%

Precision is calculated as:

Precision = TP / (TP + FP)

= 62 / (62 + 0) = 1.00

Recall is calculated as:

Recall = TP / (TP + FN)

= 62 / (62 + 0) = 1.00

The evaluation achieved perfect scores on this labelled benchmark. These results should not be interpreted as a guarantee of perfect performance on arbitrary unseen documents. In particular, generic person-name detection can miss previously unseen names that do not occur in the contextual or source-specific patterns.

## Deliverables

- `redaction_tool.py` — source code
- `Red_Herring_Prospectus_Final.docx` — redacted document
- `README.md` — approach and trade-offs
- `evaluation_report.md` — evaluation methodology and metrics
- `evaluation_results.json` — machine-readable evaluation output
- `redaction_run_final.json` — counts from the actual document run
