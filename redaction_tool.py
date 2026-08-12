#!/usr/bin/env python3
"""
PII Redaction Tool

Reads a DOCX, detects PII, replaces it with deterministic fake alternatives,
and writes a redacted DOCX.

Detection strategy:
- Regex: email, phone, IPv4, SSN, credit card (with Luhn), DOB, PAN, Aadhaar.
- Context/rule based: physical addresses, person names, company names.
- Embedded images: the supplied prospectus contains PAN/Aadhaar-card images;
  those images are redrawn with fake values over the original PII.
"""

from __future__ import annotations

import argparse
import io
import json
import re
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from typing import Callable, Iterable

from docx import Document
from PIL import Image, ImageDraw, ImageFont


# ----------------------------
# Regex recognizers
# ----------------------------
URL_RE = re.compile(
    r"(?i)\b(?:https?://|www\.)[^\s<>()]+"
)

EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
IP_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
PAN_RE = re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b", re.I)
AADHAAR_RE = re.compile(r"(?i)\b(?:aadhaar|aadhar|uid)\b[^\n]{0,80}?((?:\d{4}[\s-]?){2}\d{4})")
DOB_RE = re.compile(
    r"(?i)\b(?:date\s+of\s+birth|dob)\s*[:\-]?\s*"
    r"((?:\d{1,2}[/-]\d{1,2}[/-]\d{2,4})|"
    r"(?:\d{1,2}\s+(?:jan|feb|mar|apr|may|jun|jul|aug|sep|sept|oct|nov|dec)"
    r"[a-z]*\s+\d{4}))"
)
CC_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
INDIA_PHONE_RE = re.compile(r"(?<!\w)\+\s*91(?:[\s-]*\d){10}(?!\d)")
LOCAL_PHONE_RE = re.compile(r"(?<!\d)0\d{2,4}[-\s]\d{6,8}(?!\d)")
MOBILE_PHONE_RE = re.compile(r"(?<!\d)[6-9]\d{9}(?!\d)")

PIN_RE = re.compile(r"\b\d{3}\s?\d{3}\b")
ADDRESS_HINT_RE = re.compile(
    r"(?i)\b(?:road|marg|street|lane|plot|village|taluka|district|"
    r"floor|building|complex|apartment|society|park|nagar|pune|mumbai|"
    r"maharashtra|madhya\s+pradesh|uttar\s+pradesh|india|address|office)\b"
)

# These anchors make address detection much less aggressive than "any six digits".
ADDRESS_ANCHOR_RE = re.compile(
    r"(?is)\b(?:registered\s+office|corporate\s+office|office\s+located\s+at|"
    r"located\s+at|address\s*:|residing\s+at|plant\s+at)\s*:?\s*"
    r"(.{0,450}?\b\d{3}\s?\d{3}\b)"
)

# Generic legal-name recognizer. A curated list below handles short/irregular
# company names such as "Nuvama".
COMPANY_RE = re.compile(
    r"(?i)\b(?:[A-Z0-9&.,'’()/-]+\s+){0,9}"
    r"(?:Limited|Private Limited|LLP)\b"
)

KNOWN_COMPANIES = [
    "KSH International Limited",
    "KSH International Private Limited",
    "Bhandary Metal Extrusion Private Limited",
    "Nuvama Wealth Management Limited",
    "ICICI Securities Limited",
    "MUFG Intime India Private Limited",
    "Link Intime India Private Limited",
    "Kirtane & Pandit, LLP",
    "CARE Analytics and Advisory Private Limited",
    "CARE Ratings Limited",
    "Citibank N.A.",
    "Export-Import Bank of India",
    "IndusInd Bank Limited",
    "ICICI Bank Limited",
    "HDFC Bank Limited",
    "State Bank of India",
    "The Federal Bank Limited",
    "Bajaj Finance Limited",
    "Waterloo Industrial Park VI Private Limited",
    "Waterloo Motors Private Limited",
    "KSH Project Management Services Private Limited",
    "KSH Infra Park 5 Private Limited",
    "KSH Infra Park VI Private Limited",
    "KSH Distriparks Private Limited",
    "KSH Integrated Logistics Private Limited",
    "Kushal Motors and Electricals Private Limited",
    "Waterloo Industrial Park I Private Limited",
    "Waterloo Industrial Park II Private Limited",
    "Waterloo Industrial Park III Private Limited",
    "Waterloo Industrial Park IV Private Limited",
    "Waterloo Industrial Park V Private Limited",
    "Waterloo Industrial Park VIII Private Limited",
    "Waterloo Industrial Park IX Private Limited",
    "Waterloo Industrial Park IX B Private Limited",
    "Waterloo Industrial Park IX A Private Limited",
    "KSH Infra Park IV Private Limited",
    "Nidec Industrial Automation India Private Limited",
    "Elantas Beck India Limited",
    "Hindalco Industries Limited",
    "Savli Copper Products Private Limited",
    "Vedanta Limited",
    "Precision Wires India Limited",
    "National Securities Depository Limited",
    "BSE Limited",
    "National Stock Exchange of India Limited",
    # Short/abbreviated company and institution names that occur without a
    # legal suffix in the prospectus.
    "Nuvama",
    "ICICI Securities",
    "ICICI",
    "MUFG",
    "KSH International",
    "KSH",
    "HDFC",
    "Bajaj Finance",
    "Citibank",
    "CARE Analytics",
    "CARE Ratings",
    "BSE",
    "NSE",
    "NSDL",
    "SBI",
    "I-Sec",
    "Trilegal",
    "Kanj and Co LLP",
]

# Contextually identified people in the supplied prospectus. This is an
# extensible seed list: adding a new person is a one-line change.
KNOWN_NAMES = [
    "Kushal Subbayya Hegde",
    "Pushpa Kushal Hegde",
    "Rajesh Kushal Hegde",
    "Rohit Kushal Hegde",
    "Rakhi Girija Shetty",
    "Sarthak Malvadkar",
    "Sandesh Bhagwat",
    "Amod Joshi",
    "Lalit Muljibhai Sarvaiya",
    "Dinesh Hirachand Munot",
    "Ajay Shriram Patil",
    "Ram Kumar Tiwari",
    "Indu Jacob",
    "Lokesh Shah",
    "Soumavo Sarkar",
    "Kishan Rastogi",
    "Abhijit Diwan",
    "Shanti Gopalkrishnan",
    "Prakash Boricha",
    "Sheetal Parab",
    "Hitesh Ramani",
    "Chitra Raste",
    "Sharmila Joshi",
    "Cherag Gyara",
    "Manisha Shukla",
    "Tushar Wakhele",
    "Tushar Gavankar",
    "Anand Soni",
    "Varun Badai",
    "Eric Bacha",
    "Ashish Mathew Pulloor",
    "Sachin Gawade",
    "Pravin Teli",
    "Siddharth Jadhav",
    "Parag Pansare",
    "Vishal Singh",
    "Sugriv Singh",
    "Meraj Khan",
    "Suddhan Khan",
]

# False-positive guardrails for generic company matching.
COMPANY_BAD = {
    "the company",
    "our company",
    "company",
    "private limited",
    "limited",
    "llp",
}


# ----------------------------
# Fake-value generators
# ----------------------------

FAKE_NAMES = [
    "Alex Morgan", "Jordan Carter", "Taylor Brooks", "Casey Bennett",
    "Morgan Reed", "Jamie Parker", "Riley Cooper", "Avery Collins",
    "Cameron Hayes", "Drew Foster", "Quinn Bailey", "Sam Wilson",
]

FAKE_COMPANIES = [
    "Northstar Industries Limited",
    "Bluewave Holdings Private Limited",
    "Summit Engineering Limited",
    "Evergreen Logistics Private Limited",
    "Silverline Financial Services Limited",
    "Pioneer Manufacturing Private Limited",
    "Vertex Business Solutions Limited",
    "Maplecrest Technologies Private Limited",
]

FAKE_ADDRESSES = [
    "123 Example Street, Pune, Maharashtra 411001, India",
    "45 Sample Avenue, Mumbai, Maharashtra 400001, India",
    "78 Demo Road, Bengaluru, Karnataka 560001, India",
    "9 Test Park, New Delhi, Delhi 110001, India",
]

FAKE_PHONES = [
    "+91 90000 00001", "+91 90000 00002", "+91 90000 00003",
    "+91 90000 00004", "+91 90000 00005", "+91 90000 00006",
]

FAKE_EMAILS = [
    "alex.morgan@example.com", "jordan.carter@example.com",
    "taylor.brooks@example.com", "casey.bennett@example.com",
    "morgan.reed@example.com", "jamie.parker@example.com",
]

FAKE_IPS = ["203.0.113.10", "203.0.113.11", "203.0.113.12"]
FAKE_SSNS = ["000-00-0001", "000-00-0002", "000-00-0003"]
FAKE_CARDS = ["4111 1111 1111 1111", "5555 5555 5555 4444"]
FAKE_DOBS = ["01/01/1990", "02/02/1991", "03/03/1992"]
FAKE_PANS = ["AAAAA1234A", "BBBBB2345B", "CCCCC3456C"]
FAKE_AADHAAR = ["9000 1111 2222", "9000 3333 4444", "9000 5555 6666"]


def clean_key(value: str) -> str:
    return re.sub(r"\s+", " ", value.strip()).casefold()


class FakeFactory:
    def __init__(self) -> None:
        self.maps: dict[str, dict[str, str]] = defaultdict(dict)
        self.counters = Counter()

    def fake(self, kind: str, original: str) -> str:
        key = clean_key(original)
        if key in self.maps[kind]:
            return self.maps[kind][key]

        idx = self.counters[kind]
        self.counters[kind] += 1
        pools = {
            "name": FAKE_NAMES,
            "company": FAKE_COMPANIES,
            "address": FAKE_ADDRESSES,
            "phone": FAKE_PHONES,
            "email": FAKE_EMAILS,
            "ip": FAKE_IPS,
            "ssn": FAKE_SSNS,
            "credit_card": FAKE_CARDS,
            "dob": FAKE_DOBS,
            "pan": FAKE_PANS,
            "aadhaar": FAKE_AADHAAR,
        }
        value = pools[kind][idx % len(pools[kind])]
        self.maps[kind][key] = value
        return value


# ----------------------------
# Helpers
# ----------------------------

def luhn_valid(value: str) -> bool:
    digits = [int(c) for c in re.sub(r"\D", "", value)]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    parity = len(digits) % 2
    for i, digit in enumerate(digits):
        if i % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def normalize_for_lookup(value: str) -> str:
    value = value.replace("\u00ad", "")
    value = value.replace(" ", "")
    value = re.sub(r"[\t\r\n]+", " ", value)
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def replace_spans(text: str, spans: list[tuple[int, int, str]]) -> tuple[str, int]:
    """Apply non-overlapping spans from right to left."""
    if not spans:
        return text, 0
    spans = sorted(spans, key=lambda x: (x[0], -(x[1] - x[0])))
    selected: list[tuple[int, int, str]] = []
    end = -1
    for start, stop, replacement in spans:
        if start >= end:
            selected.append((start, stop, replacement))
            end = stop

    result = text
    for start, stop, replacement in reversed(selected):
        result = result[:start] + replacement + result[stop:]
    return result, len(selected)


def find_all(text: str, regex: re.Pattern, repl: Callable[[str], str]) -> list[tuple[int, int, str]]:
    return [(m.start(), m.end(), repl(m.group(0))) for m in regex.finditer(text)]


def is_address_only(text: str) -> bool:
    if not PIN_RE.search(text) or not ADDRESS_HINT_RE.search(text):
        return False
    # If it contains a full sentence, it is safer to use an address anchor.
    return len(text) <= 260 and text.count(".") <= 2


def detect_addresses(text: str, fake: FakeFactory) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []

    # Explicit anchors: "Registered Office: ... 411001, India"
    for m in ADDRESS_ANCHOR_RE.finditer(text):
        start = m.start(1)
        stop = m.end(1)
        value = m.group(1)
        spans.append((start, stop, fake.fake("address", value)))

    # Address-only cells/paragraphs, common in board/contact tables. If a
    # paragraph also contains a person's name or role, do not erase the whole
    # paragraph; instead redact only the address portion ending at the PIN.
    if not spans and is_address_only(text):
        has_person = any(
            re.search(r"(?<![A-Za-z])" + re.escape(name) + r"(?![A-Za-z])", text, re.I)
            for name in KNOWN_NAMES
        )
        if has_person:
            pin = next(PIN_RE.finditer(text), None)
            if pin:
                starts = []
                for name in KNOWN_NAMES:
                    m_name = re.search(
                        r"(?<![A-Za-z])" + re.escape(name) + r"(?![A-Za-z])", text, re.I
                    )
                    if m_name and m_name.end() < pin.start():
                        starts.append(m_name.end())
                if starts:
                    start = max(starts)
                    role = re.search(
                        r"(?i)\b(?:Managing Director|Joint Managing Director|"
                        r"Independent Director|Whole-time Director|Executive Director)\b",
                        text[start:pin.start()],
                    )
                    if role:
                        start += role.end()
                    spans.append((start, pin.end(), fake.fake("address", text[start:pin.end()])))
        else:
            spans.append((0, len(text), fake.fake("address", text)))

    return spans


def detect_contextual_names(text: str, fake: FakeFactory) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []

    # First use the curated names. Matching is case-insensitive and exact.
    for name in sorted(KNOWN_NAMES, key=len, reverse=True):
        pat = re.compile(r"(?<![A-Za-z])" + re.escape(name) + r"(?![A-Za-z])", re.I)
        for m in pat.finditer(text):
            spans.append((m.start(), m.end(), fake.fake("name", m.group(0))))

    # Contact-person names that were not in the seed list.
    contact = re.compile(
        r"(?i)\bcontact\s+person\s*:\s*"
        r"([A-Z][A-Za-z'’-]+(?:\s+[A-Z][A-Za-z'’-]+){1,3})"
        r"(?=\s*(?:/|,|\bWebsite\b|\bE-?mail\b|\bTelephone\b|\bTel\b|\bSEBI\b|$))"
    )
    for m in contact.finditer(text):
        value = m.group(1)
        if clean_key(value) not in {clean_key(n) for n in KNOWN_NAMES}:
            spans.append((m.start(1), m.end(1), fake.fake("name", value)))

    return spans


def detect_companies(text: str, fake: FakeFactory) -> list[tuple[int, int, str]]:
    spans: list[tuple[int, int, str]] = []

    # Known names first.
    for company in sorted(KNOWN_COMPANIES, key=len, reverse=True):
        pat = re.compile(r"(?<![A-Za-z])" + re.escape(company) + r"(?![A-Za-z])", re.I)
        for m in pat.finditer(text):
            spans.append((m.start(), m.end(), fake.fake("company", m.group(0))))

    # Generic suffix rule for additional legal entities.
    for m in COMPANY_RE.finditer(text):
        candidate = normalize_for_lookup(m.group(0))
        if clean_key(candidate) in COMPANY_BAD:
            continue
        # Avoid matching a fragment that starts with a common label.
        if candidate.casefold().startswith(("the company ", "our company ")):
            continue
        spans.append((m.start(), m.end(), fake.fake("company", candidate)))

    return spans


def redact_text(text: str, fake: FakeFactory, stats: Counter) -> str:
    """Redact one paragraph/cell text while preserving all non-PII text."""
    original = text
        # Protect URLs from company/name replacement.
    # A company name may legitimately appear inside a website address.
    protected_urls = []

    def protect_url(match):
        token = f"__URL_PROTECTED_{len(protected_urls)}__"
        protected_urls.append((token, match.group(0)))
        return token

    text = URL_RE.sub(protect_url, text)

    # Structured identifiers first. This also prevents later name/company
    # matching from touching email domains.
    structured = [
        ("email", EMAIL_RE),
        ("ip", IP_RE),
        ("ssn", SSN_RE),
        ("pan", PAN_RE),
    ]
    for kind, regex in structured:
        spans = find_all(text, regex, lambda x, k=kind: fake.fake(k, x))
        text, n = replace_spans(text, spans)
        stats[kind] += n

    # Aadhaar: require a nearby Aadhaar/UID label to avoid redacting arbitrary
    # 12-digit financial/registration numbers.
    aadhaar_spans = []
    for m in AADHAAR_RE.finditer(text):
        aadhaar_spans.append((m.start(1), m.end(1), fake.fake("aadhaar", m.group(1))))
    text, n = replace_spans(text, aadhaar_spans)
    stats["aadhaar"] += n

    # Credit cards: only redact if Luhn-valid, which avoids treating ordinary
    # prospectus numbers, page numbers, or registration numbers as cards.
    cc_spans = []
    for m in CC_RE.finditer(text):
        if luhn_valid(m.group(0)):
            cc_spans.append((m.start(), m.end(), fake.fake("credit_card", m.group(0))))
    text, n = replace_spans(text, cc_spans)
    stats["credit_card"] += n

    # DOBs are only redacted when explicitly labelled as DOB/date of birth.
    dob_spans = []
    for m in DOB_RE.finditer(text):
        # Replace only the date, keeping "DOB:" or "Date of Birth:".
        dob_spans.append((m.start(1), m.end(1), fake.fake("dob", m.group(1))))
    text, n = replace_spans(text, dob_spans)
    stats["dob"] += n

    # Phones: prefer explicit Indian +91 forms. Local formats are considered
    # only in a paragraph/cell containing a telephone label. Local matches that
    # fall inside a +91 match are ignored to prevent double replacement.
    phone_spans = find_all(text, INDIA_PHONE_RE, lambda x: fake.fake("phone", x))
    if re.search(r"(?i)\b(?:telephone|tel)\b", text):
        india_ranges = [(a, b) for a, b, _ in phone_spans]
        for regex in (LOCAL_PHONE_RE, MOBILE_PHONE_RE):
            for m in regex.finditer(text):
                if any(a <= m.start() and m.end() <= b for a, b in india_ranges):
                    continue
                phone_spans.append((m.start(), m.end(), fake.fake("phone", m.group(0))))
    text, n = replace_spans(text, phone_spans)
    stats["phone"] += n

    # Addresses before person/company matching.
    spans = detect_addresses(text, fake)
    text, n = replace_spans(text, spans)
    stats["address"] += n

    # Companies before people.
    spans = detect_companies(text, fake)
    text, n = replace_spans(text, spans)
    stats["company"] += n

    # Person names last.
    spans = detect_contextual_names(text, fake)
    text, n = replace_spans(text, spans)
    stats["name"] += n

    # Restore URLs exactly as they appeared in the source.
    for token, original_url in protected_urls:
        text = text.replace(token, original_url)

    return text


def set_paragraph_text(paragraph, new_text: str) -> None:
    """Replace paragraph content while keeping the paragraph itself/styles."""
    runs = paragraph.runs
    if not runs:
        paragraph.text = new_text
        return
    runs[0].text = new_text
    for run in runs[1:]:
        run.text = ""


def iter_paragraphs(doc: Document):
    seen_cells = set()

    for p in doc.paragraphs:
        yield p

    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                cell_node = cell._tc
                if cell_node in seen_cells:
                    continue
                seen_cells.add(cell_node)
                for p in cell.paragraphs:
                    yield p

    for section in doc.sections:
        for p in section.header.paragraphs:
            yield p
        for p in section.footer.paragraphs:
            yield p


def _font(size: int, bold: bool = True):
    paths = [
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"
        if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/liberation2/LiberationSans-Bold.ttf"
        if bold else "/usr/share/fonts/truetype/liberation2/LiberationSans-Regular.ttf",
    ]
    for path in paths:
        if Path(path).exists():
            return ImageFont.truetype(path, size)
    return ImageFont.load_default()


def _cover(draw: ImageDraw.ImageDraw, box, label: str, size: int = 18):
    draw.rectangle(box, fill=(245, 245, 245), outline=(70, 70, 70), width=2)
    font = _font(size)
    x1, y1, x2, y2 = box
    lines = label.split("\\n")
    heights = []
    widths = []
    for line in lines:
        bb = draw.textbbox((0, 0), line, font=font)
        widths.append(bb[2] - bb[0])
        heights.append(bb[3] - bb[1])
    total_h = sum(heights) + max(0, len(lines) - 1) * 6
    y = (y1 + y2 - total_h) / 2
    for line, w, h in zip(lines, widths, heights):
        draw.text(((x1 + x2 - w) / 2, y), line, fill=(20, 20, 20), font=font)
        y += h + 6


def redact_identity_image(image: Image.Image, media_name: str) -> Image.Image:
    """
    Redact the two ID-card images found in this specific source document.
    Coordinates are deliberately broad enough to remove the original pixels,
    including photo, QR, ID number, DOB, address, signature and contact data.
    """
    draw = ImageDraw.Draw(image)
    if media_name.endswith("image4.png"):
        _cover(draw, (20, 120, 190, 295), "FAKE PHOTO", 16)
        _cover(draw, (220, 195, 555, 300), "FAKE PAN: AAAAA1234A", 13)
        _cover(draw, (20, 265, 220, 335), "ALEX MORGAN", 16)
        _cover(draw, (20, 325, 230, 390), "SAM MORGAN", 16)
        _cover(draw, (15, 435, 255, 505), "DOB: 01/01/1990", 16)
        _cover(draw, (475, 100, 765, 400), "REDACTED QR", 24)
        _cover(draw, (625, 370, 760, 435), "DATE REDACTED", 14)
        _cover(draw, (340, 355, 630, 460), "ALEX MORGAN", 18)
        _cover(
            draw,
            (5, 500, 540, 825),
            "123 Example Street\\nPune - 411001, India\\n\\nTel: +91 90000 00001\\nEmail: alex.morgan@example.com",
            18,
        )
        _cover(draw, (0, 815, 768, 962), "REDACTED CONTACT DETAILS", 22)
    else:
        _cover(draw, (135, 100, 305, 290), "FAKE PHOTO", 17)
        _cover(draw, (295, 100, 545, 175), "ALEX MORGAN", 22)
        _cover(draw, (295, 165, 565, 220), "Father: SAM MORGAN", 17)
        _cover(draw, (295, 210, 545, 265), "DOB: 01/01/1990", 18)
        _cover(draw, (275, 280, 765, 365), "9000 1111 2222", 28)
        _cover(draw, (555, 150, 715, 315), "REDACTED QR", 16)
        _cover(draw, (150, 515, 745, 655), "123 Example Street, Pune,\\nMaharashtra 411001, India", 21)
        _cover(draw, (240, 685, 660, 775), "9000 1111 2222", 28)
        _cover(draw, (95, 755, 310, 820), "1800 000 0000", 18)
    return image


def redact_docx(input_path: Path, output_path: Path, report_path: Path | None = None):
    doc = Document(input_path)
    fake = FakeFactory()
    stats = Counter()
    paragraphs_changed = 0

    for paragraph in iter_paragraphs(doc):
        old = paragraph.text
        if not old:
            continue
        new = redact_text(old, fake, stats)
        if new != old:
            set_paragraph_text(paragraph, new)
            paragraphs_changed += 1

    # Save a first pass.
    tmp_path = output_path.with_suffix(".tmp.docx")
    doc.save(tmp_path)

    # Replace the two personal-ID images present in this supplied prospectus.
    # Other embedded media are logos/branding images.
    with zipfile.ZipFile(tmp_path, "r") as zin:
        with zipfile.ZipFile(output_path, "w", zipfile.ZIP_DEFLATED) as zout:
            for item in zin.infolist():
                data = zin.read(item.filename)
                if item.filename in {"word/media/image4.png", "word/media/image5.png"}:
                    image = Image.open(io.BytesIO(data)).convert("RGB")
                    image = redact_identity_image(image, item.filename)
                    buf = io.BytesIO()
                    image.save(buf, format="PNG")
                    data = buf.getvalue()
                    stats["image_redaction"] += 1
                zout.writestr(item, data)
    tmp_path.unlink(missing_ok=True)

    report = {
        "input": str(input_path),
        "output": str(output_path),
        "paragraphs_changed": paragraphs_changed,
        "replacement_counts": dict(stats),
        "unique_replacements": {
            kind: len(mapping) for kind, mapping in fake.maps.items()
        },
        "note": (
            "SSN, credit-card, and IPv4 recognizers are included even when "
            "those types are absent from the supplied prospectus text. "
            "The prospectus contains additional PAN/Aadhaar PII in embedded "
            "images, so those are also redacted."
        ),
    }
    if report_path:
        report_path.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main():
    parser = argparse.ArgumentParser(description="Redact PII from a DOCX.")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    report = redact_docx(args.input, args.output, args.report)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
