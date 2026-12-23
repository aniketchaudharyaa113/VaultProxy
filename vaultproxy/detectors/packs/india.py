"""India (``in``) locale detector pack wrapping existing verified detectors.

Official references:
- Aadhaar: UIDAI 12-digit number with Verhoeff checksum (https://uidai.gov.in/)
- PAN: Income Tax Department 10-character alphanumeric structure
- GSTIN: GSTN 15-character state code + PAN + mod-36 check character
- EPIC: Election Commission of India Voter ID (3 letters + 7 digits)
- Passport: Ministry of External Affairs Indian passport layout
- IFSC: Reserve Bank of India 11-character branch code
- UPI: NPCI Unified Payments Interface VPA handles
"""

from __future__ import annotations

from vaultproxy.detectors.aadhaar import AADHAAR_REGEX, detect_aadhaar
from vaultproxy.detectors.base import DetectorSpec
from vaultproxy.detectors.epic import EPIC_REGEX, detect_epic
from vaultproxy.detectors.gstin import GSTIN_REGEX, detect_gstin, validate_gstin
from vaultproxy.detectors.ifsc import IFSC_REGEX, detect_ifsc
from vaultproxy.detectors.mobile import MOBILE_REGEX, detect_mobile
from vaultproxy.detectors.pan import PAN_COMPACT_REGEX, detect_pan
from vaultproxy.detectors.passport import PASSPORT_REGEX, detect_passport
from vaultproxy.detectors.upi import UPI_REGEX, detect_upi

INDIA_DETECTORS: tuple[DetectorSpec, ...] = (
    DetectorSpec(
        name="AADHAAR",
        locale="in",
        regex=AADHAAR_REGEX,
        detect_fn=detect_aadhaar,
        confidence=1.0,
    ),
    DetectorSpec(
        name="GSTIN",
        locale="in",
        regex=GSTIN_REGEX,
        validator=validate_gstin,
        detect_fn=detect_gstin,
        confidence=1.0,
    ),
    DetectorSpec(
        name="EPIC",
        locale="in",
        regex=EPIC_REGEX,
        detect_fn=detect_epic,
        confidence=1.0,
    ),
    DetectorSpec(
        name="PASSPORT",
        locale="in",
        regex=PASSPORT_REGEX,
        detect_fn=detect_passport,
        confidence=1.0,
    ),
    DetectorSpec(
        name="PAN",
        locale="in",
        regex=PAN_COMPACT_REGEX,
        detect_fn=detect_pan,
        confidence=1.0,
    ),
    DetectorSpec(
        name="MOBILE",
        locale="in",
        regex=MOBILE_REGEX,
        detect_fn=detect_mobile,
        confidence=1.0,
    ),
    DetectorSpec(
        name="UPI_ID",
        locale="in",
        regex=UPI_REGEX,
        detect_fn=detect_upi,
        confidence=1.0,
    ),
    DetectorSpec(
        name="IFSC",
        locale="in",
        regex=IFSC_REGEX,
        detect_fn=detect_ifsc,
        confidence=1.0,
    ),
)
