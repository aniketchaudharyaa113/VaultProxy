# Good First Issues: Add a Country Locale Pack

Want to add support for your country's national ID or tax number? Open an issue with the **Add country locale detector pack** template (`.github/ISSUE_TEMPLATE/add-country-locale.yml`).

## Candidate Locale Packs
- **Japan (`jp`)**: My Number (12 digits, official mod-11 check digit per Act No. 27)
- **South Korea (`kr`)**: Resident Registration Number (13 digits, birth date + check rule)
- **France (`fr`)**: NIR / INSEE (15 digits, mod-97 control key)
- **Germany (`de`)**: Steuer-ID (11 digits, ISO 7064 mod 11,10)
- **Mexico (`mx`)**: CURP (18 chars, check digit) and RFC
- **South Africa (`za`)**: 13-digit SA ID number (birth date + Luhn)
- **Netherlands (`nl`)**: BSN (9 digits, 11-proof checksum)

## PR Checklist
1. Create `vaultproxy/detectors/packs/<cc>.py` exporting `<CC>_DETECTORS: tuple[DetectorSpec, ...]`.
2. Cite the official government/standards source URL in the module docstring.
3. Implement the checksum if one exists; otherwise require `context_words`.
4. Register `<cc>` in `BUILTIN_LOCALE_PACKS` in `vaultproxy/detectors/registry.py`.
5. Add positive + hard-negative synthetic samples in `tests/test_worldwide_detectors.py` and `bench/worldwide_eval.py`.
