# Data generation (all synthetic)
| Department | Record | Fields | Generator |
|---|---|---|---|
| REV-PUNE | 7/12 extract | owner, village, survey_no, area_are | `fake_712` |
| EDU-MH | Degree | student, university (fictional), degree, year, cgpa_x100 | `fake_degree` |
| RTI-PMC | RTI reply | applicant, office, filed_on, status | `fake_rti` |
| HLT-PMC | Health licence | holder, licence_type, ward, valid_till | `fake_licence` |
| PWD-PMC | Tender award | work, ward, awarded_to, amount_lakh | `fake_tender` |
| REV-STB | 7/12 in State B's own log | same as REV-PUNE | `fake_712` |

- Fixed random seed (default 7) → the same dataset every run.
- Names come from small lists of common first/last names combined at random; villages and
  universities are invented. Every record has `"synthetic": true`.
- Attacks are injected only through the Attack lab / tests (`saksi/system.py`, `attack_*`).
- Limitation: real 7/12 extracts have more fields (mutation entries, crops, encumbrances);
  the adapter maps only these core fields in v0.1.
- Every fourth 7/12 record has a Marathi name in Devanagari.
- Five RTI applications are logged at first start, dated relative to today, so one is always overdue.
- The 1 lakh benchmark uses Faker (`en_IN`, fixed seed) for names.
