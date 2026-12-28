# Data generation (all synthetic)
| Department | Record | Fields | Generator |
|---|---|---|---|
| REV-PUNE | 7/12 extract | owner, village, survey_no, area_are | `fake_712` |
| EDU-MH | Degree | student, university (fictional), degree, year, cgpa_x100 | `fake_degree` |
| RTI-PMC | RTI reply | applicant, office, filed_on, status | `fake_rti` |

- Fixed random seed (default 7) → the same dataset every run.
- Names come from small lists of common first/last names combined at random; villages and
  universities are invented. Every record has `"synthetic": true`.
- Attacks are injected only through the Attack lab / tests (`saksi/system.py`, `attack_*`).
- Limitation: real 7/12 extracts have more fields (mutation entries, crops, encumbrances);
  the adapter maps only these core fields in v0.1.
