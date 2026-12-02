# Week 6 – Practical 6A & 6B

- `Week6_Practical_Report_202410403.pdf` – this week's report, as submitted on Moodle (2 Dec 2026): CWE code-review table (16 weaknesses), OWASP Top 10:2025 mapping and the prioritised fix backlog.
- `evidence.py` – the local test script used as evidence. It drives the LibraryLab starter with Flask's test client, so there is no network traffic. Run it with `python evidence.py <path-to-LibraryLab>`. It resets `library.db` via `init_db.py` before testing.
- `evidence_output.txt` – the output of that run (E1–E14 in the report).

All tests were run only against my own local copy of LibraryLab.
