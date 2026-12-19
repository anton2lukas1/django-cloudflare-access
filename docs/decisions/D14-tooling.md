# D14 hatchling + uv with dependency groups and a committed uv.lock; CI matrix installs a pinned Django per row.

Date: 2026-12-19

## Decision
src layout, hatchling build backend, `uv sync --locked` for lint (ruff, mypy strict with django-stubs). Test rows install `django~=X.Y.0` into a fresh venv instead of the lockfile, so each row really runs that Django. Rows: Python 3.12, 3.13, 3.14 on Django 6.1, plus one row with PyJWT 2.8.0 (the minimum) on 3.12 (see D15).
