# D14 hatchling + uv with dependency groups and a committed uv.lock; CI matrix installs a pinned Django per row.

Date: 2026-12-19

## Decision
src layout, hatchling build backend, `uv sync --locked` for lint (ruff, mypy strict with django-stubs). Test rows install `django~=X.Y.0` into a fresh venv instead of the lockfile, so each row really runs that Django. One row runs the minimums (Python 3.10, Django 4.2, PyJWT 2.8). Django 4.2 rows get the newest DRF that still supports it via the resolver.
