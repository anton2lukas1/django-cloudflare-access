# D13 Release workflow publishes on v* tags with Trusted Publishing, inert until the repo variable PYPI_PUBLISHING is true.

Date: 2026-12-19

## Context
PyPI publishing, tags and releases need Lukas's yes; the workflow should exist but do nothing until he sets up PyPI.

## Decision
`release.yml` builds and checks tag == package version on every `v*` tag; the `publish` job runs only when `vars.PYPI_PUBLISHING == 'true'`, in the `pypi` environment with `id-token: write`.
