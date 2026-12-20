# D22 The first release is 1.2.0; the classifier stays Beta.

Date: 2026-12-20

## Context
Lukas, 2026-12-20: "trigger the first release with a version above 1.0. maybe 1.2.0?" Nothing had been published before; `pyproject.toml` said 0.1.0.

## Decision
- Release the first version as 1.2.0, as Lukas suggested. There is no 1.0 or 1.1 on PyPI; the changelog starts at 1.2.0.
- Keep `Development Status :: 4 - Beta`: the package has full test coverage but has not yet run against a live Cloudflare Access application.

## Alternatives
- 1.0.0, the usual first stable number: Lukas asked for a version above 1.0 and named 1.2.0.
- `5 - Production/Stable` to match the 1.x number: deferred until a real deployment confirms the Access integration.

## Revisit
Move the classifier to Production/Stable after the first deployment behind a real Access application works.
