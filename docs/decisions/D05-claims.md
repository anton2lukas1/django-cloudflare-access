# D05 RS256 only; require exp/iat/iss/aud, check nbf when present, 30 s leeway, type must be app, email or common_name required.

Date: 2026-12-19

## Context
Cloudflare documents the token payload (aud list, email, exp, iat, nbf, iss, type, identity_nonce, sub, country; service tokens: common_name, empty sub).

## Decision
Reject any `alg` other than RS256 before a key lookup. `jwt.decode` with `algorithms=["RS256"]`, `audience` (any configured tag), `issuer` (team origin), `leeway=30`, `require=[exp, iat, iss, aud]`. `nbf` is verified when present but not required, so a payload change on Cloudflare's side cannot lock everyone out. Reject `type` other than `app` (an `org` token belongs to the team domain). Reject tokens with neither `email` nor `common_name`.

## Revisit
If Cloudflare documents `nbf` as always present, require it.
