# Legacy PACA++ policy engine

This directory is a separately packaged experimental legacy policy parser, compiler, evaluator, and policy registry. Its distribution name is `paca-legacy-policy-engine`; it is not the `paca-plus-plus` distribution or implementation from the separate `PACA-Plus-Plus-New` repository.

It is **not** the production FastAPI authorization gateway in `../production_service/`, and its APIs, policy semantics, persistence, identity handling, and security properties must not be treated as interchangeable with that gateway. The historical archive under `../archive/` is a separate snapshot and is not executable source.

## Install and test

From this directory:

```bash
python -m pip install -e ".[dev]"
python -m pytest tests -q
```

The committed `requirements.lock` is a CI lock for CPython 3.12 on Linux x86_64 and pins the provenance-verified Google RE2 wheel for that runner. It is not a cross-platform developer lock; local development should install from `pyproject.toml` as shown above.

Policy files read through either `paca.parser.parse_policy_file` or `paca.compiler.parse_policy_file` are limited to 1 MiB. The experimental `matches` operator uses Google's RE2 engine (`google-re2`) with linear-time matching, an approximate 256 KiB RE2 memory cap per compiled pattern (capture storage is disabled), a 256-character pattern limit, and an 8,192-character input limit. RE2 intentionally rejects backreferences and look-around constructs that require backtracking. Non-string operands, invalid/unsupported patterns and oversized values raise evaluation errors; these errors must not be interpreted as permit decisions. These bounds mitigate regex denial-of-service risk but do not make this experimental evaluator a production authorization engine or a complete policy-language resource budget.
