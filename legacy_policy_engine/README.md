# Legacy PACA++ policy engine

This directory is a separately packaged experimental legacy policy parser, compiler, evaluator, and policy registry. Its distribution name is `paca-legacy-policy-engine`; it is not the `paca-plus-plus` distribution or implementation from the separate `PACA-Plus-Plus-New` repository.

It is **not** the production FastAPI authorization gateway in `../production_service/`, and its APIs, policy semantics, persistence, identity handling, and security properties must not be treated as interchangeable with that gateway. The historical archive under `../archive/` is a separate snapshot and is not executable source.

## Install and test

From this directory:

```bash
python -m pip install -e ".[dev]"
python -m pytest tests -q
```

Policy files read through either `paca.parser.parse_policy_file` or `paca.compiler.parse_policy_file` are limited to 1 MiB. The experimental `matches` operator uses the `regex` package with a 50 ms execution timeout, a 256-character pattern limit, and an 8,192-character input limit. It rejects non-string operands and raises evaluation errors for invalid patterns, timeouts, and oversized values; these errors must not be interpreted as permit decisions. These bounds mitigate one regex denial-of-service path but do not make this experimental evaluator a production authorization engine or a complete policy-language resource budget.
