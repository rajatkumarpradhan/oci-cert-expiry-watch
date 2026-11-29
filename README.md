# oci-cert-expiry-watch

**Category: custom portfolio tool.** This is the portfolio half of the daily
pair - a standalone offline tool, not wired to built-in OCI services.

## Problem it solves

An expired certificate on a load balancer or API gateway takes the site down
in the most visible way possible, and it is always discovered too late when
nobody watches expiry dates. This tool audits a certificate inventory export
and fails the gate when any attached cert is expired or close to expiry
without automatic renewal.

## What it checks

- **CEW001 (CRITICAL)** - expired cert still attached to a listener/LB.
- **CEW002 (HIGH)** - expires within 14 days, no automatic renewal.
- **CEW003 (MEDIUM)** - expires within 30 days; renewal should be planned.
- **CEW004 (MEDIUM)** - certs expiring soon but no expiry alarm wired, so
  nobody gets paged.
- **CEW005 (LOW)** - cert attached to nothing; inventory noise.

A cert with `renews_automatically: true` is skipped (managed renewal).
Thresholds: HIGH at <= 14 days, MEDIUM at <= 30 days. Expiry today
(days == 0) is treated as expiring-now (HIGH), not expired.

## Honest limits

- Input is a **simulated inventory JSON**. Nothing calls a live OCI tenancy.
- `today` is an explicit field in the export so runs are reproducible; a real
  pipeline would stamp it at fetch time.
- It reads only the fields shown in the examples; it does not parse real PEM
  files or chain-of-trust.

## Layout

```
cert_watch/  model.py (loading/validation) rules.py (CEW001-005) cli.py
examples/    certs_messy.json (gate fails) / certs_clean.json (passes)
tests/       24 unit tests (model, rules, cli)
```

## Run

```
python -m cert_watch run-all examples/certs_messy.json
# 5 findings, exit 2
python -m cert_watch run-all examples/certs_clean.json
# clean, exit 0
```

Exit codes: 0 = clean; 2 = CRITICAL/HIGH finding; 3 = usage/input error.

## Test

```
python -m unittest discover -s tests
# Ran 24 tests - OK
```

CI runs the same commands on Python 3.10-3.12 and replays both demo gates.
