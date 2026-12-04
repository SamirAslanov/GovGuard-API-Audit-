#!/usr/bin/env python3
"""
GovGuard Static OpenAPI Linter (Offline CI/CD Compliance Script)
Checks local OpenAPI 3.x JSON specifications against OWASP API Security schema rules.
Performs strictly local, read-only file analysis with zero network requests.
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Dict, List

PII_FIELDS = {
    "fin",
    "pin",
    "passport",
    "phone",
    "email",
    "salary",
    "ssn",
    "birth_date",
}

HTTP_METHODS = {"get", "post", "put", "delete", "patch"}


def lint_openapi_spec(spec: Dict[str, Any], source_name: str) -> Dict[str, Any]:
    findings: List[Dict[str, str]] = []

    # 1. Server transport check (HTTPS only)
    for srv in spec.get("servers", []) or []:
        url = str(srv.get("url", ""))
        if url.startswith("http://"):
            findings.append(
                {
                    "severity": "critical",
                    "owasp": "API8: Security Misconfiguration",
                    "location": f"servers ({url})",
                    "title": "Plain HTTP server URL in specification",
                    "remediation": "Use https:// with TLS 1.3 / mTLS.",
                }
            )

    # 2. Global securitySchemes check
    components = spec.get("components", {}) or {}
    security_schemes = components.get("securitySchemes", {}) or {}
    has_global_schemes = len(security_schemes) > 0
    global_security = spec.get("security", []) or []

    paths = spec.get("paths", {}) or {}
    endpoint_count = 0

    for path_key, methods in paths.items():
        if not isinstance(methods, dict):
            continue
        for method, op in methods.items():
            if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                continue
            endpoint_count += 1
            op_id = f"{method.upper()} {path_key}"

            # 3. Authentication check
            op_security = op.get("security", []) or []
            if not has_global_schemes or (not op_security and not global_security):
                findings.append(
                    {
                        "severity": "critical",
                        "owasp": "API2: Broken Authentication",
                        "location": op_id,
                        "title": f"Missing authentication requirement on {op_id}",
                        "remediation": "Attach OAuth2 / mygov ID securitySchemes to this operation.",
                    }
                )

            # 4. Rate-limiting (429) contract check
            responses = op.get("responses", {}) or {}
            if "429" not in responses:
                findings.append(
                    {
                        "severity": "warning",
                        "owasp": "API4: Unrestricted Resource Consumption",
                        "location": op_id,
                        "title": f"Missing 429 rate-limit response on {op_id}",
                        "remediation": "Define 429 Too Many Requests response and gateway throttling.",
                    }
                )

            # 5. Unmasked PII in 200 response schema
            resp_200 = responses.get("200", {}) or {}
            schema = resp_200.get("schema", {}) or {}
            if not schema and isinstance(resp_200.get("content"), dict):
                app_json = resp_200["content"].get("application/json", {}) or {}
                schema = app_json.get("schema", {}) or {}

            props = schema.get("properties", {}) or {}
            exposed_pii = [p for p in props.keys() if p.lower() in PII_FIELDS]
            if exposed_pii:
                findings.append(
                    {
                        "severity": "critical",
                        "owasp": "API3: Excessive Data Exposure (PII)",
                        "location": op_id,
                        "title": f"Unmasked PII fields in schema: {', '.join(exposed_pii)}",
                        "remediation": "Mask/tokenize PII fields or return minimal verified claims.",
                    }
                )

            # 6. Unbounded array response check
            if schema.get("type") == "array" and "maxItems" not in schema:
                findings.append(
                    {
                        "severity": "warning",
                        "owasp": "API4: Unrestricted Resource Consumption",
                        "location": op_id,
                        "title": f"Unbounded array response without maxItems on {op_id}",
                        "remediation": "Add pagination parameters and maxItems limit.",
                    }
                )

    crit = sum(1 for f in findings if f["severity"] == "critical")
    warn = sum(1 for f in findings if f["severity"] == "warning")
    score = max(15, min(100, round(100 - (crit * 11 + warn * 4))))

    return {
        "source": source_name,
        "title": (spec.get("info") or {}).get("title", source_name),
        "endpoints_checked": endpoint_count,
        "maturity_score": score,
        "critical_count": crit,
        "warning_count": warn,
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Static offline OpenAPI 3.x OWASP compliance linter for GovGuard API Audit."
    )
    parser.add_argument("spec_file", help="Path to local OpenAPI JSON specification file")
    parser.add_argument("-o", "--output", help="Optional path to save JSON audit report")
    args = parser.parse_args()

    spec_path = Path(args.spec_file)
    if not spec_path.is_file():
        print(f"Error: file not found: {spec_path}", file=sys.stderr)
        return 1

    try:
        spec_data = json.loads(spec_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        print(f"Error: invalid JSON in {spec_path}: {exc}", file=sys.stderr)
        return 1

    report = lint_openapi_spec(spec_data, spec_path.name)
    output_json = json.dumps(report, ensure_ascii=False, indent=2)

    if args.output:
        Path(args.output).write_text(output_json, encoding="utf-8")
        print(f"Report written to {args.output}")
    else:
        print(output_json)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())