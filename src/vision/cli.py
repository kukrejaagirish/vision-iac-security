"""CLI for V.I.S.I.O.N. Cloud & IaC Security Scanner."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict

from .engine import (
    audit_terraform,
    audit_k8s,
    audit_dockerfile,
    audit_directory,
)
from .mcp_server import serve_stdio


def _print_report(report: Dict[str, Any], as_json: bool = False) -> None:
    if as_json:
        print(json.dumps(report, indent=2))
        return

    print("=================================================================")
    print("  V.I.S.I.O.N. v1.0.0 - Cloud & IaC Security Auditor")
    print("=================================================================")
    print(f"Target       : {report['target']}")
    print(f"Scanner      : {report['scanner'].upper()}")
    print(f"Risk Score   : {report['risk_score']}/100 (Grade {report['grade']}) [{report['status']}]")
    counts = report["severity_counts"]
    print(
        f"Findings     : {report['total_findings']} "
        f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
        f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
    )
    print("-----------------------------------------------------------------")

    findings = report.get("findings", [])
    if not findings and "reports" in report:
        for sub in report["reports"]:
            findings.extend(sub.get("findings", []))

    if not findings:
        print("[PASS] No IaC security misconfigurations detected.")
        return

    for f in findings:
        print(f"[{f['severity']}] {f['rule_id']} - {f['title']}")
        print(f"  Resource    : {f['resource']} (line {f['line']})")
        print(f"  Evidence    : {f['evidence']}")
        print(f"  Standard    : {f['standard']}")
        print(f"  Remediation : {f['remediation']}")
        print()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vision", description="V.I.S.I.O.N. Cloud & IaC Security Scanner")
    sub = parser.add_subparsers(dest="command", required=True)

    p_tf = sub.add_parser("terraform", help="Audit a Terraform (.tf/.tfvars) file")
    p_tf.add_argument("file", help="Path to Terraform file")
    p_tf.add_argument("--json", action="store_true", help="Output JSON")

    p_k8s = sub.add_parser("k8s", help="Audit a Kubernetes YAML manifest")
    p_k8s.add_argument("file", help="Path to Kubernetes YAML file")
    p_k8s.add_argument("--json", action="store_true", help="Output JSON")

    p_doc = sub.add_parser("docker", help="Audit a Dockerfile")
    p_doc.add_argument("file", help="Path to Dockerfile")
    p_doc.add_argument("--json", action="store_true", help="Output JSON")

    p_dir = sub.add_parser("scan", help="Recursively scan an IaC directory")
    p_dir.add_argument("directory", help="Path to directory")
    p_dir.add_argument("--json", action="store_true", help="Output JSON")

    sub.add_parser("mcp", help="Start JSON-RPC 2.0 stdio MCP server")

    args = parser.parse_args(argv)

    if args.command == "mcp":
        serve_stdio()
        return 0

    if args.command == "scan":
        rep = audit_directory(args.directory)
        _print_report(rep, args.json)
        return 0 if rep["status"] == "PASS" else 1

    with open(args.file, "r", encoding="utf-8") as fh:
        content = fh.read()

    if args.command == "terraform":
        rep = audit_terraform(content, args.file)
    elif args.command == "k8s":
        rep = audit_k8s(content, args.file)
    elif args.command == "docker":
        rep = audit_dockerfile(content, args.file)
    else:
        return 2

    _print_report(rep, args.json)
    return 0 if rep["status"] == "PASS" else 1
