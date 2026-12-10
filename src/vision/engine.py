"""Core IaC security scanning engines for Terraform, Kubernetes, and Dockerfiles."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, asdict
from typing import List, Dict, Any

SEVERITY_WEIGHTS = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    title: str
    resource: str
    line: int
    evidence: str
    remediation: str
    standard: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def compute_score(findings: List[Finding]) -> Dict[str, Any]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 5) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    return {
        "risk_score": score,
        "grade": grade,
        "total_findings": len(findings),
        "severity_counts": counts,
        "status": "PASS" if len(findings) == 0 else "FAIL",
    }


def audit_terraform(content: str, filename: str = "main.tf") -> Dict[str, Any]:
    findings: List[Finding] = []
    lines = content.splitlines()

    current_resource = filename
    resource_re = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"')

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#") or stripped.startswith("//"):
            continue

        m = resource_re.match(line)
        if m:
            current_resource = f"{m.group(1)}.{m.group(2)}"

        # VISION-001: Public S3 / storage bucket
        if re.search(r'acl\s*=\s*"public-read(-write)?"', stripped):
            findings.append(Finding(
                rule_id="VISION-001",
                severity="CRITICAL",
                category="Cloud Storage Exposure",
                title="Public S3 Bucket ACL Enabled",
                resource=current_resource,
                line=idx,
                evidence=stripped,
                remediation='Set acl = "private" and enable aws_s3_bucket_public_access_block.',
                standard="CIS AWS 2.1.5 / CWE-284",
            ))
        if re.search(r'block_public_acls\s*=\s*false', stripped) or re.search(r'block_public_policy\s*=\s*false', stripped):
            findings.append(Finding(
                rule_id="VISION-001",
                severity="CRITICAL",
                category="Cloud Storage Exposure",
                title="S3 Public Access Block Disabled",
                resource=current_resource,
                line=idx,
                evidence=stripped,
                remediation="Set block_public_acls = true and block_public_policy = true.",
                standard="CIS AWS 2.1.5 / CWE-284",
            ))

        # VISION-002: Unrestricted 0.0.0.0/0 ingress
        if re.search(r'cidr_blocks\s*=\s*\[.*"0\.0\.0\.0/0".*\]', stripped) or re.search(r'ipv6_cidr_blocks\s*=\s*\[.*"::/0".*\]', stripped):
            findings.append(Finding(
                rule_id="VISION-002",
                severity="CRITICAL",
                category="Network Exposure",
                title="Unrestricted Ingress from 0.0.0.0/0",
                resource=current_resource,
                line=idx,
                evidence=stripped,
                remediation="Restrict ingress cidr_blocks to corporate VPN/bastion CIDRs instead of 0.0.0.0/0.",
                standard="CIS AWS 5.2 / CWE-284",
            ))

        # VISION-003: Over-permissive IAM wildcard
        if re.search(r'Action\s*[:=]\s*(\["\*"\]|"\*")', stripped) or re.search(r'actions\s*=\s*\[\s*"\*"\s*\]', stripped):
            findings.append(Finding(
                rule_id="VISION-003",
                severity="HIGH",
                category="IAM Least Privilege",
                title="Wildcard IAM Action (*) Granted",
                resource=current_resource,
                line=idx,
                evidence=stripped,
                remediation="Replace wildcard '*' actions with explicit least-privilege IAM permissions.",
                standard="CIS AWS 1.16 / CWE-250",
            ))

        # VISION-004: Unencrypted storage / database
        if re.search(r'(storage_)?encrypted\s*=\s*false', stripped):
            findings.append(Finding(
                rule_id="VISION-004",
                severity="HIGH",
                category="Data Protection",
                title="Encryption at Rest Disabled",
                resource=current_resource,
                line=idx,
                evidence=stripped,
                remediation="Set encrypted = true / storage_encrypted = true with a customer-managed KMS key.",
                standard="CIS AWS 2.2.1 / CWE-311",
            ))

        # VISION-005: Hardcoded cloud credentials or passwords
        if re.search(r'AKIA[0-9A-Z]{16}', stripped) or re.search(r'(aws_secret_access_key|db_password|admin_password|password)\s*=\s*"[^"$]{4,}"', stripped):
            findings.append(Finding(
                rule_id="VISION-005",
                severity="CRITICAL",
                category="Secrets Management",
                title="Hardcoded Cloud Secret or Password in IaC",
                resource=current_resource,
                line=idx,
                evidence=stripped[:60] + ("..." if len(stripped) > 60 else ""),
                remediation="Remove hardcoded credentials and inject via AWS Secrets Manager, Vault, or TF_VAR.",
                standard="OWASP IaC-02 / CWE-798",
            ))

    summary = compute_score(findings)
    return {
        "scanner": "terraform",
        "target": filename,
        **summary,
        "findings": [f.to_dict() for f in findings],
    }


def audit_k8s(content: str, filename: str = "deployment.yaml") -> Dict[str, Any]:
    findings: List[Finding] = []
    lines = content.splitlines()

    current_kind = "KubernetesManifest"
    current_name = filename

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue

        if stripped.startswith("kind:"):
            current_kind = stripped.split(":", 1)[1].strip()
        elif stripped.startswith("name:") and current_name == filename:
            current_name = stripped.split(":", 1)[1].strip()

        resource = f"{current_kind}/{current_name}"

        # VISION-006: Privileged container or root escalation
        if re.search(r'privileged:\s*true', stripped):
            findings.append(Finding(
                rule_id="VISION-006",
                severity="CRITICAL",
                category="Container Hardening",
                title="Privileged Kubernetes Container",
                resource=resource,
                line=idx,
                evidence=stripped,
                remediation="Set securityContext.privileged: false and drop ALL Linux capabilities.",
                standard="CIS K8s 5.2.1 / OWASP K01",
            ))
        if re.search(r'allowPrivilegeEscalation:\s*true', stripped):
            findings.append(Finding(
                rule_id="VISION-006",
                severity="HIGH",
                category="Container Hardening",
                title="Privilege Escalation Allowed",
                resource=resource,
                line=idx,
                evidence=stripped,
                remediation="Set securityContext.allowPrivilegeEscalation: false.",
                standard="CIS K8s 5.2.5 / OWASP K01",
            ))
        if re.search(r'runAsNonRoot:\s*false', stripped) or re.search(r'runAsUser:\s*0\b', stripped):
            findings.append(Finding(
                rule_id="VISION-006",
                severity="HIGH",
                category="Container Hardening",
                title="Container Configured to Run as Root",
                resource=resource,
                line=idx,
                evidence=stripped,
                remediation="Set runAsNonRoot: true and specify a non-zero runAsUser (e.g., 10001).",
                standard="CIS K8s 5.2.6 / CWE-250",
            ))

        # VISION-007: Host namespace or sensitive hostPath mount
        if re.search(r'host(Network|PID|IPC):\s*true', stripped):
            findings.append(Finding(
                rule_id="VISION-007",
                severity="HIGH",
                category="Pod Isolation",
                title="Host Namespace Shared with Pod",
                resource=resource,
                line=idx,
                evidence=stripped,
                remediation="Remove hostNetwork/hostPID/hostIPC or set to false to preserve pod isolation.",
                standard="CIS K8s 5.2.2-5.2.4 / OWASP K01",
            ))
        if "docker.sock" in stripped or re.search(r'path:\s*/(etc|var/run|root)\b', stripped):
            findings.append(Finding(
                rule_id="VISION-007",
                severity="CRITICAL",
                category="Pod Isolation",
                title="Sensitive Host Path Mounted into Container",
                resource=resource,
                line=idx,
                evidence=stripped,
                remediation="Avoid mounting host paths such as /var/run/docker.sock or /etc into pods.",
                standard="CIS K8s 5.2.9 / CWE-284",
            ))

    summary = compute_score(findings)
    return {
        "scanner": "kubernetes",
        "target": filename,
        **summary,
        "findings": [f.to_dict() for f in findings],
    }


def audit_dockerfile(content: str, filename: str = "Dockerfile") -> Dict[str, Any]:
    findings: List[Finding] = []
    lines = content.splitlines()
    has_non_root_user = False

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue

        upper = stripped.upper()

        if upper.startswith("FROM ") and (":latest" in stripped.lower() or ":" not in stripped.split()[1]):
            findings.append(Finding(
                rule_id="VISION-008",
                severity="MEDIUM",
                category="Supply Chain Integrity",
                title="Unpinned Base Image Tag (latest or omitted)",
                resource=filename,
                line=idx,
                evidence=stripped,
                remediation="Pin the base image to an immutable version tag or SHA256 digest.",
                standard="CIS Docker 4.7 / CWE-1104",
            ))

        if upper.startswith("USER "):
            user_val = stripped.split(None, 1)[1].strip().lower()
            if user_val in ("root", "0"):
                findings.append(Finding(
                    rule_id="VISION-008",
                    severity="HIGH",
                    category="Container Least Privilege",
                    title="Dockerfile Explicitly Runs as Root",
                    resource=filename,
                    line=idx,
                    evidence=stripped,
                    remediation="Create and switch to a dedicated non-root USER (e.g., USER appuser).",
                    standard="CIS Docker 4.1 / CWE-250",
                ))
            else:
                has_non_root_user = True

        if upper.startswith("ADD ") and ("http://" in stripped.lower() or "https://" in stripped.lower()):
            findings.append(Finding(
                rule_id="VISION-008",
                severity="MEDIUM",
                category="Supply Chain Integrity",
                title="Remote URL Fetched via ADD Instruction",
                resource=filename,
                line=idx,
                evidence=stripped,
                remediation="Use curl/wget with checksum verification and COPY instead of ADD for remote URLs.",
                standard="CIS Docker 4.9 / CWE-494",
            ))

        if re.search(r'[A-Z0-9_]*(SECRET|API_KEY|PASSWORD|TOKEN)[A-Z0-9_]*\s*=\s*\S+', stripped, re.IGNORECASE):
            findings.append(Finding(
                rule_id="VISION-005",
                severity="CRITICAL",
                category="Secrets Management",
                title="Hardcoded Secret in Dockerfile ENV/ARG",
                resource=filename,
                line=idx,
                evidence=stripped[:60],
                remediation="Pass secrets at runtime via orchestrator secrets instead of baking them into image layers.",
                standard="CIS Docker 4.10 / CWE-798",
            ))

    if not has_non_root_user:
        findings.append(Finding(
            rule_id="VISION-008",
            severity="HIGH",
            category="Container Least Privilege",
            title="Missing Non-Root USER Instruction in Dockerfile",
            resource=filename,
            line=max(1, len(lines)),
            evidence="No non-root USER directive found",
            remediation="Add a non-root user and set USER <non-root> before ENTRYPOINT/CMD.",
            standard="CIS Docker 4.1 / CWE-250",
        ))

    summary = compute_score(findings)
    return {
        "scanner": "dockerfile",
        "target": filename,
        **summary,
        "findings": [f.to_dict() for f in findings],
    }


def audit_directory(directory: str) -> Dict[str, Any]:
    reports: List[Dict[str, Any]] = []
    all_findings: List[Finding] = []

    for root, _, files in os.walk(directory):
        for fname in sorted(files):
            fpath = os.path.join(root, fname)
            rel = os.path.relpath(fpath, directory)
            try:
                with open(fpath, "r", encoding="utf-8") as fh:
                    text = fh.read()
            except OSError:
                continue

            if fname.endswith(".tf") or fname.endswith(".tfvars"):
                rep = audit_terraform(text, rel)
            elif fname.endswith((".yaml", ".yml")) and ("apiVersion:" in text or "kind:" in text):
                rep = audit_k8s(text, rel)
            elif fname == "Dockerfile" or fname.startswith("Dockerfile."):
                rep = audit_dockerfile(text, rel)
            else:
                continue

            reports.append(rep)
            for f in rep["findings"]:
                all_findings.append(Finding(**f))

    summary = compute_score(all_findings)
    return {
        "scanner": "directory",
        "target": directory,
        "files_scanned": len(reports),
        **summary,
        "reports": reports,
    }
