# V.I.S.I.O.N. — Cloud & IaC Security Auditor + MCP Server

[![V.I.S.I.O.N. IaC Security MCP server](https://glama.ai/mcp/servers/kukrejaagirish/vision-iac-security/badges/card.svg)](https://glama.ai/mcp/servers/kukrejaagirish/vision-iac-security)

**V.I.S.I.O.N.** (*Vulnerability & Infrastructure Security Inspection, Observability & Normalization*) is a lightweight, zero-dependency Python CLI and **JSON-RPC 2.0 `stdio` MCP Server** that audits **Terraform (`.tf`/`.tfvars`)**, **Kubernetes YAML manifests**, and **Dockerfiles** against **CIS Benchmarks** and **OWASP IaC / Kubernetes Top 10** before cloud infrastructure reaches production.

---

## Live Terminal Captures

### 1. Terraform AWS Infrastructure Audit (Public S3, `0.0.0.0/0` SSH, Unencrypted RDS, Hardcoded Secrets, Wildcard IAM)
![Terraform AWS Audit](docs/images/01-terraform-aws-audit.svg)

### 2. Kubernetes Pod & Workload Hardening Audit (Privileged Pods, Root User, `docker.sock` Mounts)
![Kubernetes Pod Audit](docs/images/02-kubernetes-pod-audit.svg)

### 3. Dockerfile Supply-Chain Audit & Hardened Terraform Verification
![Dockerfile and Hardened Terraform Audit](docs/images/03-dockerfile-and-hardened-tf.svg)

### 4. Unit Test Suite (6/6 Passing) & JSON-RPC 2.0 MCP Server
![Tests and MCP Server](docs/images/04-tests-and-mcp-server.svg)

---

## Security Coverage (CIS Benchmarks & OWASP IaC / K8s Top 10)

| Rule ID | Severity | Target | Check | Standard |
| :--- | :--- | :--- | :--- | :--- |
| `VISION-001` | CRITICAL | Terraform | Public S3 bucket ACL or disabled Public Access Block | CIS AWS 2.1.5 / CWE-284 |
| `VISION-002` | CRITICAL | Terraform | Unrestricted `0.0.0.0/0` or `::/0` ingress | CIS AWS 5.2 / CWE-284 |
| `VISION-003` | HIGH | Terraform | Wildcard IAM actions (`Action = "*"`) | CIS AWS 1.16 / CWE-250 |
| `VISION-004` | HIGH | Terraform | Unencrypted RDS / EBS storage (`encrypted = false`) | CIS AWS 2.2.1 / CWE-311 |
| `VISION-005` | CRITICAL | Terraform / Docker | Hardcoded cloud keys (`AKIA...`), DB passwords, ENV secrets | OWASP IaC-02 / CWE-798 |
| `VISION-006` | CRITICAL / HIGH | Kubernetes | Privileged containers, `allowPrivilegeEscalation`, root user | CIS K8s 5.2.1-5.2.6 / OWASP K01 |
| `VISION-007` | CRITICAL / HIGH | Kubernetes | `hostNetwork`/`hostPID`/`hostIPC` & `/var/run/docker.sock` mounts | CIS K8s 5.2.2-5.2.9 / CWE-284 |
| `VISION-008` | HIGH / MEDIUM | Dockerfile | Missing non-root `USER`, `:latest` base image, remote `ADD` | CIS Docker 4.1-4.9 / CWE-250 |

---

## Quickstart

```bash
git clone https://github.com/kukrejaagirish/vision-iac-security.git
cd vision-iac-security

# Audit Terraform, Kubernetes, Dockerfile, or an entire directory
python3 vision.py terraform samples/vulnerable_aws.tf
python3 vision.py k8s samples/vulnerable_k8s.yaml
python3 vision.py docker samples/Dockerfile.vulnerable
python3 vision.py scan samples/

# Run unit tests
python3 -m unittest discover -s tests -v
```

---

## MCP Server Setup (Claude Desktop / Cursor / Glama)

Add V.I.S.I.O.N. to your MCP client configuration:

```json
{
  "mcpServers": {
    "vision-iac-security": {
      "command": "python3",
      "args": ["/path/to/vision-iac-security/vision.py", "mcp"]
    }
  }
}
```

### Exposed MCP Tools
- `vision_audit_terraform` — Audit Terraform HCL for cloud misconfigurations and hardcoded secrets.
- `vision_audit_k8s` — Audit Kubernetes YAML manifests for privileged pods and host escapes.
- `vision_audit_dockerfile` — Audit Dockerfiles for root execution, unpinned tags, and baked-in secrets.
- `vision_audit_directory` — Recursively scan an IaC repository and compute a `0-100` risk score (`Grade A`–`F`).

---

## Author

**Girish Ramesh Kukreja** — Cybersecurity Researcher  
[GitHub](https://github.com/kukrejaagirish) · [LinkedIn](https://www.linkedin.com/in/girish-ramesh-kukreja-a12b37365)
