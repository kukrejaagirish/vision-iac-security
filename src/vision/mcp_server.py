"""JSON-RPC 2.0 stdio MCP Server for V.I.S.I.O.N."""

from __future__ import annotations

import json
import sys
from typing import Any, Dict

from .engine import (
    audit_terraform,
    audit_k8s,
    audit_dockerfile,
    audit_directory,
)

SERVER_INFO = {
    "name": "vision-iac-security",
    "version": "1.0.0",
}

TOOLS = [
    {
        "name": "vision_audit_terraform",
        "description": "Audit Terraform (.tf/.tfvars) configuration for CIS AWS & OWASP IaC misconfigurations (public S3, 0.0.0.0/0, wildcard IAM, unencrypted storage, hardcoded secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw Terraform HCL content"},
                "filename": {"type": "string", "description": "Logical filename", "default": "main.tf"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "vision_audit_k8s",
        "description": "Audit Kubernetes YAML manifests for CIS Kubernetes & OWASP K8s Top 10 risks (privileged pods, root user, hostNetwork/hostPID, docker.sock mounts).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw Kubernetes YAML manifest"},
                "filename": {"type": "string", "description": "Logical filename", "default": "deployment.yaml"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "vision_audit_dockerfile",
        "description": "Audit a Dockerfile for CIS Docker Benchmark issues (root USER, unpinned :latest tags, remote ADD, hardcoded ENV secrets).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "content": {"type": "string", "description": "Raw Dockerfile content"},
                "filename": {"type": "string", "description": "Logical filename", "default": "Dockerfile"},
            },
            "required": ["content"],
        },
    },
    {
        "name": "vision_audit_directory",
        "description": "Recursively scan a directory of Terraform, Kubernetes, and Dockerfiles and compute an overall IaC risk score.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Path to IaC repository directory"},
            },
            "required": ["directory"],
        },
    },
]


def handle_request(req: Dict[str, Any]) -> Dict[str, Any] | None:
    req_id = req.get("id")
    method = req.get("method")
    params = req.get("params") or {}

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "protocolVersion": "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": SERVER_INFO,
            },
        }
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": req_id, "result": {"tools": TOOLS}}
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        try:
            if name == "vision_audit_terraform":
                res = audit_terraform(args["content"], args.get("filename", "main.tf"))
            elif name == "vision_audit_k8s":
                res = audit_k8s(args["content"], args.get("filename", "deployment.yaml"))
            elif name == "vision_audit_dockerfile":
                res = audit_dockerfile(args["content"], args.get("filename", "Dockerfile"))
            elif name == "vision_audit_directory":
                res = audit_directory(args["directory"])
            else:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Unknown tool: {name}"},
                }
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": json.dumps(res, indent=2)}]},
            }
        except Exception as exc:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32000, "message": str(exc)},
            }

    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": -32601, "message": f"Method not found: {method}"},
    }


def serve_stdio() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        resp = handle_request(req)
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()
