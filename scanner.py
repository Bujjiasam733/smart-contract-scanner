import os
from detectors import run_all_detectors

def read_contract(filepath):
    if not os.path.exists(filepath):
        return None, f"File not found: {filepath}"
    if not filepath.endswith(".sol"):
        return None, "File must be a Solidity (.sol) file"
    with open(filepath, "r") as f:
        lines = f.readlines()
    return lines, None

def scan_contract(filepath):
    lines, error = read_contract(filepath)
    if error:
        return {"error": error}

    findings = run_all_detectors(lines)

    return {
        "file": filepath,
        "total_lines": len(lines),
        "total_findings": len(findings),
        "high":   sum(1 for f in findings if f["severity"] == "HIGH"),
        "medium": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "low":    sum(1 for f in findings if f["severity"] == "LOW"),
        "findings": findings
    }