import re

def detect_reentrancy(lines):
    findings = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.search(r'\.call\s*[\({]', stripped):
            lookahead = lines[i+1:i+6]
            for j, next_line in enumerate(lookahead):
                if re.search(r'balances\[|amount\s*[-=]|state\s*=', next_line):
                    findings.append({
                        "line": i + 1,
                        "severity": "HIGH",
                        "vulnerability": "Reentrancy",
                        "code": stripped,
                        "description": "External call made before state update. Attacker can re-enter and drain funds.",
                        "recommendation": "Update state variables before making external calls."
                    })
                    break
    return findings

def detect_tx_origin(lines):
    findings = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.search(r'tx\.origin', stripped):
            findings.append({
                "line": i + 1,
                "severity": "HIGH",
                "vulnerability": "tx.origin Misuse",
                "code": stripped,
                "description": "tx.origin used for authentication. Vulnerable to phishing attacks.",
                "recommendation": "Replace tx.origin with msg.sender for access control."
            })
    return findings

def detect_selfdestruct(lines):
    findings = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.search(r'selfdestruct\s*\(', stripped):
            findings.append({
                "line": i + 1,
                "severity": "MEDIUM",
                "vulnerability": "Self Destruct",
                "code": stripped,
                "description": "Contract can be permanently destroyed and funds forwarded.",
                "recommendation": "Ensure selfdestruct is protected by strict access control and consider removing it."
            })
    return findings

def detect_unchecked_calls(lines):
    findings = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.search(r'\.call\s*[\({]', stripped):
            if not re.search(r'(bool\s+\w+\s*,|require\s*\(|if\s*\()', stripped):
                prev_lines = [l.strip() for l in lines[max(0,i-2):i]]
                if not any(re.search(r'bool\s+\w+', l) for l in prev_lines):
                    findings.append({
                        "line": i + 1,
                        "severity": "MEDIUM",
                        "vulnerability": "Unchecked External Call",
                        "code": stripped,
                        "description": "Return value of external call is not checked. Failures will be silent.",
                        "recommendation": "Always check return values or use transfer/send with require."
                    })
    return findings

def detect_hardcoded_addresses(lines):
    findings = []
    for i, line in enumerate(lines):
        stripped = line.strip()
        if re.search(r'0x[a-fA-F0-9]{40}', stripped):
            if not re.search(r'(\/\/|pragma|import)', stripped):
                findings.append({
                    "line": i + 1,
                    "severity": "LOW",
                    "vulnerability": "Hardcoded Address",
                    "code": stripped,
                    "description": "A hardcoded Ethereum address was found in the contract.",
                    "recommendation": "Use constructor parameters or a configurable variable instead."
                })
    return findings

def detect_integer_overflow(lines):
    findings = []
    pragma_version = None
    for line in lines:
        match = re.search(r'pragma solidity\s*[\^<>=]*\s*(\d+\.\d+)', line)
        if match:
            pragma_version = match.group(1)
            break

    if pragma_version and pragma_version < "0.8":
        for i, line in enumerate(lines):
            stripped = line.strip()
            if re.search(r'\+=|-=|\*=', stripped):
                if re.search(r'\buint\b|\bint\b', stripped) or re.search(r'balances\[|amount|total|supply', stripped):
                    findings.append({
                        "line": i + 1,
                        "severity": "HIGH",
                        "vulnerability": "Integer Overflow/Underflow",
                        "code": stripped,
                        "description": f"Contract uses Solidity {pragma_version} without SafeMath. Arithmetic operations can overflow.",
                        "recommendation": "Upgrade to Solidity 0.8+ or use OpenZeppelin SafeMath library."
                    })
    return findings

def run_all_detectors(lines):
    all_findings = []
    all_findings.extend(detect_reentrancy(lines))
    all_findings.extend(detect_tx_origin(lines))
    all_findings.extend(detect_selfdestruct(lines))
    all_findings.extend(detect_unchecked_calls(lines))
    all_findings.extend(detect_hardcoded_addresses(lines))
    all_findings.extend(detect_integer_overflow(lines))
    all_findings.sort(key=lambda x: ["HIGH", "MEDIUM", "LOW"].index(x["severity"]))
    return all_findings