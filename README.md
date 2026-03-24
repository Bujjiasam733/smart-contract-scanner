# Smart Contract Vulnerability Scanner

A static analysis tool that scans Solidity smart contracts for common security vulnerabilities. Detects high-risk issues and generates detailed audit reports.

## Features

- Detects reentrancy attacks
- Identifies tx.origin misuse
- Flags integer overflow/underflow based on Solidity version
- Detects unchecked external calls
- Warns about selfdestruct usage
- Flags hardcoded Ethereum addresses
- Generates JSON audit reports with line numbers and recommendations

## Requirements

- Python 3.8+
- colorama

## Installation
```bash
git clone https://github.com/Bujjiasam733/smart-contract-scanner.git
cd smart-contract-scanner
python3 -m venv venv
source venv/bin/activate
pip install colorama
```

## Usage
```bash
python3 main.py samples/vulnerable.sol
python3 main.py samples/vulnerable.sol --save
```

## Example Output
```
  Smart Contract Vulnerability Scanner v1.0

  File       : samples/vulnerable.sol
  Lines      : 33
  Findings   : 8
  HIGH: 5  |  MEDIUM: 2  |  LOW: 1

  [1] HIGH — Reentrancy (line 15)
      Code           : msg.sender.call{value: amount}("")
      Description    : External call before state update. Attacker can drain funds.
      Recommendation : Update state variables before external calls.

  [2] HIGH — tx.origin Misuse (line 21)
      Code           : require(tx.origin == owner)
      Description    : tx.origin used for authentication. Vulnerable to phishing.
      Recommendation : Replace tx.origin with msg.sender.
```

## Vulnerabilities Detected

Reentrancy allows attackers to repeatedly call a function before state is updated, draining contract funds. tx.origin misuse exposes contracts to phishing attacks where a malicious contract tricks the original sender. Integer overflow and underflow occur in Solidity versions below 0.8 where arithmetic can wrap around unexpectedly. Unchecked external calls silently fail without reverting the transaction. Self destruct can permanently destroy a contract if not properly protected. Hardcoded addresses are inflexible and create security risks if the address is compromised.

## Research Background

This scanner was built on top of academic research conducted at SRH University 
Heidelberg. The research paper analysed reentrancy vulnerabilities across 20 
Ethereum smart contracts using SliSE and Slither static analysis tools. SliSE 
detected 8 out of 9 known vulnerable contracts (89% accuracy) compared to 
Slither's 67%. The findings directly informed the detection logic in this tool.

See [reentrancy research paper](docs/reentrancy-research.pdf) for full details.

## Author

Bujji Asam — [LinkedIn](https://linkedin.com/in/bujjiasam) | [GitHub](https://github.com/Bujjiasam733)
