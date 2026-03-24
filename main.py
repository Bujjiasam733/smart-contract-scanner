import argparse
import sys
from scanner import scan_contract
from report import print_banner, print_results, save_report

def parse_arguments():
    parser = argparse.ArgumentParser(description="Smart Contract Vulnerability Scanner")
    parser.add_argument(
        "contract",
        nargs="?",
        default=None,
        help="Path to Solidity contract file (.sol)"
    )
    parser.add_argument(
        "-s", "--save",
        action="store_true",
        help="Save audit report as JSON to reports/"
    )
    return parser.parse_args()

def main():
    print_banner()
    args = parse_arguments()

    if not args.contract:
        print("  Usage: python3 main.py <contract.sol> [--save]")
        print("  Example: python3 main.py samples/vulnerable.sol --save")
        sys.exit(0)

    results = scan_contract(args.contract)
    print_results(results)

    if args.save:
        save_report(results)

    print("\n  Done.\n")

if __name__ == "__main__":
    main()