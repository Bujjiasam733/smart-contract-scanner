import json
import os
from datetime import datetime
from utils import colorize, severity_color, BOLD, CYAN, RESET

def print_banner():
    print(f"""
{CYAN}{BOLD}
  Smart Contract Vulnerability Scanner v1.0
  github.com/Bujjiasam733
{RESET}""")

def print_results(results):
    if "error" in results:
        print(colorize(f"\n  Error: {results['error']}", "\033[91m"))
        return

    print(f"\n{BOLD}  File       : {results['file']}")
    print(f"  Lines      : {results['total_lines']}")
    print(f"  Findings   : {results['total_findings']}")
    print(f"  Time       : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}{RESET}")

    print(f"\n  {colorize('HIGH: ' + str(results['high']), severity_color('HIGH'))}  |  "
          f"{colorize('MEDIUM: ' + str(results['medium']), severity_color('MEDIUM'))}  |  "
          f"{colorize('LOW: ' + str(results['low']), severity_color('LOW'))}")

    if not results["findings"]:
        print(colorize("\n  No vulnerabilities detected.", severity_color("LOW")))
        return

    print(f"\n{BOLD}  {'#':<5} {'LINE':<8} {'SEVERITY':<10} {'VULNERABILITY':<30} CODE{RESET}")
    print(f"  {'-'*85}")

    for i, f in enumerate(results["findings"], 1):
        severity_col = severity_color(f["severity"])
        print(f"  {str(i):<5} "
              f"{str(f['line']):<8} "
              f"{colorize(f['severity']+'  ', severity_col):<10} "
              f"{f['vulnerability']:<30} "
              f"{f['code'][:40]}")

    print(f"\n{BOLD}  Detailed Findings{RESET}")
    print(f"  {'-'*60}")

    for i, f in enumerate(results["findings"], 1):
        severity_col = severity_color(f["severity"])
        print(f"\n  [{i}] {colorize(f['severity'], severity_col)} — {f['vulnerability']} (line {f['line']})")
        print(f"      Code           : {f['code'][:70]}")
        print(f"      Description    : {f['description']}")
        print(f"      Recommendation : {f['recommendation']}")

    print(f"\n{BOLD}  Summary{RESET}")
    print(f"  {'-'*40}")
    if results["high"] > 0:
        print(colorize(f"\n  {results['high']} critical issue(s) require immediate attention.", severity_color("HIGH")))
    if results["medium"] > 0:
        print(colorize(f"  {results['medium']} medium risk issue(s) should be reviewed.", severity_color("MEDIUM")))
    if results["low"] == 0 and results["high"] == 0 and results["medium"] == 0:
        print(colorize("  No vulnerabilities found.", severity_color("LOW")))

def save_report(results, output_dir="reports"):
    os.makedirs(output_dir, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{output_dir}/audit_{timestamp}.json"
    with open(filename, "w") as f:
        json.dump(results, f, indent=2)
    print(f"\n  Report saved: {filename}")
    return filename