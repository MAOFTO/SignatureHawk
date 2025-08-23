#!/usr/bin/env python3
"""
SignatureHawk Test Runner
Comprehensive testing framework for all components
"""

import os
import sys
import subprocess
import argparse
from pathlib import Path

def run_command(cmd, description):
    """Run a command and handle errors"""
    print(f"\n🚀 {description}")
    print(f"Command: {' '.join(cmd)}")
    print("-" * 60)
    
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        print("✅ Command completed successfully")
        if result.stdout:
            print("Output:")
            print(result.stdout)
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Command failed with exit code {e.returncode}")
        if e.stdout:
            print("Stdout:")
            print(e.stdout)
        if e.stderr:
            print("Stderr:")
            print(e.stderr)
        return False

def run_unit_tests():
    """Run unit tests only"""
    cmd = [
        sys.executable, "-m", "pytest", 
        "tests/", 
        "-m", "not integration",
        "--cov=app",
        "--cov-report=term-missing",
        "--cov-report=html:htmlcov",
        "-v"
    ]
    return run_command(cmd, "Running Unit Tests")

def run_integration_tests():
    """Run integration tests only"""
    cmd = [
        sys.executable, "-m", "pytest", 
        "tests/", 
        "-m", "integration",
        "-v"
    ]
    return run_command(cmd, "Running Integration Tests")

def run_all_tests():
    """Run all tests with coverage"""
    cmd = [
        sys.executable, "-m", "pytest", 
        "tests/", 
        "--cov=app",
        "--cov-report=term-missing",
        "--cov-report=html:htmlcov",
        "--cov-report=xml:coverage.xml",
        "-v"
    ]
    return run_command(cmd, "Running All Tests with Coverage")

def run_specific_test(test_path):
    """Run a specific test file or test function"""
    cmd = [
        sys.executable, "-m", "pytest", 
        test_path,
        "-v"
    ]
    return run_command(cmd, f"Running Specific Test: {test_path}")

def run_tests_with_report():
    """Run tests and generate HTML report"""
    cmd = [
        sys.executable, "-m", "pytest", 
        "tests/", 
        "--cov=app",
        "--cov-report=html:htmlcov",
        "--cov-report=term-missing",
        "--junitxml=test-results.xml",
        "-v"
    ]
    return run_command(cmd, "Running Tests with HTML Report")

def check_test_coverage():
    """Check test coverage without running tests"""
    cmd = [
        sys.executable, "-m", "pytest", 
        "tests/", 
        "--cov=app",
        "--cov-report=term-missing",
        "--collect-only",
        "-q"
    ]
    return run_command(cmd, "Checking Test Coverage")

def main():
    """Main test runner function"""
    parser = argparse.ArgumentParser(description="SignatureHawk Test Runner")
    parser.add_argument(
        "--type", 
        choices=["unit", "integration", "all", "coverage", "report", "specific"],
        default="all",
        help="Type of tests to run"
    )
    parser.add_argument(
        "--test-path",
        help="Path to specific test file or test function (for --type specific)"
    )
    
    args = parser.parse_args()
    
    print("🧪 SignatureHawk Test Runner")
    print("=" * 50)
    
    # Ensure we're in the right directory
    if not os.path.exists("tests/"):
        print("❌ Error: tests/ directory not found. Please run from project root.")
        sys.exit(1)
    
    success = False
    
    if args.type == "unit":
        success = run_unit_tests()
    elif args.type == "integration":
        success = run_integration_tests()
    elif args.type == "coverage":
        success = check_test_coverage()
    elif args.type == "report":
        success = run_tests_with_report()
    elif args.type == "specific":
        if not args.test_path:
            print("❌ Error: --test-path required for specific test type")
            sys.exit(1)
        success = run_specific_test(args.test_path)
    else:  # all
        success = run_all_tests()
    
    if success:
        print("\n🎉 All tests completed successfully!")
        print("\n📊 Coverage reports generated:")
        print("   • HTML: htmlcov/index.html")
        print("   • XML: coverage.xml")
        print("   • Console: See output above")
        
        # Try to open HTML coverage report
        html_report = Path("htmlcov/index.html")
        if html_report.exists():
            print(f"\n🌐 HTML coverage report available at: {html_report.absolute()}")
    else:
        print("\n❌ Some tests failed. Check output above for details.")
        sys.exit(1)

if __name__ == "__main__":
    main()
