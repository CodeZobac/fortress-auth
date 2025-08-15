#!/usr/bin/env python3
"""
Static Analysis Security Scanner

This script performs static code analysis for security vulnerabilities
as part of the comprehensive security testing suite.
"""

import ast
import os
import re
import sys
from pathlib import Path
from typing import List, Dict, Any, Tuple
import subprocess
import json


class SecurityIssue:
    """Represents a security issue found during static analysis."""
    
    def __init__(self, file_path: str, line_number: int, issue_type: str, 
                 severity: str, description: str, recommendation: str = ""):
        self.file_path = file_path
        self.line_number = line_number
        self.issue_type = issue_type
        self.severity = severity  # critical, high, medium, low, info
        self.description = description
        self.recommendation = recommendation
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "file_path": self.file_path,
            "line_number": self.line_number,
            "issue_type": self.issue_type,
            "severity": self.severity,
            "description": self.description,
            "recommendation": self.recommendation
        }


class StaticSecurityAnalyzer:
    """Static analysis security scanner for Python code."""
    
    def __init__(self, project_root: Path):
        self.project_root = project_root
        self.issues: List[SecurityIssue] = []
        
        # Security patterns to detect
        self.security_patterns = {
            # Hardcoded secrets
            'hardcoded_password': {
                'pattern': r'password\s*=\s*["\'][^"\']{8,}["\']',
                'severity': 'high',
                'description': 'Hardcoded password detected',
                'recommendation': 'Use environment variables for passwords'
            },
            'hardcoded_api_key': {
                'pattern': r'api_key\s*=\s*["\'][A-Za-z0-9]{20,}["\']',
                'severity': 'high',
                'description': 'Hardcoded API key detected',
                'recommendation': 'Use environment variables for API keys'
            },
            'hardcoded_secret': {
                'pattern': r'secret\s*=\s*["\'][A-Za-z0-9+/]{16,}["\']',
                'severity': 'high',
                'description': 'Hardcoded secret detected',
                'recommendation': 'Use secure configuration management'
            },
            
            # SQL injection risks
            'sql_format_string': {
                'pattern': r'\.format\([^)]*\).*(?:SELECT|INSERT|UPDATE|DELETE)',
                'severity': 'critical',
                'description': 'Potential SQL injection via string formatting',
                'recommendation': 'Use parameterized queries'
            },
            'sql_concatenation': {
                'pattern': r'["\'].*(?:SELECT|INSERT|UPDATE|DELETE).*["\'].*\+',
                'severity': 'critical',
                'description': 'Potential SQL injection via string concatenation',
                'recommendation': 'Use parameterized queries'
            },
            
            # Weak cryptography
            'weak_hash_md5': {
                'pattern': r'hashlib\.md5\(',
                'severity': 'medium',
                'description': 'Use of weak MD5 hash algorithm',
                'recommendation': 'Use SHA-256 or stronger hash algorithms'
            },
            'weak_hash_sha1': {
                'pattern': r'hashlib\.sha1\(',
                'severity': 'medium',
                'description': 'Use of weak SHA-1 hash algorithm',
                'recommendation': 'Use SHA-256 or stronger hash algorithms'
            },
            'weak_random': {
                'pattern': r'random\.random\(|random\.randint\(',
                'severity': 'medium',
                'description': 'Use of weak random number generator',
                'recommendation': 'Use secrets module for cryptographic randomness'
            },
            
            # Command injection risks
            'shell_injection': {
                'pattern': r'os\.system\(|subprocess\.call\(.*shell=True',
                'severity': 'high',
                'description': 'Potential command injection vulnerability',
                'recommendation': 'Avoid shell=True, use subprocess with list arguments'
            },
            
            # Path traversal risks
            'path_traversal': {
                'pattern': r'open\([^)]*\.\.[^)]*\)',
                'severity': 'medium',
                'description': 'Potential path traversal vulnerability',
                'recommendation': 'Validate and sanitize file paths'
            },
            
            # Debug/development code
            'debug_print': {
                'pattern': r'print\([^)]*password[^)]*\)|print\([^)]*secret[^)]*\)',
                'severity': 'low',
                'description': 'Sensitive information in debug output',
                'recommendation': 'Remove debug prints containing sensitive data'
            },
            
            # Insecure deserialization
            'pickle_load': {
                'pattern': r'pickle\.loads?\(',
                'severity': 'high',
                'description': 'Insecure deserialization with pickle',
                'recommendation': 'Use safe serialization formats like JSON'
            },
            
            # LDAP injection
            'ldap_injection': {
                'pattern': r'ldap.*search.*%s|ldap.*search.*\.format\(',
                'severity': 'high',
                'description': 'Potential LDAP injection vulnerability',
                'recommendation': 'Use parameterized LDAP queries'
            }
        }
    
    def scan_directory(self) -> List[SecurityIssue]:
        """Scan the entire project directory for security issues."""
        print("🔍 Starting static security analysis...")
        
        # Scan Python files
        python_files = list(self.project_root.rglob("*.py"))
        for py_file in python_files:
            if self._should_scan_file(py_file):
                self._scan_python_file(py_file)
        
        # Scan configuration files
        config_files = list(self.project_root.rglob("*.yml")) + \
                      list(self.project_root.rglob("*.yaml")) + \
                      list(self.project_root.rglob("*.json")) + \
                      list(self.project_root.rglob("*.toml")) + \
                      list(self.project_root.rglob("*.env*"))
        
        for config_file in config_files:
            if self._should_scan_file(config_file):
                self._scan_config_file(config_file)
        
        print(f"✅ Static analysis complete. Found {len(self.issues)} issues.")
        return self.issues
    
    def _should_scan_file(self, file_path: Path) -> bool:
        """Determine if a file should be scanned."""
        # Skip certain directories
        skip_dirs = {'.git', '__pycache__', '.pytest_cache', 'node_modules', '.venv', 'venv'}
        if any(skip_dir in file_path.parts for skip_dir in skip_dirs):
            return False
        
        # Skip binary files
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                f.read(1024)  # Try to read first 1KB
            return True
        except (UnicodeDecodeError, PermissionError):
            return False
    
    def _scan_python_file(self, file_path: Path):
        """Scan a Python file for security issues."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
            
            # Pattern-based scanning
            for line_num, line in enumerate(lines, 1):
                for pattern_name, pattern_info in self.security_patterns.items():
                    if re.search(pattern_info['pattern'], line, re.IGNORECASE):
                        issue = SecurityIssue(
                            file_path=str(file_path.relative_to(self.project_root)),
                            line_number=line_num,
                            issue_type=pattern_name,
                            severity=pattern_info['severity'],
                            description=pattern_info['description'],
                            recommendation=pattern_info['recommendation']
                        )
                        self.issues.append(issue)
            
            # AST-based analysis
            try:
                tree = ast.parse(content)
                self._analyze_ast(tree, file_path)
            except SyntaxError:
                # Skip files with syntax errors
                pass
                
        except Exception as e:
            print(f"Warning: Could not scan {file_path}: {e}")
    
    def _scan_config_file(self, file_path: Path):
        """Scan configuration files for security issues."""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
            
            # Look for secrets in config files
            secret_patterns = [
                (r'password\s*[:=]\s*["\']?[^"\'\s]{8,}["\']?', 'Hardcoded password in config'),
                (r'secret\s*[:=]\s*["\']?[A-Za-z0-9+/]{16,}["\']?', 'Hardcoded secret in config'),
                (r'api_key\s*[:=]\s*["\']?[A-Za-z0-9]{20,}["\']?', 'Hardcoded API key in config'),
                (r'token\s*[:=]\s*["\']?[A-Za-z0-9+/]{20,}["\']?', 'Hardcoded token in config'),
            ]
            
            for line_num, line in enumerate(lines, 1):
                for pattern, description in secret_patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        issue = SecurityIssue(
                            file_path=str(file_path.relative_to(self.project_root)),
                            line_number=line_num,
                            issue_type='hardcoded_secret_config',
                            severity='high',
                            description=description,
                            recommendation='Use environment variables or secure vaults'
                        )
                        self.issues.append(issue)
                        
        except Exception as e:
            print(f"Warning: Could not scan config file {file_path}: {e}")
    
    def _analyze_ast(self, tree: ast.AST, file_path: Path):
        """Analyze AST for security issues."""
        for node in ast.walk(tree):
            # Check for eval() usage
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == 'eval':
                    issue = SecurityIssue(
                        file_path=str(file_path.relative_to(self.project_root)),
                        line_number=node.lineno,
                        issue_type='dangerous_eval',
                        severity='critical',
                        description='Use of dangerous eval() function',
                        recommendation='Avoid eval(), use safe alternatives'
                    )
                    self.issues.append(issue)
                
                # Check for exec() usage
                elif node.func.id == 'exec':
                    issue = SecurityIssue(
                        file_path=str(file_path.relative_to(self.project_root)),
                        line_number=node.lineno,
                        issue_type='dangerous_exec',
                        severity='critical',
                        description='Use of dangerous exec() function',
                        recommendation='Avoid exec(), use safe alternatives'
                    )
                    self.issues.append(issue)
    
    def generate_report(self) -> Dict[str, Any]:
        """Generate a comprehensive security report."""
        # Group issues by severity
        issues_by_severity = {
            'critical': [],
            'high': [],
            'medium': [],
            'low': [],
            'info': []
        }
        
        for issue in self.issues:
            issues_by_severity[issue.severity].append(issue.to_dict())
        
        # Group issues by type
        issues_by_type = {}
        for issue in self.issues:
            if issue.issue_type not in issues_by_type:
                issues_by_type[issue.issue_type] = []
            issues_by_type[issue.issue_type].append(issue.to_dict())
        
        # Calculate security score
        total_issues = len(self.issues)
        critical_count = len(issues_by_severity['critical'])
        high_count = len(issues_by_severity['high'])
        medium_count = len(issues_by_severity['medium'])
        
        security_score = 100
        security_score -= critical_count * 30
        security_score -= high_count * 20
        security_score -= medium_count * 10
        security_score = max(0, security_score)
        
        return {
            'summary': {
                'total_issues': total_issues,
                'critical_issues': critical_count,
                'high_issues': high_count,
                'medium_issues': medium_count,
                'low_issues': len(issues_by_severity['low']),
                'security_score': security_score,
                'scan_timestamp': str(Path(__file__).stat().st_mtime)
            },
            'issues_by_severity': issues_by_severity,
            'issues_by_type': issues_by_type,
            'recommendations': self._generate_recommendations()
        }
    
    def _generate_recommendations(self) -> List[str]:
        """Generate security recommendations based on found issues."""
        recommendations = []
        
        if any(issue.severity == 'critical' for issue in self.issues):
            recommendations.append("CRITICAL: Address critical security vulnerabilities immediately")
        
        if any('hardcoded' in issue.issue_type for issue in self.issues):
            recommendations.append("Use environment variables or secure vaults for secrets")
        
        if any('sql' in issue.issue_type for issue in self.issues):
            recommendations.append("Implement parameterized queries to prevent SQL injection")
        
        if any('weak' in issue.issue_type for issue in self.issues):
            recommendations.append("Replace weak cryptographic algorithms with secure alternatives")
        
        if any('injection' in issue.issue_type for issue in self.issues):
            recommendations.append("Implement input validation and sanitization")
        
        recommendations.append("Regular security code reviews and static analysis")
        recommendations.append("Implement security linting in CI/CD pipeline")
        
        return recommendations


def main():
    """Main function to run static security analysis."""
    print("🔒 Static Analysis Security Scanner")
    print("=" * 50)
    
    project_root = Path(__file__).parent
    analyzer = StaticSecurityAnalyzer(project_root)
    
    # Run the scan
    issues = analyzer.scan_directory()
    
    # Generate report
    report = analyzer.generate_report()
    
    # Print summary
    print("\n📊 STATIC ANALYSIS RESULTS:")
    print(f"Total Issues: {report['summary']['total_issues']}")
    print(f"Critical: {report['summary']['critical_issues']}")
    print(f"High: {report['summary']['high_issues']}")
    print(f"Medium: {report['summary']['medium_issues']}")
    print(f"Low: {report['summary']['low_issues']}")
    print(f"Security Score: {report['summary']['security_score']}/100")
    
    # Print critical and high issues
    if report['issues_by_severity']['critical']:
        print("\n🚨 CRITICAL ISSUES:")
        for issue in report['issues_by_severity']['critical']:
            print(f"  {issue['file_path']}:{issue['line_number']} - {issue['description']}")
    
    if report['issues_by_severity']['high']:
        print("\n⚠️  HIGH SEVERITY ISSUES:")
        for issue in report['issues_by_severity']['high']:
            print(f"  {issue['file_path']}:{issue['line_number']} - {issue['description']}")
    
    # Print recommendations
    print("\n🎯 RECOMMENDATIONS:")
    for rec in report['recommendations']:
        print(f"  • {rec}")
    
    # Save detailed report
    report_file = project_root / f"static_security_report_{int(Path(__file__).stat().st_mtime)}.json"
    with open(report_file, 'w') as f:
        json.dump(report, f, indent=2)
    
    print(f"\n📄 Detailed report saved to: {report_file}")
    
    # Return exit code based on findings
    if report['summary']['critical_issues'] > 0:
        print("\n❌ Critical security issues found!")
        return 1
    elif report['summary']['high_issues'] > 0:
        print("\n⚠️  High severity security issues found!")
        return 1
    else:
        print("\n✅ No critical or high severity issues found!")
        return 0


if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)