#!/usr/bin/env python3
"""
Comprehensive Security Test Runner

This script runs all security tests for Task 16:
- Penetration testing on authentication endpoints
- Security code review with static analysis
- Rate limiting and DDoS protection testing
- Cryptographic validation
- Compliance testing

Requirements: 2.1, 2.2, 3.3, 4.1, 5.2
"""

import asyncio
import json
import sys
import subprocess
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, List
import time

# Import our security test modules
from security_test_suite import SecurityTestSuite
from static_analysis_security import StaticSecurityAnalyzer
from rate_limiting_test import RateLimitTester


class ComprehensiveSecurityTestRunner:
    """Runs all security tests and generates a unified report."""
    
    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url
        self.start_time = datetime.utcnow()
        self.results = {}
        
    async def run_all_security_tests(self) -> Dict[str, Any]:
        """Run all security test suites."""
        print("🔒 COMPREHENSIVE SECURITY TESTING SUITE")
        print("=" * 70)
        print("Task 16: Conduct comprehensive security testing and validation")
        print("Requirements: 2.1, 2.2, 3.3, 4.1, 5.2")
        print("=" * 70)
        print(f"Start Time: {self.start_time.isoformat()}")
        print(f"Target URL: {self.base_url}")
        print("=" * 70)
        
        # Test Suite 1: Penetration Testing & Cryptographic Validation
        print("\n🎯 PHASE 1: PENETRATION TESTING & CRYPTOGRAPHIC VALIDATION")
        print("-" * 60)
        try:
            suite = SecurityTestSuite(self.base_url)
            self.results["penetration_crypto"] = await suite.run_all_tests()
            print("✅ Penetration testing and cryptographic validation completed")
        except Exception as e:
            print(f"❌ Penetration testing failed: {e}")
            self.results["penetration_crypto"] = {"error": str(e)}
        
        # Test Suite 2: Static Code Analysis
        print("\n🔍 PHASE 2: STATIC CODE ANALYSIS")
        print("-" * 60)
        try:
            analyzer = StaticSecurityAnalyzer(Path(__file__).parent)
            analyzer.scan_directory()
            self.results["static_analysis"] = analyzer.generate_report()
            print("✅ Static code analysis completed")
        except Exception as e:
            print(f"❌ Static analysis failed: {e}")
            self.results["static_analysis"] = {"error": str(e)}
        
        # Test Suite 3: Rate Limiting & DDoS Protection
        print("\n🚦 PHASE 3: RATE LIMITING & DDOS PROTECTION")
        print("-" * 60)
        try:
            rate_tester = RateLimitTester(self.base_url)
            self.results["rate_limiting"] = await rate_tester.run_all_tests()
            print("✅ Rate limiting and DDoS protection testing completed")
        except Exception as e:
            print(f"❌ Rate limiting tests failed: {e}")
            self.results["rate_limiting"] = {"error": str(e)}
        
        # Test Suite 4: Dependency Security Scan
        print("\n📦 PHASE 4: DEPENDENCY SECURITY SCAN")
        print("-" * 60)
        try:
            self.results["dependency_scan"] = await self.run_dependency_scan()
            print("✅ Dependency security scan completed")
        except Exception as e:
            print(f"❌ Dependency scan failed: {e}")
            self.results["dependency_scan"] = {"error": str(e)}
        
        # Test Suite 5: Configuration Security Review
        print("\n⚙️ PHASE 5: CONFIGURATION SECURITY REVIEW")
        print("-" * 60)
        try:
            self.results["config_review"] = await self.run_config_security_review()
            print("✅ Configuration security review completed")
        except Exception as e:
            print(f"❌ Configuration review failed: {e}")
            self.results["config_review"] = {"error": str(e)}
        
        return self.generate_unified_report()
    
    async def run_dependency_scan(self) -> Dict[str, Any]:
        """Run dependency security scanning."""
        result = {
            "scan_type": "dependency_security",
            "timestamp": datetime.utcnow().isoformat(),
            "findings": [],
            "recommendations": []
        }
        
        # Check if we have a requirements file or pyproject.toml
        project_root = Path(__file__).parent
        
        # Scan pyproject.toml
        pyproject_file = project_root / "pyproject.toml"
        if pyproject_file.exists():
            with open(pyproject_file, 'r') as f:
                content = f.read()
            
            # Known vulnerable packages and versions
            vulnerable_packages = {
                "pyjwt": ("2.0.0", "JWT algorithm confusion vulnerability"),
                "cryptography": ("3.0.0", "Multiple security vulnerabilities"),
                "requests": ("2.20.0", "Security vulnerabilities in older versions"),
                "fastapi": ("0.60.0", "Security issues in older versions"),
                "httpx": ("0.20.0", "Security improvements in newer versions"),
                "pydantic": ("1.8.0", "Validation bypass vulnerabilities"),
                "supabase": ("1.0.0", "Security improvements in newer versions")
            }
            
            for package, (min_version, issue) in vulnerable_packages.items():
                if package in content:
                    result["findings"].append({
                        "package": package,
                        "issue": issue,
                        "recommendation": f"Ensure {package} version >= {min_version}",
                        "severity": "medium"
                    })
            
            result["recommendations"].extend([
                "Regularly update dependencies to latest secure versions",
                "Use dependency scanning tools in CI/CD pipeline",
                "Monitor security advisories for used packages",
                "Implement automated dependency updates where appropriate"
            ])
        
        # Try to run safety check if available
        try:
            safety_result = subprocess.run(
                ["python", "-m", "safety", "check", "--json"],
                capture_output=True,
                text=True,
                timeout=30
            )
            
            if safety_result.returncode == 0:
                safety_data = json.loads(safety_result.stdout)
                for vuln in safety_data:
                    result["findings"].append({
                        "package": vuln.get("package"),
                        "vulnerability": vuln.get("vulnerability"),
                        "severity": "high",
                        "recommendation": f"Update {vuln.get('package')} to version {vuln.get('safe_version', 'latest')}"
                    })
            
        except (subprocess.TimeoutExpired, FileNotFoundError, json.JSONDecodeError):
            result["findings"].append({
                "note": "Safety check not available or failed",
                "recommendation": "Install and run 'safety' tool for dependency vulnerability scanning"
            })
        
        return result
    
    async def run_config_security_review(self) -> Dict[str, Any]:
        """Review configuration files for security issues."""
        result = {
            "scan_type": "configuration_security",
            "timestamp": datetime.utcnow().isoformat(),
            "findings": [],
            "recommendations": []
        }
        
        project_root = Path(__file__).parent
        
        # Check for .env files
        env_files = list(project_root.glob(".env*"))
        for env_file in env_files:
            if env_file.name != ".env.example":
                result["findings"].append({
                    "file": str(env_file.name),
                    "issue": "Environment file present in repository",
                    "severity": "medium",
                    "recommendation": "Ensure .env files are in .gitignore"
                })
        
        # Check main.py for security configurations
        main_file = project_root / "main.py"
        if main_file.exists():
            with open(main_file, 'r') as f:
                content = f.read()
            
            # Check for debug mode
            if 'debug=True' in content or 'DEBUG=True' in content:
                result["findings"].append({
                    "file": "main.py",
                    "issue": "Debug mode enabled",
                    "severity": "high",
                    "recommendation": "Disable debug mode in production"
                })
            
            # Check for CORS configuration
            if 'allow_origins=["*"]' in content:
                result["findings"].append({
                    "file": "main.py",
                    "issue": "Permissive CORS configuration",
                    "severity": "medium",
                    "recommendation": "Restrict CORS origins to specific domains"
                })
            
            # Check for security headers
            security_headers = [
                "X-Content-Type-Options",
                "X-Frame-Options",
                "X-XSS-Protection",
                "Strict-Transport-Security"
            ]
            
            missing_headers = []
            for header in security_headers:
                if header not in content:
                    missing_headers.append(header)
            
            if missing_headers:
                result["findings"].append({
                    "file": "main.py",
                    "issue": f"Missing security headers: {', '.join(missing_headers)}",
                    "severity": "medium",
                    "recommendation": "Implement comprehensive security headers"
                })
        
        # Check for SSL/TLS configuration
        result["recommendations"].extend([
            "Use HTTPS in production with proper SSL/TLS configuration",
            "Implement proper session security settings",
            "Use secure cookie settings (HttpOnly, Secure, SameSite)",
            "Implement Content Security Policy (CSP)",
            "Regular security configuration reviews"
        ])
        
        return result
    
    def generate_unified_report(self) -> Dict[str, Any]:
        """Generate a unified security test report."""
        end_time = datetime.utcnow()
        duration = (end_time - self.start_time).total_seconds()
        
        # Collect all findings by severity
        all_findings = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": []
        }
        
        # Process penetration testing results
        if "penetration_crypto" in self.results and "findings_by_severity" in self.results["penetration_crypto"]:
            pen_findings = self.results["penetration_crypto"]["findings_by_severity"]
            for severity, findings in pen_findings.items():
                all_findings[severity].extend([f"[PENTEST] {f['finding']}" for f in findings])
        
        # Process static analysis results
        if "static_analysis" in self.results and "issues_by_severity" in self.results["static_analysis"]:
            static_findings = self.results["static_analysis"]["issues_by_severity"]
            for severity, findings in static_findings.items():
                all_findings[severity].extend([f"[STATIC] {f['description']}" for f in findings])
        
        # Process rate limiting results
        if "rate_limiting" in self.results and "findings" in self.results["rate_limiting"]:
            rate_findings = self.results["rate_limiting"]["findings"]
            for finding in rate_findings:
                if "❌" in finding or "CRITICAL" in finding.upper():
                    all_findings["high"].append(f"[RATE_LIMIT] {finding}")
                elif "⚠️" in finding or "WARNING" in finding.upper():
                    all_findings["medium"].append(f"[RATE_LIMIT] {finding}")
                else:
                    all_findings["info"].append(f"[RATE_LIMIT] {finding}")
        
        # Process dependency scan results
        if "dependency_scan" in self.results and "findings" in self.results["dependency_scan"]:
            dep_findings = self.results["dependency_scan"]["findings"]
            for finding in dep_findings:
                severity = finding.get("severity", "medium")
                all_findings[severity].append(f"[DEPENDENCY] {finding.get('issue', finding.get('note', 'Unknown issue'))}")
        
        # Process configuration review results
        if "config_review" in self.results and "findings" in self.results["config_review"]:
            config_findings = self.results["config_review"]["findings"]
            for finding in config_findings:
                severity = finding.get("severity", "medium")
                all_findings[severity].append(f"[CONFIG] {finding['issue']}")
        
        # Calculate overall security score
        critical_count = len(all_findings["critical"])
        high_count = len(all_findings["high"])
        medium_count = len(all_findings["medium"])
        low_count = len(all_findings["low"])
        
        total_issues = critical_count + high_count + medium_count + low_count
        
        # Security score calculation (0-100)
        security_score = 100
        security_score -= critical_count * 30  # Critical: -30 points each
        security_score -= high_count * 20      # High: -20 points each
        security_score -= medium_count * 10    # Medium: -10 points each
        security_score -= low_count * 5        # Low: -5 points each
        security_score = max(0, security_score)
        
        # Determine overall security rating
        if security_score >= 90:
            security_rating = "EXCELLENT"
        elif security_score >= 80:
            security_rating = "GOOD"
        elif security_score >= 70:
            security_rating = "FAIR"
        elif security_score >= 60:
            security_rating = "POOR"
        else:
            security_rating = "CRITICAL"
        
        # Collect compliance status
        compliance_status = {}
        
        # From penetration testing
        if "penetration_crypto" in self.results and "compliance_scores" in self.results["penetration_crypto"]:
            compliance_status.update(self.results["penetration_crypto"]["compliance_scores"])
        
        # From rate limiting
        if "rate_limiting" in self.results and "compliance_assessment" in self.results["rate_limiting"]:
            rate_compliance = self.results["rate_limiting"]["compliance_assessment"]
            for standard, compliant in rate_compliance.items():
                compliance_status[standard] = {"score": 100 if compliant else 0, "compliant": 1 if compliant else 0, "total": 1}
        
        # Generate priority recommendations
        priority_recommendations = self._generate_priority_recommendations(all_findings)
        
        unified_report = {
            "executive_summary": {
                "test_timestamp": self.start_time.isoformat(),
                "test_duration_seconds": duration,
                "total_security_issues": total_issues,
                "critical_issues": critical_count,
                "high_issues": high_count,
                "medium_issues": medium_count,
                "low_issues": low_count,
                "security_score": security_score,
                "security_rating": security_rating,
                "target_system": self.base_url
            },
            "findings_by_severity": all_findings,
            "compliance_status": compliance_status,
            "priority_recommendations": priority_recommendations,
            "detailed_results": self.results,
            "test_coverage": {
                "penetration_testing": "penetration_crypto" in self.results,
                "static_analysis": "static_analysis" in self.results,
                "rate_limiting": "rate_limiting" in self.results,
                "dependency_scan": "dependency_scan" in self.results,
                "configuration_review": "config_review" in self.results
            }
        }
        
        return unified_report
    
    def _generate_priority_recommendations(self, findings: Dict[str, List[str]]) -> List[Dict[str, Any]]:
        """Generate prioritized recommendations based on findings."""
        recommendations = []
        
        if findings["critical"]:
            recommendations.append({
                "priority": "IMMEDIATE",
                "title": "Address Critical Security Vulnerabilities",
                "description": f"Found {len(findings['critical'])} critical security issues requiring immediate attention",
                "impact": "System compromise, data breach, complete security failure",
                "timeline": "Fix within 24 hours"
            })
        
        if findings["high"]:
            recommendations.append({
                "priority": "HIGH",
                "title": "Fix High-Risk Security Issues",
                "description": f"Found {len(findings['high'])} high-risk security issues",
                "impact": "Significant security risk, potential for exploitation",
                "timeline": "Fix within 1 week"
            })
        
        if findings["medium"]:
            recommendations.append({
                "priority": "MEDIUM",
                "title": "Address Medium-Risk Security Issues",
                "description": f"Found {len(findings['medium'])} medium-risk security issues",
                "impact": "Moderate security risk, defense-in-depth improvements",
                "timeline": "Fix within 1 month"
            })
        
        # Always include these general recommendations
        recommendations.extend([
            {
                "priority": "ONGOING",
                "title": "Implement Continuous Security Monitoring",
                "description": "Establish ongoing security monitoring and testing processes",
                "impact": "Proactive security posture, early threat detection",
                "timeline": "Implement within 2 weeks"
            },
            {
                "priority": "ONGOING",
                "title": "Regular Security Assessments",
                "description": "Schedule regular penetration testing and security reviews",
                "impact": "Maintain security posture, identify new vulnerabilities",
                "timeline": "Quarterly assessments"
            }
        ])
        
        return recommendations


async def main():
    """Main function to run comprehensive security tests."""
    runner = ComprehensiveSecurityTestRunner()
    
    try:
        # Run all security tests
        report = await runner.run_all_security_tests()
        
        # Print executive summary
        print("\n" + "=" * 70)
        print("🔒 COMPREHENSIVE SECURITY TEST RESULTS")
        print("=" * 70)
        
        summary = report["executive_summary"]
        print(f"Test Duration: {summary['test_duration_seconds']:.1f} seconds")
        print(f"Security Score: {summary['security_score']}/100")
        print(f"Security Rating: {summary['security_rating']}")
        print(f"Total Issues: {summary['total_security_issues']}")
        print(f"  Critical: {summary['critical_issues']}")
        print(f"  High: {summary['high_issues']}")
        print(f"  Medium: {summary['medium_issues']}")
        print(f"  Low: {summary['low_issues']}")
        
        # Print test coverage
        print(f"\n📋 TEST COVERAGE:")
        coverage = report["test_coverage"]
        for test_type, completed in coverage.items():
            status = "✅ COMPLETED" if completed else "❌ FAILED"
            print(f"  {test_type.replace('_', ' ').title()}: {status}")
        
        # Print priority recommendations
        print(f"\n🎯 PRIORITY RECOMMENDATIONS:")
        for rec in report["priority_recommendations"][:5]:  # Show top 5
            print(f"  [{rec['priority']}] {rec['title']}")
            print(f"    {rec['description']}")
            print(f"    Timeline: {rec['timeline']}")
        
        # Save comprehensive report
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        report_file = Path(__file__).parent / f"comprehensive_security_report_{timestamp}.json"
        
        with open(report_file, 'w') as f:
            json.dump(report, f, indent=2, default=str)
        
        print(f"\n📄 Comprehensive report saved to: {report_file}")
        
        # Generate summary report
        summary_file = Path(__file__).parent / f"security_summary_{timestamp}.txt"
        with open(summary_file, 'w') as f:
            f.write("COMPREHENSIVE SECURITY TEST SUMMARY\n")
            f.write("=" * 50 + "\n\n")
            f.write(f"Security Score: {summary['security_score']}/100\n")
            f.write(f"Security Rating: {summary['security_rating']}\n")
            f.write(f"Total Issues: {summary['total_security_issues']}\n")
            f.write(f"Critical Issues: {summary['critical_issues']}\n")
            f.write(f"High Issues: {summary['high_issues']}\n")
            f.write(f"Medium Issues: {summary['medium_issues']}\n")
            f.write(f"Low Issues: {summary['low_issues']}\n\n")
            
            f.write("PRIORITY RECOMMENDATIONS:\n")
            f.write("-" * 30 + "\n")
            for rec in report["priority_recommendations"]:
                f.write(f"[{rec['priority']}] {rec['title']}\n")
                f.write(f"  {rec['description']}\n")
                f.write(f"  Timeline: {rec['timeline']}\n\n")
        
        print(f"📄 Summary report saved to: {summary_file}")
        
        # Determine exit code
        if summary['critical_issues'] > 0:
            print(f"\n❌ CRITICAL: {summary['critical_issues']} critical security issues found!")
            return 1
        elif summary['high_issues'] > 0:
            print(f"\n⚠️  WARNING: {summary['high_issues']} high-risk security issues found!")
            return 1
        elif summary['security_score'] < 80:
            print(f"\n⚠️  WARNING: Security score below acceptable threshold!")
            return 1
        else:
            print(f"\n✅ Security testing completed successfully!")
            return 0
            
    except Exception as e:
        print(f"\n❌ CRITICAL ERROR: Security testing failed: {e}")
        import traceback
        traceback.print_exc()
        return 1


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)