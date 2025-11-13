#!/usr/bin/env python3
"""
Production-Quality Template Compliance Checker
==============================================

Enterprise-grade compliance checker using YAML policy templates.
Supports multiple check types with comprehensive reporting.

Requirements:
    pip install ciscoconfparse2 pyyaml

Usage:
    python template_compliance_checker_v2.py config.txt
    python template_compliance_checker_v2.py config.txt --policy custom_policy.yaml
    python template_compliance_checker_v2.py config.txt --format json
    python template_compliance_checker_v2.py config.txt --output report.html
    python template_compliance_checker_v2.py config.txt --verbose

Version: 2.0 (Production Quality)
"""

from ciscoconfparse2 import CiscoConfParse
import yaml
import sys
import json
import csv
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Any
import argparse
import re


class ProductionComplianceChecker:
    """Production-quality template-driven compliance checker"""
    
    def __init__(self, config_file: str, policy_file: str = None, verbose: bool = False):
        """
        Initialize checker with config and policy files
        
        Args:
            config_file: Path to device configuration file
            policy_file: Path to YAML policy template (optional)
            verbose: Enable verbose output
        """
        self.config_file = config_file
        self.verbose = verbose
        
        # Auto-detect syntax from policy or default to IOS
        if policy_file and Path(policy_file).exists():
            with open(policy_file, 'r') as f:
                temp_policy = yaml.safe_load(f)
                syntax = temp_policy.get('metadata', {}).get('syntax', 'ios')
        else:
            syntax = 'ios'
        
        self.parse = CiscoConfParse(config_file, syntax=syntax)
        
        # Load policy template
        if policy_file is None:
            policy_file = Path(__file__).parent / "compliance_policy.yaml"
        
        if not Path(policy_file).exists():
            raise FileNotFoundError(f"Policy file not found: {policy_file}")
        
        with open(policy_file, 'r') as f:
            self.policy = yaml.safe_load(f)
        
        self.results = []
        self.passed_count = 0
        self.failed_count = 0
        self.warning_count = 0
        self.info_count = 0
        self.error_count = 0
        self.total_score = 0
        self.max_score = 0
        self.device_info = self._extract_device_info()
        
    def _extract_device_info(self) -> Dict[str, str]:
        """Extract device information from configuration"""
        info = {
            'hostname': 'Unknown',
            'version': 'Unknown',
            'platform': 'Unknown'
        }
        
        # Extract hostname
        hostname_objs = self.parse.find_objects(r'^hostname')
        if hostname_objs:
            parts = hostname_objs[0].text.split()
            if len(parts) > 1:
                info['hostname'] = parts[1]
        
        # Try to extract version info
        version_objs = self.parse.find_objects(r'^version')
        if version_objs:
            info['version'] = version_objs[0].text
        
        return info
    
    def check_presence(self, check: Dict) -> Tuple[str, str]:
        """Check if a pattern is present in config"""
        pattern = check['pattern']
        objs = self.parse.find_objects(pattern)
        
        if objs:
            return ('PASS', f'Found: {objs[0].text}')
        else:
            return ('FAIL', f'Required configuration not found: {pattern}')
    
    def check_absence(self, check: Dict) -> Tuple[str, str]:
        """Check if a pattern is absent from config"""
        pattern = check['pattern']
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('PASS', 'Insecure configuration correctly absent')
        else:
            return ('FAIL', f'Insecure configuration found: {objs[0].text}')
    
    def check_value(self, check: Dict) -> Tuple[str, str]:
        """Check if a specific value matches expected value"""
        pattern = check['pattern']
        expected_value = check.get('expected_value', '')
        comparison = check.get('comparison', 'equals')
        
        objs = self.parse.find_objects(pattern)
        
        if not objs:
            return ('FAIL', f'Configuration not found: {pattern}')
        
        config_line = objs[0].text
        # Extract value from config line
        match = re.search(r'\d+', config_line)
        if not match:
            return ('FAIL', f'No numeric value found in: {config_line}')
        
        actual_value = int(match.group())
        expected = int(expected_value)
        
        if comparison == 'equals':
            if actual_value == expected:
                return ('PASS', f'Value matches: {actual_value}')
            else:
                return ('FAIL', f'Value mismatch: {actual_value} (expected: {expected})')
        elif comparison == 'greater_than':
            if actual_value > expected:
                return ('PASS', f'Value {actual_value} > {expected}')
            else:
                return ('FAIL', f'Value {actual_value} not > {expected}')
        elif comparison == 'less_than':
            if actual_value < expected:
                return ('PASS', f'Value {actual_value} < {expected}')
            else:
                return ('FAIL', f'Value {actual_value} not < {expected}')
        elif comparison == 'range':
            min_val = int(check.get('min_value', 0))
            max_val = int(check.get('max_value', 999999))
            if min_val <= actual_value <= max_val:
                return ('PASS', f'Value {actual_value} within range [{min_val}, {max_val}]')
            else:
                return ('FAIL', f'Value {actual_value} outside range [{min_val}, {max_val}]')
        
        return ('FAIL', f'Unknown comparison type: {comparison}')
    
    def check_vty_lines(self, check: Dict) -> Tuple[str, str]:
        """Check VTY line configurations"""
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        child_not_pattern = check.get('child_not_pattern', None)
        
        vty_lines = self.parse.find_objects(parent_pattern)
        
        if not vty_lines:
            return ('WARN', 'No VTY lines found')
        
        failed_lines = []
        for vty in vty_lines:
            # Check for required child pattern
            children = vty.re_search_children(child_pattern)
            
            if not children:
                failed_lines.append(f'{vty.text}: missing {child_pattern}')
                continue
            
            # Check for forbidden pattern if specified
            if child_not_pattern:
                bad_children = vty.re_search_children(child_not_pattern)
                if bad_children:
                    failed_lines.append(f'{vty.text}: found {child_not_pattern}')
        
        if failed_lines:
            return ('FAIL', '; '.join(failed_lines))
        else:
            return ('PASS', f'{len(vty_lines)} VTY line(s) configured correctly')
    
    def check_console_line(self, check: Dict) -> Tuple[str, str]:
        """Check console line configuration"""
        parent_pattern = check['parent_pattern']
        child_pattern = check['child_pattern']
        
        console_lines = self.parse.find_objects(parent_pattern)
        
        if not console_lines:
            return ('WARN', 'No console lines found')
        
        for console in console_lines:
            children = console.re_search_children(child_pattern)
            if not children:
                return ('FAIL', f'{console.text}: missing {child_pattern}')
        
        return ('PASS', 'Console configured correctly')
    
    def check_interface(self, check: Dict) -> Tuple[str, str]:
        """Check interface configurations"""
        interface_pattern = check.get('interface_pattern')
        interface_not_pattern = check.get('interface_not_pattern')
        
        interfaces = self.parse.find_objects(r'^interface')
        
        # Skip types specified in policy
        skip_types = check.get('skip_types', ['Loopback', 'Null'])
        skip_pattern = '|'.join(skip_types)
        
        active_interfaces = [
            intf for intf in interfaces 
            if not re.search(skip_pattern, intf.text, re.IGNORECASE)
        ]
        
        if not active_interfaces:
            return ('WARN', 'No active interfaces found')
        
        failed_interfaces = []
        
        for intf in active_interfaces:
            if interface_pattern:
                # Check for required pattern
                children = intf.re_search_children(interface_pattern)
                if not children:
                    failed_interfaces.append(intf.text)
            
            if interface_not_pattern:
                # Check for forbidden pattern
                children = intf.re_search_children(interface_not_pattern)
                if children:
                    failed_interfaces.append(f'{intf.text}: {children[0].text}')
        
        if failed_interfaces:
            count = len(failed_interfaces)
            sample = ', '.join(failed_interfaces[:3])
            suffix = '...' if count > 3 else ''
            return ('FAIL', f'{count} interface(s) failed: {sample}{suffix}')
        else:
            return ('PASS', f'{len(active_interfaces)} interface(s) configured correctly')
    
    def check_interface_description(self, check: Dict) -> Tuple[str, str]:
        """Check if interfaces have descriptions"""
        interfaces = self.parse.find_objects(r'^interface')
        
        interfaces_without_desc = []
        
        for intf in interfaces:
            # Skip Loopback and Null interfaces
            if re.search(r'Loopback|Null', intf.text):
                continue
            
            # Check if this interface has a description
            description = intf.re_search_children(r'description')
            
            if not description:
                interfaces_without_desc.append(intf.text)
        
        if interfaces_without_desc:
            return ('WARN', f'{len(interfaces_without_desc)} interface(s) missing descriptions')
        else:
            return ('PASS', 'All interfaces have descriptions')
    
    def execute_check(self, check: Dict) -> Dict:
        """Execute a single compliance check"""
        check_type = check.get('check_type', 'unknown')
        
        # Route to appropriate check method
        check_methods = {
            'presence': self.check_presence,
            'absence': self.check_absence,
            'value': self.check_value,
            'vty_lines': self.check_vty_lines,
            'vty_check': self.check_vty_lines,  # Alias
            'console_line': self.check_console_line,
            'console_check': self.check_console_line,  # Alias
            'interface': self.check_interface,
            'interface_check': self.check_interface,  # Alias
            'interface_description': self.check_interface_description,
        }
        
        if check_type not in check_methods:
            status = 'ERROR'
            message = f'Unknown check type: {check_type}'
        else:
            try:
                status, message = check_methods[check_type](check)
            except Exception as e:
                status = 'ERROR'
                message = f'Check failed with error: {str(e)}'
                if self.verbose:
                    import traceback
                    print(f"\nERROR in check {check.get('id', 'unknown')}: {e}")
                    traceback.print_exc()
        
        # Calculate score
        severity = check.get('severity', 'MEDIUM')
        
        # Get weight from policy or use defaults
        if 'scoring' in self.policy and 'weights' in self.policy['scoring']:
            weights = self.policy['scoring']['weights']
        else:
            weights = {'CRITICAL': 10, 'HIGH': 7, 'MEDIUM': 5, 'LOW': 3}
        
        weight = weights.get(severity, 5)
        
        if status == 'PASS':
            score = weight
            self.passed_count += 1
        elif status == 'FAIL':
            score = 0
            self.failed_count += 1
        elif status == 'WARN':
            score = weight // 2
            self.warning_count += 1
        elif status == 'INFO':
            score = weight  # Don't penalize for N/A checks
            self.info_count += 1
        else:  # ERROR
            score = 0
            self.error_count += 1
        
        self.total_score += score
        self.max_score += weight
        
        result = {
            'id': check.get('id', 'UNKNOWN'),
            'name': check.get('name', 'Unnamed Check'),
            'category': check.get('category', 'General'),
            'severity': severity,
            'status': status,
            'message': message,
            'remediation': check.get('remediation', 'No remediation guidance provided'),
            'reference': check.get('reference', 'No reference provided'),
            'score': score,
            'max_score': weight
        }
        
        return result
    
    def run_all_checks(self) -> List[Dict]:
        """Run all compliance checks from policy"""
        print(f"\n{'='*80}")
        print(f"🔒 Production Compliance Checker v2.0")
        print(f"{'='*80}")
        print(f"Device:     {self.device_info['hostname']}")
        print(f"Config:     {Path(self.config_file).name}")
        print(f"Policy:     {self.policy['metadata']['policy_name']} v{self.policy['metadata']['version']}")
        print(f"Scan Time:  {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{'='*80}\n")
        
        # Get all check categories from policy
        check_categories = []
        for key in self.policy.keys():
            if key not in ['metadata', 'scoring'] and isinstance(self.policy[key], list):
                check_categories.append((key, self.policy[key]))
        
        # Run checks for each category
        for category_key, checks in check_categories:
            category_name = category_key.replace('_', ' ').title()
            print(f"📋 Running {category_name} checks ({len(checks)} checks)...")
            
            for check in checks:
                result = self.execute_check(check)
                self.results.append(result)
                
                # Print real-time status if verbose
                if self.verbose:
                    status_icon = {'PASS': '✅', 'FAIL': '❌', 'WARN': '⚠️', 'INFO': 'ℹ️', 'ERROR': '🔴'}
                    icon = status_icon.get(result['status'], '?')
                    print(f"  {icon} [{result['id']}] {result['name']}: {result['status']}")
        
        print(f"\n{'='*80}")
        print(f"✅ Compliance scan completed")
        print(f"{'='*80}\n")
        
        return self.results
    
    def get_grade(self) -> str:
        """Calculate letter grade based on score"""
        if self.max_score == 0:
            return 'N/A'
        
        percentage = (self.total_score / self.max_score) * 100
        
        # Get thresholds from policy or use defaults
        if 'scoring' in self.policy and 'thresholds' in self.policy['scoring']:
            thresholds = self.policy['scoring']['thresholds']
        else:
            thresholds = {'excellent': 90, 'good': 80, 'fair': 70, 'poor': 60}
        
        if percentage >= thresholds.get('excellent', 90):
            return 'A'
        elif percentage >= thresholds.get('good', 80):
            return 'B'
        elif percentage >= thresholds.get('fair', 70):
            return 'C'
        elif percentage >= thresholds.get('poor', 60):
            return 'D'
        else:
            return 'F'
    
    def display_results(self):
        """Display comprehensive check results"""
        
        # Group by status
        failed = [r for r in self.results if r['status'] == 'FAIL']
        warned = [r for r in self.results if r['status'] == 'WARN']
        errors = [r for r in self.results if r['status'] == 'ERROR']
        passed = [r for r in self.results if r['status'] == 'PASS']
        
        # Display errors first if any
        if errors:
            print(f"\n{'='*80}")
            print("🔴 CHECK ERRORS (Configuration Issues)")
            print(f"{'='*80}")
            self._print_detailed_results(errors)
        
        # Display failed checks (most important)
        if failed:
            print(f"\n{'='*80}")
            print("❌ FAILED CHECKS (Require Immediate Attention)")
            print(f"{'='*80}")
            self._print_detailed_results(failed)
        
        # Display warnings
        if warned:
            print(f"\n{'='*80}")
            print("⚠️  WARNINGS (Recommended Improvements)")
            print(f"{'='*80}")
            self._print_detailed_results(warned)
        
        # Display summary
        print(f"\n{'='*80}")
        print("📊 COMPLIANCE SUMMARY")
        print(f"{'='*80}")
        
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        grade = self.get_grade()
        
        # Grade with color coding
        grade_colors = {
            'A': '🟢', 'B': '🟡', 'C': '🟠', 'D': '🔴', 'F': '🔴'
        }
        grade_icon = grade_colors.get(grade, '⚪')
        
        print(f"\nOverall Score: {self.total_score}/{self.max_score} ({percentage:.1f}%)")
        print(f"Final Grade:   {grade_icon} {grade}")
        
        print(f"\n{'Status':<20} {'Count':<10} {'Percentage'}")
        print(f"{'-'*50}")
        
        total_checks = len(self.results)
        if total_checks > 0:
            print(f"{'✅ Passed':<20} {self.passed_count:<10} {(self.passed_count/total_checks*100):.1f}%")
            print(f"{'❌ Failed':<20} {self.failed_count:<10} {(self.failed_count/total_checks*100):.1f}%")
            print(f"{'⚠️  Warnings':<20} {self.warning_count:<10} {(self.warning_count/total_checks*100):.1f}%")
            if self.error_count > 0:
                print(f"{'🔴 Errors':<20} {self.error_count:<10} {(self.error_count/total_checks*100):.1f}%")
            print(f"{'-'*50}")
            print(f"{'Total':<20} {total_checks:<10} 100.0%")
        
        # Severity breakdown
        print(f"\n{'Severity':<20} {'Failed':<10} {'Warned':<10} {'Passed':<10}")
        print(f"{'-'*50}")
        
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            sev_results = [r for r in self.results if r['severity'] == severity]
            if sev_results:
                sev_failed = len([r for r in sev_results if r['status'] == 'FAIL'])
                sev_warned = len([r for r in sev_results if r['status'] == 'WARN'])
                sev_passed = len([r for r in sev_results if r['status'] == 'PASS'])
                print(f"{severity:<20} {sev_failed:<10} {sev_warned:<10} {sev_passed:<10}")
        
        # Category breakdown
        categories = {}
        for result in self.results:
            cat = result['category']
            if cat not in categories:
                categories[cat] = {'passed': 0, 'failed': 0, 'warned': 0, 'total': 0}
            
            categories[cat]['total'] += 1
            if result['status'] == 'PASS':
                categories[cat]['passed'] += 1
            elif result['status'] == 'FAIL':
                categories[cat]['failed'] += 1
            elif result['status'] == 'WARN':
                categories[cat]['warned'] += 1
        
        if categories:
            print(f"\n{'Category':<25} {'Pass':<8} {'Fail':<8} {'Warn':<8} {'%':<8}")
            print(f"{'-'*60}")
            
            for cat, stats in sorted(categories.items()):
                pct = (stats['passed'] / stats['total'] * 100) if stats['total'] > 0 else 0
                print(f"{cat:<25} {stats['passed']:<8} {stats['failed']:<8} {stats['warned']:<8} {pct:.1f}%")
        
        print(f"\n{'='*80}\n")
    
    def _print_detailed_results(self, results: List[Dict]):
        """Print detailed results with remediation"""
        for idx, result in enumerate(results, 1):
            status_icon = {
                'PASS': '✅',
                'FAIL': '❌',
                'WARN': '⚠️',
                'INFO': 'ℹ️',
                'ERROR': '🔴'
            }.get(result['status'], '?')
            
            print(f"\n{idx}. {status_icon} [{result['id']}] {result['name']}")
            print(f"   Category:   {result['category']}")
            print(f"   Severity:   {result['severity']}")
            print(f"   Status:     {result['status']}")
            print(f"   Message:    {result['message']}")
            
            if result['status'] in ['FAIL', 'WARN', 'ERROR']:
                print(f"\n   📝 Remediation:")
                # Format remediation with proper indentation
                remediation_lines = result['remediation'].split('\n')
                for line in remediation_lines:
                    print(f"      {line}")
                
                if result['reference'] and result['reference'] != 'No reference provided':
                    print(f"\n   📚 Reference: {result['reference']}")
            
            print(f"   {'-'*76}")
    
    def export_html(self, output_file: str):
        """Export results to HTML report"""
        
        html_template = """<!DOCTYPE html>
<html>
<head>
    <title>Compliance Report</title>
    <style>
        body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 20px; background-color: #f5f5f5; }}
        .header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 30px; border-radius: 10px; box-shadow: 0 4px 6px rgba(0,0,0,0.1); }}
        .header h1 {{ margin: 0; font-size: 32px; }}
        .header p {{ margin: 5px 0; opacity: 0.9; }}
        .summary {{ background-color: white; padding: 25px; margin: 20px 0; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .grade {{ font-size: 72px; font-weight: bold; color: {grade_color}; text-align: center; margin: 20px 0; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 15px; margin: 20px 0; }}
        .stat-box {{ background-color: #f8f9fa; padding: 20px; border-radius: 8px; text-align: center; border-left: 4px solid #667eea; }}
        .stat-box h3 {{ margin: 0 0 10px 0; color: #495057; font-size: 14px; text-transform: uppercase; }}
        .stat-box .number {{ font-size: 32px; font-weight: bold; color: #212529; }}
        .section {{ background-color: white; padding: 25px; margin: 20px 0; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .section h2 {{ margin-top: 0; color: #495057; border-bottom: 2px solid #e9ecef; padding-bottom: 10px; }}
        .check-item {{ background-color: #f8f9fa; padding: 20px; margin: 15px 0; border-radius: 8px; border-left: 4px solid #dc3545; }}
        .check-item.warn {{ border-left-color: #ffc107; }}
        .check-item.error {{ border-left-color: #dc3545; }}
        .check-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .check-title {{ font-weight: bold; font-size: 16px; color: #212529; }}
        .badge {{ padding: 5px 10px; border-radius: 4px; font-size: 12px; font-weight: bold; }}
        .badge-critical {{ background-color: #dc3545; color: white; }}
        .badge-high {{ background-color: #fd7e14; color: white; }}
        .badge-medium {{ background-color: #ffc107; color: #212529; }}
        .badge-low {{ background-color: #6c757d; color: white; }}
        .check-message {{ color: #495057; margin: 10px 0; }}
        .remediation {{ background-color: white; padding: 15px; margin-top: 10px; border-radius: 4px; font-family: 'Courier New', monospace; font-size: 13px; white-space: pre-wrap; border: 1px solid #dee2e6; }}
        .reference {{ color: #6c757d; font-size: 12px; margin-top: 10px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 15px; }}
        th {{ background-color: #495057; color: white; padding: 12px; text-align: left; font-weight: 600; }}
        td {{ padding: 12px; border-bottom: 1px solid #dee2e6; }}
        tr:hover {{ background-color: #f8f9fa; }}
        .severity-breakdown {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin: 20px 0; }}
        .severity-card {{ background-color: #f8f9fa; padding: 15px; border-radius: 8px; text-align: center; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🔒 Security Compliance Report</h1>
        <p><strong>Device:</strong> {hostname}</p>
        <p><strong>Configuration:</strong> {config_file}</p>
        <p><strong>Policy:</strong> {policy_name} v{policy_version}</p>
        <p><strong>Generated:</strong> {timestamp}</p>
    </div>
    
    <div class="summary">
        <h2>Overall Compliance Score</h2>
        <div class="grade">{grade}</div>
        <p style="text-align: center; font-size: 18px;"><strong>{score}/{max_score}</strong> points ({percentage:.1f}%)</p>
        
        <div class="stats">
            <div class="stat-box">
                <h3>Total Checks</h3>
                <div class="number">{total}</div>
            </div>
            <div class="stat-box" style="border-left-color: #28a745;">
                <h3>Passed</h3>
                <div class="number" style="color: #28a745;">{passed}</div>
                <div style="color: #6c757d;">{passed_pct:.1f}%</div>
            </div>
            <div class="stat-box" style="border-left-color: #dc3545;">
                <h3>Failed</h3>
                <div class="number" style="color: #dc3545;">{failed}</div>
                <div style="color: #6c757d;">{failed_pct:.1f}%</div>
            </div>
            <div class="stat-box" style="border-left-color: #ffc107;">
                <h3>Warnings</h3>
                <div class="number" style="color: #ffc107;">{warned}</div>
                <div style="color: #6c757d;">{warned_pct:.1f}%</div>
            </div>
        </div>
    </div>
    
    <div class="section">
        <h2>Severity Breakdown</h2>
        <table>
            <tr>
                <th>Severity</th>
                <th>Failed</th>
                <th>Warned</th>
                <th>Passed</th>
                <th>Total</th>
            </tr>
            {severity_rows}
        </table>
    </div>
    
    {failed_section}
    {warning_section}
    
    <div class="section">
        <h2>✅ Passed Checks</h2>
        <p>{passed} checks passed successfully</p>
    </div>
    
    <div style="text-align: center; color: #6c757d; padding: 20px; font-size: 12px;">
        <p>Generated by Production Compliance Checker v2.0</p>
        <p>{timestamp}</p>
    </div>
</body>
</html>"""
        
        def format_failed_section(checks, title, section_class):
            if not checks:
                return ""
            
            html = f'<div class="section"><h2>{title}</h2>'
            
            for check in checks:
                severity_class = f"badge-{check['severity'].lower()}"
                html += f'''
                <div class="check-item {section_class}">
                    <div class="check-header">
                        <div class="check-title">[{check['id']}] {check['name']}</div>
                        <span class="badge {severity_class}">{check['severity']}</span>
                    </div>
                    <div class="check-message"><strong>Issue:</strong> {check['message']}</div>
                    <div class="remediation"><strong>Remediation:</strong><br>{check['remediation']}</div>
                    <div class="reference"><strong>Reference:</strong> {check['reference']}</div>
                </div>
                '''
            
            html += '</div>'
            return html
        
        failed = [r for r in self.results if r['status'] == 'FAIL']
        warned = [r for r in self.results if r['status'] == 'WARN']
        
        # Generate severity rows
        severity_rows = ""
        for severity in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
            sev_results = [r for r in self.results if r['severity'] == severity]
            if sev_results:
                sev_failed = len([r for r in sev_results if r['status'] == 'FAIL'])
                sev_warned = len([r for r in sev_results if r['status'] == 'WARN'])
                sev_passed = len([r for r in sev_results if r['status'] == 'PASS'])
                sev_total = len(sev_results)
                severity_rows += f'''
                <tr>
                    <td><strong>{severity}</strong></td>
                    <td>{sev_failed}</td>
                    <td>{sev_warned}</td>
                    <td>{sev_passed}</td>
                    <td>{sev_total}</td>
                </tr>
                '''
        
        grade = self.get_grade()
        grade_colors = {'A': '#28a745', 'B': '#5cb85c', 'C': '#ffc107', 'D': '#fd7e14', 'F': '#dc3545'}
        
        total = len(self.results)
        percentage = (self.total_score / self.max_score * 100) if self.max_score > 0 else 0
        
        html_content = html_template.format(
            hostname=self.device_info['hostname'],
            config_file=Path(self.config_file).name,
            policy_name=self.policy['metadata']['policy_name'],
            policy_version=self.policy['metadata']['version'],
            timestamp=datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            grade=grade,
            grade_color=grade_colors.get(grade, '#6c757d'),
            score=self.total_score,
            max_score=self.max_score,
            percentage=percentage,
            total=total,
            passed=self.passed_count,
            passed_pct=(self.passed_count/total*100) if total > 0 else 0,
            failed=self.failed_count,
            failed_pct=(self.failed_count/total*100) if total > 0 else 0,
            warned=self.warning_count,
            warned_pct=(self.warning_count/total*100) if total > 0 else 0,
            severity_rows=severity_rows,
            failed_section=format_failed_section(failed, "❌ Failed Checks (Require Immediate Attention)", "error"),
            warning_section=format_failed_section(warned, "⚠️  Warning Checks (Recommended Improvements)", "warn")
        )
        
        with open(output_file, 'w') as f:
            f.write(html_content)
        
        print(f"✅ HTML report exported to: {output_file}")
    
    def export_json(self, output_file: str):
        """Export results to JSON"""
        
        output = {
            'metadata': {
                'device': self.device_info['hostname'],
                'config_file': str(self.config_file),
                'policy': self.policy['metadata'],
                'timestamp': datetime.now().isoformat(),
                'checker_version': '2.0'
            },
            'summary': {
                'score': self.total_score,
                'max_score': self.max_score,
                'percentage': (self.total_score / self.max_score * 100) if self.max_score > 0 else 0,
                'grade': self.get_grade(),
                'passed': self.passed_count,
                'failed': self.failed_count,
                'warnings': self.warning_count,
                'errors': self.error_count,
                'total': len(self.results)
            },
            'results': self.results
        }
        
        with open(output_file, 'w') as f:
            json.dump(output, f, indent=2)
        
        print(f"✅ JSON report exported to: {output_file}")
    
    def export_csv(self, output_file: str):
        """Export results to CSV"""
        
        with open(output_file, 'w', newline='') as f:
            fieldnames = ['id', 'name', 'category', 'severity', 'status', 'message', 'score', 'max_score', 'remediation', 'reference']
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            
            writer.writeheader()
            for result in self.results:
                writer.writerow(result)
        
        print(f"✅ CSV report exported to: {output_file}")


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Production-Quality Template Compliance Checker v2.0',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic console output
  python template_compliance_checker_v2.py config.txt
  
  # Use custom policy
  python template_compliance_checker_v2.py config.txt --policy custom_policy.yaml
  
  # Verbose output (show each check as it runs)
  python template_compliance_checker_v2.py config.txt --verbose
  
  # Generate HTML report
  python template_compliance_checker_v2.py config.txt --format html --output report.html
  
  # Generate multiple formats
  python template_compliance_checker_v2.py config.txt --format json --output results.json
        """
    )
    
    parser.add_argument('config_file', help='Device configuration file')
    parser.add_argument('--policy', help='YAML policy template file', default=None)
    parser.add_argument('--format', choices=['console', 'html', 'json', 'csv'], 
                       default='console', help='Output format')
    parser.add_argument('--output', help='Output file path', default=None)
    parser.add_argument('--verbose', action='store_true', help='Enable verbose output')
    
    args = parser.parse_args()
    
    # Check if config file exists
    if not Path(args.config_file).exists():
        print(f"❌ Error: File '{args.config_file}' not found")
        sys.exit(1)
    
    try:
        # Run compliance checks
        checker = ProductionComplianceChecker(args.config_file, args.policy, args.verbose)
        checker.run_all_checks()
        
        # Display results to console (always)
        checker.display_results()
        
        # Export to requested format
        timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base_name = Path(args.config_file).stem
        
        if args.format == 'html':
            output_file = args.output or f"{base_name}_compliance_{timestamp}.html"
            checker.export_html(output_file)
        elif args.format == 'json':
            output_file = args.output or f"{base_name}_compliance_{timestamp}.json"
            checker.export_json(output_file)
        elif args.format == 'csv':
            output_file = args.output or f"{base_name}_compliance_{timestamp}.csv"
            checker.export_csv(output_file)
        
        # Exit with appropriate code
        if checker.failed_count > 0 or checker.error_count > 0:
            sys.exit(1)
        else:
            sys.exit(0)
    
    except FileNotFoundError as e:
        print(f"❌ Error: {e}")
        sys.exit(1)
    except Exception as e:
        print(f"❌ Fatal error: {e}")
        if args.verbose:
            import traceback
            traceback.print_exc()
        sys.exit(2)


if __name__ == '__main__':
    main()
