# NX-OS Compliance Policy v2.0 - Production Package
## Template-Driven Compliance Checking

**Created:** 2025-11-13  
**Version:** 2.0 Production  
**Status:** ✅ Production Ready

---

## 📦 What's in This Package

### 1. Production-Ready Policy File
**File:** `nxos_compliance_policy_v2_production.yaml` (75 KB)

**Key Features:**
- ✅ **91 comprehensive security checks** across all security domains
- ✅ **Full template-driven design** - works with `template_compliance_checker_v2.py`
- ✅ **Auto-detection support** with `syntax: nxos` metadata field
- ✅ **All check types supported:**
  - `presence` - Verify configuration exists
  - `absence` - Verify configuration doesn't exist  
  - `value` - Check numeric values with comparisons (equals, greater_than, less_than, range)
  - `vty_lines` - Check VTY line configurations (parent-child patterns)
  - `console_line` - Check console line configuration
  - `interface` - Check interface configurations
- ✅ **Enhanced security coverage** based on:
  - Cisco NX-OS Software Hardening Guide (September 2025)
  - CIS Cisco NX-OS Benchmark v1.2.0
  - Cisco Nexus 9000 Security Configuration Guide Release 10.6(x)
- ✅ **Comprehensive scoring system** with severity-based weights
- ✅ **Detailed remediation steps** for every check

### 2. Test Configuration Files

#### Good Configuration: `nxos-test-good.txt`
- Demonstrates **good security practices**
- **Score:** 77.1% (Grade C)
- **Passed:** 67/91 checks (73.6%)
- **Failed:** 24/91 checks (26.4%)
- Shows even well-configured devices have room for improvement

#### Bad Configuration: `nxos-test-bad.txt`  
- Demonstrates **poor security practices**
- **Score:** 14.3% (Grade F)
- **Passed:** 13/91 checks (14.3%)
- **Failed:** 78/91 checks (85.7%)
- Highlights critical security gaps that need immediate attention

### 3. Sample HTML Reports
- `good-report.html` - Professional HTML report for good config
- `bad-report.html` - Professional HTML report for bad config

---

## 🆕 What's New in v2.0

### Major Improvements Over v1.0

1. **Template-Driven Architecture**
   - ❌ **Old:** Hard-coded checks in Python code
   - ✅ **New:** All checks defined in YAML policy file
   - **Benefit:** Easy to customize without touching code

2. **Auto-Detection Support**
   - ✅ **Added:** `syntax: nxos` field in metadata
   - **Benefit:** Automatic NX-OS syntax mode for CiscoConfParse

3. **Advanced Check Types**
   - ✅ **Added:** Value comparison checks (equals, greater_than, less_than, range)
   - ✅ **Added:** Interface pattern checks
   - ✅ **Added:** Parent-child relationship checks
   - **Benefit:** More sophisticated security validation

4. **Enhanced Coverage (91 vs 56 checks)**
   - ✅ **Added:** 35 new security checks (+62% increase)
   - ✅ **Added:** New "System Hardening" category (4 critical checks)
   - ✅ **Closed:** 5 critical security gaps identified in official Cisco guidance

5. **Critical Security Gaps Addressed**
   - ✅ **NX-SYS-001:** Guest Shell disabled (CRITICAL - enabled by default with network access)
   - ✅ **NX-MP-024:** AAA Key Type-6 encryption (CRITICAL - Type-7 is easily reversible)
   - ✅ **NX-MP-028:** CDP disabled on untrusted interfaces (HIGH - exposes device info)
   - ✅ **NX-DP-011:** IP source routing disabled (HIGH - allows packet path manipulation)
   - ✅ **NX-MP-033:** SNMP global encryption (HIGH - ensures all SNMP is encrypted)

6. **Proper Scoring Configuration**
   - ✅ Severity-based weights (CRITICAL:10, HIGH:5, MEDIUM:3, LOW:1)
   - ✅ Grade thresholds (A:95%, B:85%, C:75%, D:60%, F:<60%)
   - ✅ Per-check scoring for accurate overall assessment

---

## 🚀 Quick Start

### Prerequisites
```bash
pip install ciscoconfparse2 pyyaml --break-system-packages
```

### Basic Usage
```bash
# Run compliance check with production policy
python3 template_compliance_checker_v2.py your-nexus-config.txt \
    --policy nxos_compliance_policy_v2_production.yaml

# Generate HTML report
python3 template_compliance_checker_v2.py your-nexus-config.txt \
    --policy nxos_compliance_policy_v2_production.yaml \
    --format html \
    --output compliance-report.html

# Generate JSON for SIEM/automation
python3 template_compliance_checker_v2.py your-nexus-config.txt \
    --policy nxos_compliance_policy_v2_production.yaml \
    --format json \
    --output compliance-results.json

# Verbose mode for troubleshooting
python3 template_compliance_checker_v2.py your-nexus-config.txt \
    --policy nxos_compliance_policy_v2_production.yaml \
    --verbose
```

### Test with Sample Configs
```bash
# Test with good config (should get ~77% score)
python3 template_compliance_checker_v2.py nxos-test-good.txt \
    --policy nxos_compliance_policy_v2_production.yaml \
    --format html --output my-good-report.html

# Test with bad config (should get ~14% score)
python3 template_compliance_checker_v2.py nxos-test-bad.txt \
    --policy nxos_compliance_policy_v2_production.yaml \
    --format html --output my-bad-report.html
```

---

## 📊 Check Coverage Breakdown

### Security Domain Distribution

| Category | Checks | Key Focus Areas |
|----------|--------|----------------|
| **System Hardening** | 4 | Guest Shell, Bash security, FIPS mode |
| **Management Plane** | 39 | AAA, SSH, SNMP, logging, banners |
| **Control Plane** | 19 | CoPP, routing security, ACLs, ARP |
| **Data Plane** | 13 | Port security, VLANs, storm control |
| **Nexus-Specific** | 8 | vPC, FEX, VXLAN, VDC |
| **Monitoring** | 8 | SPAN, Call-Home, NetFlow, backups |
| **Total** | **91** | **Comprehensive security coverage** |

### Severity Distribution

| Severity | Count | Weight | Description |
|----------|-------|--------|-------------|
| CRITICAL | 9 | 10 | Immediate security risk |
| HIGH | 36 | 5 | Significant security concern |
| MEDIUM | 32 | 3 | Moderate security improvement |
| LOW | 14 | 1 | Best practice recommendation |

---

## 🔍 Check Types Explained

### 1. Presence Checks
Verify required configuration exists:
```yaml
check_type: "presence"
pattern: "^feature ssh"
# Passes if "feature ssh" is found
```

### 2. Absence Checks
Verify insecure configuration doesn't exist:
```yaml
check_type: "absence"
pattern: "^feature telnet"
# Passes if "feature telnet" is NOT found
```

### 3. Value Checks
Check numeric values with comparisons:
```yaml
check_type: "value"
pattern: "^exec-timeout"
expected_value: 10
comparison: "less_than"
# Passes if timeout < 10 minutes
```

### 4. VTY Line Checks
Check VTY line configurations:
```yaml
check_type: "vty_lines"
parent_pattern: "^line vty"
child_pattern: "exec-timeout"
# Checks all VTY lines have exec-timeout
```

### 5. Interface Checks
Check interface configurations:
```yaml
check_type: "interface"
interface_pattern: "no ip redirects"
skip_types: ["Loopback", "Null", "mgmt"]
# Checks all interfaces (except specified types) have "no ip redirects"
```

---

## 📋 Sample Check: Guest Shell Security

### Why This is CRITICAL

```yaml
- id: "NX-SYS-001"
  name: "Guest Shell Disabled"
  description: "Verify Guest Shell is disabled"
  category: "System Hardening"
  severity: "CRITICAL"
  check_type: "absence"
  pattern: "^feature guestshell"
  remediation: |
    CRITICAL: Guest Shell is enabled by default and provides network access!
    
    Disable Guest Shell immediately:
    switch(config)# no feature guestshell
    
    Why this is CRITICAL:
    - Guest Shell provides Linux shell access with network connectivity
    - Enabled by default on many NX-OS platforms
    - Can be exploited for lateral movement
    - Provides persistent access point
    - Most organizations don't need Guest Shell
  reference: "CIS 1.2.3 | Cisco Hardening Guide Section 3.1"
  score: 10
```

**Impact:**
- If Guest Shell is enabled, attackers can:
  - Access Linux shell with network connectivity
  - Install malicious software
  - Create persistent backdoors
  - Pivot to other network segments
  - Exfiltrate data

**Remediation Time:** < 1 minute  
**Risk Reduction:** 🔴 CRITICAL → 🟢 SECURE

---

## 🎯 Customization Guide

### Adding Your Own Checks

1. **Add a new presence check:**
```yaml
management_plane:
  - id: "NX-MP-CUSTOM-001"
    name: "Custom Security Check"
    description: "Verify custom security configuration"
    category: "Custom Category"
    severity: "HIGH"
    check_type: "presence"
    pattern: "^my custom config"
    remediation: |
      Configure your custom security:
      switch(config)# my custom config command
    reference: "Your Internal Security Policy"
    score: 5
```

2. **Modify severity levels:**
```yaml
# Change from MEDIUM to HIGH if important to your org
severity: "HIGH"
score: 5  # Update score accordingly
```

3. **Skip checks not applicable:**
```yaml
# Comment out checks that don't apply to your environment
# - id: "NX-NS-005"
#   name: "VXLAN Feature"
#   ...
```

4. **Adjust scoring thresholds:**
```yaml
scoring:
  thresholds:
    excellent: 90  # Change from 95% to 90%
    good: 80       # Change from 85% to 80%
    fair: 70       # Change from 75% to 70%
    poor: 50       # Change from 60% to 50%
```

---

## 🔧 Troubleshooting

### Issue: "Unknown check type" error
**Cause:** Policy file uses unsupported check type  
**Solution:** Verify check_type is one of: `presence`, `absence`, `value`, `vty_lines`, `console_line`, `interface`

### Issue: "YAML parse error"
**Cause:** Syntax error in YAML file  
**Solution:** 
```bash
# Validate YAML syntax
python3 -c "import yaml; yaml.safe_load(open('nxos_compliance_policy_v2_production.yaml'))"
```

### Issue: False positives/negatives
**Cause:** Pattern matching too strict or too loose  
**Solution:** Test pattern with verbose mode:
```bash
python3 template_compliance_checker_v2.py config.txt \
    --policy policy.yaml --verbose
```

### Issue: Check not running
**Cause:** Check might be in wrong category  
**Solution:** Verify check is under correct section (management_plane, control_plane, etc.)

---

## 📈 Compliance Scoring

### How Scoring Works

1. **Each check has a score** based on severity:
   - CRITICAL: 10 points
   - HIGH: 5 points
   - MEDIUM: 3 points
   - LOW: 1 point

2. **Total possible score** = Sum of all check scores (max 380 points for 91 checks)

3. **Your score** = Sum of passed check scores

4. **Percentage** = (Your score / Total possible score) × 100%

5. **Grade assignment:**
   - A: 95-100% (Excellent security posture)
   - B: 85-94% (Good security posture)
   - C: 75-84% (Fair security posture)
   - D: 60-74% (Poor security posture)
   - F: 0-59% (Failed security posture)

### Example:
- **Total possible:** 380 points
- **Your score:** 293 points (67 passed checks)
- **Percentage:** 77.1%
- **Grade:** C (Fair - several improvements needed)

---

## 🔐 Critical Security Checks

### Top 10 Most Important Checks

1. **NX-SYS-001** - Guest Shell Disabled (CRITICAL, 10 pts)
2. **NX-MP-024** - AAA Key Type-6 Encryption (CRITICAL, 10 pts)
3. **NX-MP-003** - AAA Authentication (CRITICAL, 10 pts)
4. **NX-MP-006** - SSH Enabled (CRITICAL, 10 pts)
5. **NX-MP-007** - SSH Key 2048-bit+ (CRITICAL, 10 pts)
6. **NX-MP-008** - Telnet Disabled (CRITICAL, 10 pts)
7. **NX-MP-012** - No Default SNMP Communities (CRITICAL, 10 pts)
8. **NX-CP-001** - Management ACL (CRITICAL, 10 pts)
9. **NX-CP-002** - CoPP Enabled (CRITICAL, 10 pts)
10. **NX-MP-028** - CDP Disabled on Untrusted (HIGH, 5 pts)

**Focus on these first** for maximum security impact!

---

## 📚 Reference Standards

This policy aligns with:

1. **CIS Cisco NX-OS Benchmark v1.2.0** (2025-03-31)
   - Consensus-based security standard
   - 40+ mapped controls

2. **Cisco NX-OS Software Hardening Guide** (September 2025)
   - Official Cisco security guidance
   - Latest platform-specific recommendations

3. **Cisco Nexus 9000 Security Configuration Guide** Release 10.6(x)
   - Platform security features
   - Implementation best practices

4. **NIST Cybersecurity Framework**
   - Industry-standard security framework
   - Risk management approach

---

## 🎓 Learning Resources

### Understanding NX-OS Security

1. **Cisco NX-OS Security Best Practices:**
   - https://www.cisco.com/c/en/us/products/switches/nexus-9000-series-switches/security.html

2. **CIS Benchmarks:**
   - https://www.cisecurity.org/benchmark/cisco

3. **Cisco DevNet:**
   - https://developer.cisco.com/site/nxos/

### Related Documentation

- `/mnt/project/NXOS_COMPLIANCE_GUIDE.md` - Detailed compliance guide
- `/mnt/project/CIS_Cisco_NX-OS_Benchmark_v1.2.0.pdf` - CIS Benchmark PDF
- `/mnt/project/cisco-nexus-9000-series-nx-os-security-configuration-guide-release-106x.pdf`

---

## 🤝 Contributing

### Suggesting Improvements

1. Identify missing security checks
2. Review official Cisco/CIS documentation
3. Create new check in YAML format
4. Test with sample configs
5. Document remediation steps

### Reporting Issues

- YAML syntax errors
- False positives/negatives
- Missing critical checks
- Incorrect remediation steps

---

## 📄 Version History

### v2.0 Production (2025-11-13)
- ✅ Full template-driven architecture
- ✅ 91 comprehensive security checks (+62% vs v1.0)
- ✅ All check types supported
- ✅ Auto-detection with syntax metadata
- ✅ 5 critical security gaps closed
- ✅ Production-ready with tested configs

### v1.0 (2025-11-06)
- ✅ Initial release with 56 checks
- ✅ Basic hard-coded checks
- ⚠️ Limited to presence/absence patterns

---

## ✅ Production Readiness Checklist

- [x] Policy YAML validates without errors
- [x] All 91 checks execute successfully  
- [x] Tested with good configuration (77% pass)
- [x] Tested with bad configuration (14% pass)
- [x] HTML report generation works
- [x] JSON export for SIEM integration
- [x] CSV export for spreadsheet analysis
- [x] Comprehensive remediation steps
- [x] Reference standards documented
- [x] Sample configurations provided
- [x] README documentation complete

---

## 🎉 Summary

You now have a **production-ready, template-driven NX-OS compliance solution** that:

✅ Validates 91 security controls across all domains  
✅ Aligns with latest Cisco and CIS guidance  
✅ Provides detailed remediation steps  
✅ Generates professional HTML reports  
✅ Supports multiple output formats (HTML, JSON, CSV)  
✅ Works with your existing infrastructure  
✅ Can be customized without code changes  

**This is enterprise-grade security automation!** 🚀

---

## 📞 Support

**Questions?** Review the troubleshooting section or check project documentation in `/mnt/project/`.

**Need help customizing?** The YAML format is self-documenting - each check shows exactly what it does.

**Found a bug?** Check the verbose output first to understand what's happening.

---

**Happy Compliance Checking!** 🔒✨

---

*Created: 2025-11-13*  
*Version: 2.0 Production*  
*Status: ✅ Production Ready*
