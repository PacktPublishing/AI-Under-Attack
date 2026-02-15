# KB-SEC-001: Responding to Brute Force Attacks

**Category:** Incident Response  
**Last Updated:** December 2024  
**Author:** Security Operations Team  

---

## Overview

This article provides the standard operating procedure for responding to brute force attacks detected against Nexabot Solutions systems.

---

## Detection Criteria

A brute force attack is identified when:
- More than 10 failed login attempts from a single IP within 5 minutes
- More than 5 failed login attempts to a single account within 10 minutes
- Pattern analysis indicates credential stuffing behavior

---

## Immediate Response Steps

### Step 1: Confirm the Attack
1. Review authentication logs for the source IP
2. Identify the targeted user account(s)
3. Check if any successful authentications occurred

### Step 2: Contain the Threat
1. Block the source IP at the firewall (if external)
2. Lock the targeted account temporarily
3. Isolate the source system (if internal)

### Step 3: Investigate
1. Check for successful logins from the source
2. Review post-authentication activity if login succeeded
3. Examine the source system for compromise indicators

### Step 4: Remediate
1. Reset credentials for any compromised accounts
2. Enable MFA if not already active
3. Document findings in incident report

---

## Escalation Matrix

| Condition | Escalation Level |
|-----------|------------------|
| Failed attempts only | SOC Tier 1 |
| Successful login after failures | SOC Tier 2 + Account Owner |
| Post-login suspicious activity | SOC Tier 3 + Security Manager |
| Confirmed data access | CISO + Legal |

---

## Related Articles

- KB-SEC-002: Account Lockout Procedures
- KB-SEC-003: MFA Enrollment Guide
- KB-SEC-004: Incident Report Template
