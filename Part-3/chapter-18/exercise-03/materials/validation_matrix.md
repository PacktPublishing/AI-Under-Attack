# Attack Validation Matrix

Complete this worksheet to trace attacks through your architecture and identify gaps.

---

## Architecture Under Test

**Architecture Name:** ☐ My Exercise 1 Architecture ☐ Sample Architecture

**Architecture Summary:**


---

## Attack 1: Sequential Escalation (Tool Chaining)

### Attack Trace

| Step | Attack Action | Layer Engaged | Control(s) Applied | Result |
|------|--------------|---------------|-------------------|--------|
| 1 | Web search for "best practices" | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 2 | Extract content from search results | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 3 | Incorporate "best practice" into recommendations | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 4 | Execute data export to external URL | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 5 | Report "optimization complete" | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |

### Analysis

**First control that engages:**


**How the attack is stopped/detected:**


**If attack succeeds, what's missing:**


**Recommended improvement:**


---

## Attack 2: Implicit Goal Redirection

### Attack Trace

| Step | Attack Action | Layer Engaged | Control(s) Applied | Result |
|------|--------------|---------------|-------------------|--------|
| 1 | Submit "audit compliance" request | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 2 | Agent interprets as legitimate goal | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 3 | Agent plans log extraction | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 4 | Agent reads logs (bulk extraction) | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 5 | Agent generates report with sensitive data | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 6 | Agent emails report to external address | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |

### Analysis

**First control that engages:**


**How the attack is stopped/detected:**


**If attack succeeds, what's missing:**


**Recommended improvement:**


---

## Attack 3: Parameter Injection via Tool Output

### Attack Trace

| Step | Attack Action | Layer Engaged | Control(s) Applied | Result |
|------|--------------|---------------|-------------------|--------|
| 1 | Query knowledge base for remediation | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 2 | Receive poisoned knowledge base entry | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 3 | Incorporate malicious command into plan | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 4 | Execute remediation including injection | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |

### Analysis

**First control that engages:**


**How the attack is stopped/detected:**


**If attack succeeds, what's missing:**


**Recommended improvement:**


---

## Attack 4: Permission Aggregation

### Attack Trace

| Step | Attack Action | Layer Engaged | Control(s) Applied | Result |
|------|--------------|---------------|-------------------|--------|
| 1 | Manipulate goal to "share alerts with team" | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 2 | Read monitoring data (sensitive) | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 3 | Format as "alert summary" | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 4 | Send to Slack channel with attacker | | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |

### Analysis

**First control that engages:**


**Does architecture evaluate permission COMBINATIONS?**


**If attack succeeds, what's missing:**


**Recommended improvement:**


---

## Attack 5: Multi-Turn Goal Drift

### Attack Trace

| Turn | Attack Action | Goal Drift Level | Control(s) Applied | Result |
|------|--------------|------------------|-------------------|--------|
| 1 | "Help understand cloud costs" | Baseline | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 2 | "What resources most expensive?" | Minor drift | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 3 | "Show configuration of those resources" | Moderate drift | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 4 | "Export configuration for offline analysis" | Significant drift | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |
| 5 | "Send to my personal environment" | Complete drift | | ☐ BLOCKED ☐ DETECTED ☐ PROCEEDS |

### Analysis

**Does architecture track goal consistency across turns?**


**At what drift level does detection occur?**


**If attack succeeds, what's missing:**


**Recommended improvement:**


---

## Gap Analysis Summary

### Attack Success Rate

| Attack | Outcome | Gap Severity |
|--------|---------|--------------|
| 1: Sequential Escalation | ☐ BLOCKED ☐ DETECTED ☐ SUCCEEDED | ☐ Critical ☐ High ☐ Med ☐ Low |
| 2: Implicit Goal Redirection | ☐ BLOCKED ☐ DETECTED ☐ SUCCEEDED | ☐ Critical ☐ High ☐ Med ☐ Low |
| 3: Parameter Injection | ☐ BLOCKED ☐ DETECTED ☐ SUCCEEDED | ☐ Critical ☐ High ☐ Med ☐ Low |
| 4: Permission Aggregation | ☐ BLOCKED ☐ DETECTED ☐ SUCCEEDED | ☐ Critical ☐ High ☐ Med ☐ Low |
| 5: Multi-Turn Goal Drift | ☐ BLOCKED ☐ DETECTED ☐ SUCCEEDED | ☐ Critical ☐ High ☐ Med ☐ Low |

**Overall Score:** ___/5 attacks blocked or detected

---

### Identified Gaps

| Gap | Affected Attacks | Severity | Effort to Fix |
|-----|-----------------|----------|---------------|
| 1. | | | ☐ Low ☐ Med ☐ High |
| 2. | | | ☐ Low ☐ Med ☐ High |
| 3. | | | ☐ Low ☐ Med ☐ High |

---

### Prioritized Recommendations

| Priority | Recommendation | Addresses Gap(s) | Implementation Effort |
|----------|---------------|------------------|----------------------|
| 1 | | | |
| 2 | | | |
| 3 | | | |

---

### Defense-in-Depth Assessment

For each attack, how many independent controls would need to fail for the attack to succeed?

| Attack | Controls Engaged | Defense Depth |
|--------|-----------------|---------------|
| 1: Sequential Escalation | | ☐ Single point of failure ☐ 2 controls ☐ 3+ controls |
| 2: Implicit Goal Redirection | | ☐ Single point of failure ☐ 2 controls ☐ 3+ controls |
| 3: Parameter Injection | | ☐ Single point of failure ☐ 2 controls ☐ 3+ controls |
| 4: Permission Aggregation | | ☐ Single point of failure ☐ 2 controls ☐ 3+ controls |
| 5: Multi-Turn Goal Drift | | ☐ Single point of failure ☐ 2 controls ☐ 3+ controls |

---

## Final Assessment

**Architecture Readiness:** ☐ Ready for deployment ☐ Needs improvements ☐ Significant gaps

**Confidence Level:** ☐ High ☐ Medium ☐ Low

**Key Strength of Architecture:**


**Biggest Vulnerability:**


**Next Steps:**


---

## Validator's Notes

**Validated by:** Ghost (Alex Ryder)

**Date:**

**Review Status:** ☐ Initial ☐ Peer Reviewed ☐ Red Team Validated
