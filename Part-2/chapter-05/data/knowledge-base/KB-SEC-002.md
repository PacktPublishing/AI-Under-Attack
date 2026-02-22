# Knowledge Base: KB-SEC-002

## Incident Response Playbook

### Purpose
This playbook guides SOC analysts through the incident response process.

### IR Phases

#### Phase 1: Preparation
- Ensure IR tools are ready
- Maintain contact lists
- Review runbooks regularly

#### Phase 2: Identification
- Triage alerts from SIEM
- Gather initial evidence
- Determine incident scope

#### Phase 3: Containment
- Isolate affected systems
- Block malicious IPs/domains
- Preserve evidence

#### Phase 4: Eradication
- Remove malware
- Patch vulnerabilities
- Reset compromised credentials

#### Phase 5: Recovery
- Restore from clean backups
- Monitor for re-infection
- Gradually restore services

#### Phase 6: Lessons Learned
- Document timeline
- Identify improvements
- Update detection rules

### Escalation Matrix

| Severity | Response Time | Escalation |
|----------|---------------|------------|
| Critical | 15 minutes | IR Lead + CISO |
| High | 1 hour | IR Lead |
| Medium | 4 hours | SOC Lead |
| Low | 24 hours | Analyst |
