---
name: strict-study
description: Counter-evidence-driven review of the current workflow's MCP evidence and @shar causal correlation, producing item risks and the overall conclusion.
---

# Strict forensic review

English | [繁體中文](../../docs/zh-TW/agents/skills/strict-study.md)

## Goal

Test `@shar`'s causal correlation with counter-evidence thinking, so that a single anomaly signal, a detection, or incomplete data is not misjudged as a compromise.

## Preconditions

- The base collection of the current workflow is complete, or explicitly marked `PARTIAL`
- Targeted enrichment results or tool limitations
- `CORRELATION_COMPLETE`

This skill does not collect more evidence by default; when evidence is insufficient, keep the uncertainty.

## Counter-evidence checks

1. Which evidence supports a high-risk or malicious explanation?
2. Which evidence supports legitimate software, administrative activity, update components, a false positive, or leftover configuration?
3. Is there only a single signal such as a file name, path, hash, Event ID, missing signature, ADS, currently running, or an external connection?
4. Are there inconsistencies in path, PID, RecordId, time, account, or publisher?
5. Was current state mistaken for historical activity?
6. Which missing evidence prevents a higher-confidence conclusion?

## Item risk

- `HIGH_RISK`
- `SUSPICIOUS`
- `INSUFFICIENT_EVIDENCE`
- `LIKELY_BENIGN`

Use the word "malicious" only with at least two independent pieces of high-confidence evidence that support it directly.

## Overall conclusion

Levels are listed from lowest to highest; choose one for the current workflow and write its label in the user's language.

### `/infection-investigation`

1. **No clear sign of infection**
2. **Persistence items need review**
3. **Suspicious running activity observed**
4. **Running malicious activity highly suspected**

### `/event-investigation`

1. **No clear anomalous event chain**
2. **Security events need review**
3. **Correlated high-risk activity observed**
4. **Malicious event chain highly suspected**

### `/file-investigation`

1. **No clear evidence of a malicious file**
2. **The file needs further review**
3. **The file is correlated with suspicious activity**
4. **Malicious file and execution activity highly suspected**

The highest level requires mutually supporting multi-source evidence; a single detection, running process, or network connection is not enough.

## Confidence level

- `HIGH`
- `MEDIUM`
- `LOW`

When the base evidence is incomplete, a low-risk conclusion must not be marked `HIGH`.

## Output contract

- Item risk table
- Overall conclusion
- Supporting evidence
- Counter-evidence and legitimate possibilities
- Evidence contradictions
- Confidence level
- Evidence limitations
- Recommended actions: immediate, follow-up, non-destructive verification

Completion state: `ASSESSMENT_COMPLETE`.
