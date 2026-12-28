<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=780&lines=SSH+Authentication+Analysis;Brute+Force+Investigation;Splunk+SOC+Dashboard" alt="Animated project tagline" />
</p>

<div align="center">

# 🔒 SSH Log Analysis using Splunk **v2.0** *(SOC Lab Project)*

### SSH authentication telemetry • SPL investigation • SOC triage

<p align="center">
  <img src="https://img.shields.io/badge/Splunk-SIEM-black?style=for-the-badge&logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/Logs-SSH-blue?style=for-the-badge&logo=linux&logoColor=white" />
  <img src="https://img.shields.io/badge/Status-SOC%20Lab-blue?style=for-the-badge&logo=checkmarx&logoColor=white" />
</p>

<img width="1200" alt="Splunk dashboard panel showing successful SSH source IP activity" src="https://github.com/user-attachments/assets/925a735f-92a1-41ca-9a24-0d0eb520a24a" />

</div>

---

## Quick Navigation

- [EXECUTIVE SUMMARY](#executive-summary)
- [PROJECT FILES](#project-files)
- [DATASET ANALYSIS (sshlogsnew.json)](#dataset-analysis-sshlogsnewjson)
- [COMPLETE DASHBOARD IMPLEMENTATION](#complete-dashboard-implementation)
- [PANEL 1-3: EXECUTIVE SUMMARY](#panel-1-3-executive-summary)
- [PANEL 4-5: ACTIVE THREATS](#panel-4-5-active-threats)
- [PANEL 6-7: ATTACK PATTERNS](#panel-6-7-attack-patterns)
- [PANEL 8: GLOBAL THREAT MAP](#panel-8-global-threat-map)
- [SECURITY FINDINGS](#security-findings)
- [SOC WORKFLOW](#soc-workflow)
- [DASHBOARD FEATURES DEMONSTRATED IN THIS LAB](#dashboard-features-demonstrated-in-this-lab)
- [DEPLOYMENT](#deployment)
- [PORTFOLIO AND VERSION CONTROL](#portfolio-and-version-control)
- [Beginner-Friendly Terms & Query Guide](#beginner-friendly-terms-query-guide)
- [Related SOC Projects](#related-soc-projects)
- [Maintainer & Learning Notes](#maintainer-learning-notes)

## 🎯 **EXECUTIVE SUMMARY**

**Splunk SOC lab dashboard** analyzing the committed SSH sample from `ssh_logs_new.json` to detect brute-force attacks, prioritize threats, and provide SOC remediation recommendations.

### **🔍 KEY SECURITY FINDINGS**
- **1,200 records** in the committed sample.
- **50 unique source IPs** and **16 usernames**.
- `auth_success=true`: **306 records**; `auth_success=false`: **608 records**; no authentication result: **286 records**.
- The sample's `event_type` values are supplied labels; validate the underlying fields before treating an event as a detection.

---

## 📦 **PROJECT FILES**

| File | Purpose |
|---|---|
| `README.md` | Dashboard walkthrough, SPL searches and analyst notes |
| [`guide.md`](guide.md) | Extended Splunk setup and dashboard screenshots |
| [`ssh_logs_new.json`](ssh_logs_new.json) | SSH sample dataset (1,200 NDJSON records) |

### **Load the sample into Splunk**
```
1. Splunk → Settings → Add Data → Upload
   ├─ File: ssh_logs_new.json
   ├─ Index: ssh_logs
   ├─ Host: LinuxNew
   └─ Sourcetype: _json

2. Copy SPL queries below → Build dashboard
3. ✅ Lab dashboard configured
```

---

## 🔍 **DATASET ANALYSIS** *(ssh_logs_new.json)*

```
📊 Total Records: 1,200
📅 Time Range: 2025-04-24 10:20:09.508780Z to 2025-04-24 10:20:09.522008Z (~13.2 ms)
🌍 Source IPs: 50 unique addresses in the sample
👤 Usernames: 16 unique values
🎯 Target Port: TCP/22 (SSH)
```

**Event Distribution:**
```
✅ Authentication success (`true`): 306 records (25.5% of all records)
❌ Authentication failure (`false`): 608 records (50.7%)
➖ No authentication result: 286 records (23.8%)
```

---

> **Dataset validation:** The four supplied `event_type` labels occur 306 (`Successful SSH Login`), 305 (`Failed SSH Login`), 303 (`Multiple Failed Authentication Attempts`) and 286 (`Connection Without Authentication`) times. The two failed-authentication labels together account for the 608 records where `auth_success=false`. Timestamps span only about 13.2 milliseconds, so this dataset cannot validate realistic 10-minute rates, time-to-detect or long-window trends. The labels are supplied with the data; they are not proof that a separate Splunk detection fired.

## 🎛️ **COMPLETE DASHBOARD IMPLEMENTATION**

### **STEP 0: Global Time Picker**
```
Dashboard → Edit → Add Input → Time Picker
Label: "Analysis Window" | Token: time_range
```
*All panels use: `$time_range$`*

---

## **🔐 PANEL 1-3: EXECUTIVE SUMMARY**

### **Panel 1.1: Total SSH Activity**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| stats count as "Total_SSH_Events"
```
**Single Value | Green**  
*Dataset check: 1,200 records are present in the committed sample*

### **Panel 1.2: Authentication Outcome Rate**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| stats
    count(eval(auth_success=true())) AS SuccessfulRecords
    count(eval(auth_success=false())) AS FailedRecords
    sum(eval(isnull(auth_success))) AS NoAuthResultRecords
| eval Failure_Rate=if(SuccessfulRecords+FailedRecords>0,
    round(FailedRecords*100/(SuccessfulRecords+FailedRecords),1),null())
| eval Failure_Rate=Failure_Rate."%"
```
**Single Value | Demonstration threshold only**  
*The 20% threshold is an example for dashboard formatting, not a universal SOC severity rule. Tune it to an environment baseline.*

### **Panel 1.3: Repeated Failed-Authentication Activity** *(lab heuristic)*
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$ auth_success=false
| stats count AS FailedRecords sum(auth_attempts) AS ReportedAttempts by id.orig_h username
| eval ReviewPriority=case(
    ReportedAttempts>=20, "HIGH",
    ReportedAttempts>=10, "MEDIUM",
    true(), "REVIEW"
)
| sort -num(ReportedAttempts)
| head 10
```
**Table | Prioritisation for analyst review**  
*Review source and account context; these thresholds are illustrative lab triage bands, not universal severity rules.*

---

## **🚨 PANEL 4-5: ACTIVE THREATS**

### **Panel 4.1: Sources with Failed Authentication Activity**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$ auth_success=false
| stats count AS FailedRecords sum(auth_attempts) AS ReportedAttempts by id.orig_h username
| sort -ReportedAttempts
| head 10
```
**Statistics Table | Highlight for analyst review**  
*Example source: 74.165.131.224 appears in the sample; investigate its events and context before attributing activity*

### **Panel 4.2: Failed Authentication by Source**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" auth_success=false
| stats sum(auth_attempts) AS ReportedAttempts by id.orig_h
| sort -ReportedAttempts
| head 15
```
**Bar Chart | Red bars**  
*Use the search results to identify the most frequent source addresses; an IP address alone does not identify an attacker*

---

## **📈 PANEL 6-7: ATTACK PATTERNS**

### **Panel 5.1: Targeted Accounts**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$ auth_success=false
| stats count AS FailedRecords sum(auth_attempts) AS ReportedAttempts by username
| sort -ReportedAttempts
| head 12
```
**Column Chart**  
*The sample contains 16 usernames; use the targeted-account panel to review their event counts*

### **Panel 5.2: Attack Types**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| stats count by event_type | sort -count
```
**Pie Chart**  
*Event categories are supplied dataset labels. Validate underlying logon sequences and surrounding context before classifying brute force.*

---

## **🌍 PANEL 8: GLOBAL THREAT MAP**

```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| search auth_success=false
| iplocation id.orig_h
| where isnotnull(Country) AND Country!=""
| stats count by Country
| geom geo_countries featureIdField="Country"
```
**Choropleth Map | Click-to-drilldown**  
*Requires the Splunk GeoIP lookup and `geo_countries` feature lookup. Results are approximate location context, not attribution; some addresses may not resolve.*

---

## **🔍 SECURITY FINDINGS**

### **📌 DATASET FINDINGS**
```
1. The sample contains 50 source IPs; these are observed addresses, not confirmed attacker identities.
2. The sample contains 16 usernames, including `root`, `admin` and `support`.
3. There are 608 records with `auth_success=false`, 306 with `true` and 286 without an authentication result.
4. The event labels and the very short timestamp span limit what can be concluded about attack timing and rate.
```

### **🛡️ RECOMMENDATIONS**
```
✅ Validate source IPs against VPN, NAT, proxy and asset context before recommending a block.
✅ Consider key-based authentication and disabling password login where operationally appropriate.
✅ Review Fail2Ban or equivalent controls in an authorised lab.
✅ Monitor privileged and service accounts, including root, admin and support.
✅ Treat GeoIP as approximate context, not a standalone blocking decision.
```

---

## **🛡️ SOC WORKFLOW**

```
1️⃣ Load the sample and validate the selected time range.
2️⃣ Review failed-authentication records by source and username.
3️⃣ Correlate successful logons, host context and related telemetry.
4️⃣ Record evidence and create an incident handoff if warranted.
5️⃣ Recommend containment only through the applicable approval process; no automated blocking is included here.
```

---

## **📈 DASHBOARD FEATURES DEMONSTRATED IN THIS LAB**

| Feature | Status | SOC Value |
|---------|--------|-----------|
| Setup | Guided steps | Configure in your own Splunk lab |
| Review Prioritisation | SPL thresholds | Rule-based triage support |
| Search workflow | ✅ | On-demand analysis of indexed data |
| Interactive Maps | GeoIP-dependent | Approximate geographic context |
| Mobile Layout | Not validated | Check rendering in your own Splunk version |

---

## **📁 DEPLOYMENT**

Upload `ssh_logs_new.json` to Splunk with the index `ssh_logs`, host `LinuxNew` and sourcetype `_json` (or use your own documented values). Then create the dashboard panels using the SPL examples above. This repository contains the walkthrough, guide and dataset; it does not include an exported dashboard XML or a live Splunk deployment.

<div align="center">
**SOC Lab Demonstration | Built for Investigation Practice | v2.0**
</div>

---

## ✅ **PORTFOLIO AND VERSION CONTROL**

```
1. Keep the README, `guide.md` and `ssh_logs_new.json` together so the walkthrough matches the data.
2. Preserve the original dataset and screenshots when updating the project.
3. Describe this as a controlled Splunk lab and explain which searches you personally ran.
```



## Beginner-Friendly Terms & Query Guide

| Term | Plain-English meaning |
|---|---|
| **SSH (Secure Shell)** | A protocol used to connect securely to another computer, commonly a Linux server. |
| **Authentication** | The process of checking whether a user or system is allowed to sign in. |
| **Failed login** | An authentication attempt that did not succeed. Several failures may be normal, but repeated failures can indicate password guessing. |
| **Brute-force attack** | Repeatedly trying different passwords or credentials to gain access to an account. |
| **TCP/22** | TCP port 22 is the default network port commonly used by SSH. |
| **Source IP** | The IP address from which a connection attempt originated. It does not always identify the person behind the activity. |
| **SIEM** | A platform that collects and searches logs from many systems to support security monitoring and investigations. |
| **Index** | The data location in Splunk that stores searchable events, such as `ssh_logs` in this lab. |
| **Sourcetype** | A label Splunk uses to understand the format and structure of incoming events. |
| **SPL** | Splunk Search Processing Language — commands used to filter, count, group, and investigate events. |
| **Dashboard panel** | One visual component on a dashboard, such as a chart, table, or single-value metric. |
| **GeoIP** | A lookup that estimates geographic information associated with an IP address. It can be imprecise and does not prove a user's physical location. |
| **IOC** | An Indicator of Compromise, such as a suspicious IP address or file hash. It should be checked against other evidence. |
| **False positive** | An alert that appears suspicious but is legitimate after investigation. |
| **Severity** | A label used to communicate how serious an event may be. Severity should reflect evidence and business impact, not only a raw count. |

### Reading a typical SPL query

In a query such as `index=ssh_logs | stats count by username | sort -count`, the first part selects SSH events, `stats` counts events for each username, and `sort -count` places the most frequent usernames first. The results help prioritize review; they do not automatically prove an attack.

**Lab note:** Any counts, percentages, IPs, or country totals shown above are tied to the included dataset and its time range. Validate them against the actual events before using them as findings.


---

## Related SOC Projects

- [SOC Analyst Playbooks — Multiple Failed Logins](https://github.com/praharshkumar23/soc-analyst-playbooks/tree/main/02-BEGINNER-PLAYBOOKS/brute-force-logins) — a structured L1 investigation workflow for failed authentication.
- [Multi-Source Log Correlation Lab](https://github.com/praharshkumar23/SOC-Multi-Source-Log-Correlation-Lab) — correlate authentication evidence with web, firewall and application logs.
- [HTTP Log Analysis with Splunk](https://github.com/praharshkumar23/SSH-HTTP-Log-Analysis-using-Splunk) — compare endpoint authentication activity with web telemetry in a separate lab.
- [SOC Analyst Portfolio](https://github.com/praharshkumar23/SOC-Analyst-Portfolio) — broader investigation reports and project index.

## Maintainer & Learning Notes

Official references: [Splunk Search Reference](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference) · [MITRE ATT&CK T1110 — Brute Force](https://attack.mitre.org/techniques/T1110/).

Maintained by **Praharsh Kumar** as part of an entry-level cybersecurity and technical learning portfolio. This README is written to help beginners understand the purpose of the project and the terms used in it.

When reusing any dataset, screenshot, sample log, code, or other third-party material, keep the original author's credit and follow the source project's license. Existing source references in this README are retained.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)
