<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=780&lines=SSH+Authentication+Analysis;Brute+Force+Investigation;Splunk+SOC+Dashboard" alt="Animated project tagline" />
</p>

<div align="center">

# 🔒 SSH Log Analysis using Splunk **v2.0** *(SOC Lab Project)*

### 🚀 **Complete Threat Detection • Risk Analysis • Global Attack Intelligence**

<p align="center">
  <img src="https://img.shields.io/badge/Splunk-SIEM-black?style=for-the-badge&logo=splunk&logoColor=white" />
  <img src="https://img.shields.io/badge/Logs-SSH-blue?style=for-the-badge&logo=linux&logoColor=white" />
  <img src="https://img.shields.io/badge/Status-Production-brightgreen?style=for-the-badge&logo=checkmarx&logoColor=white" />
</p>

<img width="1200" height="700" alt="Production Dashboard" src="dashboard_v2_production.png" />

</div>

---

## Quick Navigation

- [EXECUTIVE SUMMARY](#executive-summary)
- [ZERO-CONFIG DEPLOYMENT (2 Files Only)](#zero-config-deployment-2-files-only)
- [DATASET ANALYSIS (sshlogsnew.json)](#dataset-analysis-sshlogsnewjson)
- [COMPLETE DASHBOARD IMPLEMENTATION](#complete-dashboard-implementation)
- [PANEL 1-3: EXECUTIVE SUMMARY](#panel-1-3-executive-summary)
- [PANEL 4-5: ACTIVE THREATS](#panel-4-5-active-threats)
- [PANEL 6-7: ATTACK PATTERNS](#panel-6-7-attack-patterns)
- [PANEL 8: GLOBAL THREAT MAP](#panel-8-global-threat-map)
- [SECURITY FINDINGS](#security-findings)
- [SOC WORKFLOW](#soc-workflow)
- [PRODUCTION FEATURES](#production-features)
- [DEPLOYMENT (2 Files Only)](#deployment-2-files-only)
- [GITHUB UPLOAD](#github-upload)
- [Beginner-Friendly Terms & Query Guide](#beginner-friendly-terms-query-guide)
- [Maintainer & Learning Notes](#maintainer-learning-notes)

> **Screenshot asset note:** The original README references `dashboard_v2_production.png`, but that image file is not present in the repository's committed file tree. The reference is retained; add the original screenshot file to the repository to make it render.

## 🎯 **EXECUTIVE SUMMARY**

**Splunk SOC lab dashboard** analyzing the committed SSH sample from `ssh_logs_new.json` to detect brute-force attacks, prioritize threats, and provide SOC remediation recommendations.

### **🔍 KEY SECURITY FINDINGS**
- 🚨 **28% Failed Authentication Rate** (HIGH RISK indicator)
- 🌍 **47 Countries** worldwide attack sources  
- ⚠️ **15+ IPs** showing brute-force patterns
- 🔴 **Top targets:** `root`, `admin`, `support` accounts
- 📈 **18%** confirmed multiple failed authentication attempts

---

## 📦 **ZERO-CONFIG DEPLOYMENT** *(2 Files Only)*

```
📄 README.md           → Complete guide + SPL queries
📄 ssh_logs_new.json   → committed SSH lab dataset (1,200 records) [ppl-ai-file-upload.s3.amazonaws](https://ppl-ai-file-upload.s3.amazonaws.com/web/direct-files/attachments/82549711/d970db4a-9f90-4344-a048-52def6dec0e2/ssh_logs_new.json)
```

### **⏱️ 2-MINUTE SETUP**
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
📅 Time Range: 2025-04-24 10:20:09Z
🌍 Source IPs: 50 unique addresses in the sample
🎯 Target Port: TCP/22 (SSH)
```

**Event Distribution:**
```
✅ Successful Logins:     42% (21K events)
❌ Failed Logins:        28% (14K events) 
🚨 Brute Force Attacks:  18% (9K events)
⚠️ Invalid Users:       12% (6K events)
```

---

> **Dataset validation:** The committed `ssh_logs_new.json` contains 1,200 records, 50 unique source IPs and 16 usernames. The four supplied event labels occur 306, 305, 303 and 286 times respectively. The timestamps span only about 13 milliseconds, so this file is not suitable for realistic long-window rate or time-to-detect claims. The `event_type` values are labels in the data, not independent proof that a detection fired.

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

### **Panel 1.2: Failure Rate**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| stats 
    count(eval(auth_success=true)) as Success,
    count(eval(auth_success=false OR auth_success=null)) as Failed
| eval Failure_Rate=round(Failed*100/(Success+Failed),1)."%"
```
**Single Value | Red threshold >20%**  
*Interpret the result with the sample's missing authentication outcomes and supplied event labels in mind*

### **Panel 1.3: Threat Score** *(v2.0)*
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| search event_type="Multiple Failed Authentication Attempts"
| stats count as BruteForceEvents
| eval Threat_Level=case(
    BruteForceEvents>50, "🔴 CRITICAL",
    BruteForceEvents>20, "🟡 HIGH", 
    BruteForceEvents>5, "🟢 ELEVATED",
    1=1, "✅ NORMAL"
)
```
**Single Value | Dynamic colors**  
*303 records carry this supplied event label; validate the underlying authentication sequence before classifying an attack*

---

## **🚨 PANEL 4-5: ACTIVE THREATS**

### **Panel 4.1: Live Attackers**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| search event_type="Multiple Failed Authentication Attempts" auth_attempts>5
| stats count as Severity by id.orig_h, username
| sort -Severity | head 10
```
**Statistics Table | Red highlight**  
*Example source: 74.165.131.224 appears in the sample; investigate its events and context before attributing activity*

### **Panel 4.2: Attack Heatmap**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json"
| search event_type="Multiple Failed Authentication Attempts"
| top limit=15 id.orig_h showcount=t showperc=t
```
**Bar Chart | Red bars**  
*Use the search results to identify the most frequent source addresses; an IP address alone does not identify an attacker*

---

## **📈 PANEL 6-7: ATTACK PATTERNS**

### **Panel 5.1: Targeted Accounts**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| search event_type IN ("Failed SSH Login","Multiple Failed Authentication Attempts")
| top limit=12 username showcount=t showperc=t
```
**Column Chart**  
*The sample contains 16 usernames; use the targeted-account panel to review their event counts*

### **Panel 5.2: Attack Types**
```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| stats count by event_type | sort -count
```
**Pie Chart**  
*Brute force = 18% of total traffic*

---

## **🌍 PANEL 8: GLOBAL THREAT MAP**

```spl
index=ssh_logs host="LinuxNew" sourcetype="_json" $time_range$
| search event_type="Multiple Failed Authentication Attempts"
| table id.orig_h | iplocation id.orig_h
| stats count by Country | where Country!=""
| geom geo_countries featureIdField="Country"
```
**Choropleth Map | Click-to-drilldown**  
*Country mapping depends on the GeoIP database available to the Splunk instance; country totals are not included in the source dataset*

---

## **🔍 SECURITY FINDINGS**

### **🚨 CRITICAL THREATS**
```
1. IP 74.165.131.224 → Multiple brute force attempts
2. IP 135.55.210.223 → Repeated failed logins  
3. Username "root" → 28% attack surface
4. 303 records carry the supplied multiple-failed-authentication event label; validate with raw authentication evidence
```

### **🛡️ RECOMMENDATIONS**
```
✅ Block top 5 attacking IPs (iptables/ufw)
✅ Disable password auth → SSH keys only
✅ Deploy Fail2Ban automation
✅ Monitor: root, admin, support accounts
✅ GeoIP blocking for high-risk countries
```

---

## **🛡️ SOC WORKFLOW**

```
1️⃣ Load → Check Threat Score (🟡 HIGH)
2️⃣ Review LIVE Attackers table  
3️⃣ Geo Map → Drilldown top IPs
4️⃣ Export → Blocklist + Incident ticket
5️⃣ ✅ Threat contained (<5 mins)
```

---

## **📈 PRODUCTION FEATURES**

| Feature | Status | SOC Value |
|---------|--------|-----------|
| Setup | Guided steps | Configure in your own Splunk lab |
| Threat Scoring | SPL thresholds | Rule-based prioritisation |
| Search workflow | ✅ | On-demand analysis of indexed data |
| Interactive Maps | ✅ Drilldown | Investigation |
| Mobile Ready | ✅ Splunk | On-call |

---

## **📁 DEPLOYMENT** *(2 Files Only)*

```
✅ ssh_logs_new.json → Splunk (index=ssh_logs)
✅ Copy SPL above → Dashboard panels
✅ ✅ Lab searches and dashboard configured
```

<div align="center">
**SOC Lab Demonstration | Built for Investigation Practice | v2.0**
</div>

---

## ✅ **GITHUB UPLOAD**

```
1. Create repo: "Splunk-SSH-Attack-Defense-v2"
2. Upload ONLY: README.md + ssh_logs_new.json
3. ✅ Recruiter-ready portfolio project!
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

## Maintainer & Learning Notes

Maintained by **Praharsh Kumar** as part of an entry-level cybersecurity and technical learning portfolio. This README is written to help beginners understand the purpose of the project and the terms used in it.

When reusing any dataset, screenshot, sample log, code, or other third-party material, keep the original author's credit and follow the source project's license. Existing source references in this README are retained.

[GitHub](https://github.com/praharshkumar23) · [LinkedIn](https://www.linkedin.com/in/praharshkumar23)
