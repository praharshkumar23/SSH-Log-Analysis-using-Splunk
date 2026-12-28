# SSH Authentication Log Analysis with Splunk

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=600&size=20&duration=3200&pause=900&color=2563EB&center=true&vCenter=true&width=760&lines=SSH+Authentication+Analysis;Brute+Force+Investigation;SPL+and+SOC+Triage" alt="Animated project tagline" />
</p>

<p align="center">
  <img alt="Splunk" src="https://img.shields.io/badge/SIEM-Splunk-000000?logo=splunk" />
  <img alt="Telemetry" src="https://img.shields.io/badge/Telemetry-SSH%20%2F%20Zeek-blue" />
  <img alt="Sample" src="https://img.shields.io/badge/Sample-1%2C200%20records-2F855A" />
</p>

A Splunk lab for reviewing SSH connection and authentication records, grouping login outcomes, identifying concentrated failed-authentication activity, and documenting investigation pivots.

The repository includes the sample dataset and this README with starter SPL. The data should be treated as a lab sample, not production telemetry.

## Dataset profile

The committed `ssh_logs_new.json` file contains newline-delimited JSON records.

| Measure | Observed value |
|---|---:|
| Total records | 1,200 |
| Unique source IPs | 50 |
| Unique usernames | 16 |
| Successful SSH Login labels | 306 |
| Failed SSH Login labels | 305 |
| Multiple Failed Authentication Attempts labels | 303 |
| Connection Without Authentication labels | 286 |

The `event_type` values above are labels already present in the dataset. They describe the sample records; they are not independent proof that a Splunk detection rule identified an attack. Build and validate your own logic from the underlying fields.

The event timestamps are tightly clustered in the supplied sample. Do not use this dataset to claim realistic attack duration, long-term rates or production time-to-detect measurements.

## Quick start

1. Start Splunk Enterprise.
2. Go to **Settings → Add Data → Upload**.
3. Upload `ssh_logs_new.json`.
4. Use sourcetype `_json` and create/select the index `ssh_logs`.
5. Search the index and confirm that fields such as `auth_success`, `auth_attempts`, `username` and `id.orig_h` are extracted.

```spl
index=ssh_logs sourcetype=_json
| head 10
```

## Investigation queries

### 1. Review event categories

```spl
index=ssh_logs sourcetype=_json
| stats count by event_type
| sort - count
```

This is a dataset inventory query. It uses labels supplied with the sample.

### 2. Compare authentication outcomes

```spl
index=ssh_logs sourcetype=_json
| stats
    count(eval(auth_success=true)) AS successful_records
    count(eval(auth_success=false)) AS failed_records
    count(eval(isnull(auth_success))) AS records_without_auth_result
```

Records without an authentication result should not automatically be classified as successful or failed logins.

### 3. Review failed-authentication activity by source and account

```spl
index=ssh_logs sourcetype=_json auth_success=false
| stats
    count AS event_records
    sum(auth_attempts) AS reported_attempts
    by id.orig_h username
| sort - reported_attempts
| head 20
```

Use the source IP and username as pivots. Validate the meaning of `auth_attempts` in the sample before interpreting the sum as a count of distinct login attempts.

### 4. Build a timeline for one source

```spl
index=ssh_logs sourcetype=_json id.orig_h="<SOURCE_IP>"
| sort 0 _time
| table _time id.orig_h id.resp_h username auth_success auth_attempts event_type
```

Replace `<SOURCE_IP>` with a value from your search results. Check timezone and timestamp quality before drawing conclusions about event spacing.

## Investigation workflow

1. Confirm the selected index, sourcetype, time range and parsed fields.
2. Separate successful logons, failed logons and records without an authentication outcome.
3. Group failures by source and target account.
4. Review whether the failures are concentrated, distributed or associated with a later successful login.
5. Correlate with host, firewall, VPN and identity telemetry where available.
6. Record the evidence, alternative explanations, confidence and escalation recommendation.

A source IP is not necessarily an individual attacker; NAT, VPNs and shared gateways can affect attribution. A failed-login burst is a signal to investigate, not a verdict.

## Scope and limitations

- The committed sample contains 1,200 records, not 50,000+.
- The data includes SSH-style connection fields and authentication labels; this repository does not include a running SSH sensor or live ingestion pipeline.
- Geographic attribution is not included in the dataset itself. Do not claim a country count unless you document the GeoIP source, lookup date and results.
- The sample timestamps are too tightly grouped to support realistic long-duration rate analysis.
- Threat thresholds should be tested against a known baseline and both benign and suspicious records.
- No production monitoring, automated blocking or live alerting is included.

## References

- [Splunk Search Reference](https://docs.splunk.com/Documentation/Splunk/latest/SearchReference/WhatsInThisManual)
- [MITRE ATT&CK — Brute Force (T1110)](https://attack.mitre.org/techniques/T1110/)

Maintained by [Praharsh Kumar](https://github.com/praharshkumar23) as a practical SOC learning lab.
