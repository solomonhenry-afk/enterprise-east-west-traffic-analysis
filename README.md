# Enterprise East-West Traffic Analysis

## Overview

This project documents an enterprise east-west traffic analysis exercise focused on identifying, validating, and reducing unnecessary internal communication between systems.

While perimeter security is important, many real-world attacks become dangerous after initial access. Attackers commonly move laterally through internal networks using services such as SMB, RDP, WinRM, LDAP, Kerberos, DNS, and administrative protocols. East-west traffic analysis helps identify where those paths exist, whether they are justified, and how they can be controlled.

The project combined pfSense firewall visibility, Suricata IDS telemetry, Windows event evidence, Kali-based validation, and Splunk investigation to assess internal communication paths across the enterprise lab.

## Objectives

* Identify internal host-to-host communication paths.
* Analyze east-west traffic between endpoints, servers, and infrastructure systems.
* Validate exposure to common lateral-movement protocols.
* Review firewall policy and segmentation effectiveness.
* Use Suricata and Splunk to investigate internal traffic activity.
* Document risk, evidence, remediation opportunities, and residual risk.
* Establish a repeatable methodology for enterprise lateral-movement analysis.

## Environment Scope

| System                             | Role                                      | East-West Analysis Focus                                   |
| ---------------------------------- | ----------------------------------------- | ---------------------------------------------------------- |
| pfSense                            | Firewall, routing, and policy enforcement | Internal rule validation, traffic control, logging         |
| Suricata                           | Network IDS                               | Internal alert visibility and protocol detection           |
| Windows Server / Domain Controller | Active Directory services                 | LDAP, Kerberos, SMB, DNS, privileged service exposure      |
| Windows Client                     | Enterprise endpoint                       | Authentication, SMB, RDP, endpoint-to-server communication |
| Kali Linux                         | Security engineering workstation          | Controlled validation, scanning, and evidence collection   |
| Splunk Enterprise                  | SIEM                                      | Centralized search, investigation, and correlation         |

## What Is East-West Traffic?

East-west traffic is communication between systems inside the enterprise environment rather than traffic entering or leaving the network.

```text
Internet
   │
   ▼
[ Perimeter / North-South Traffic ]
   │
   ▼
──────────────── Enterprise Network ────────────────
   │                    │                    │
   ▼                    ▼                    ▼
Windows Client  ───►  Domain Controller  ───►  File / Application Services
      │                     │
      └────► Management / Administrative Services
```

Examples of east-west traffic include:

* A workstation authenticating to Active Directory.
* A client requesting Kerberos tickets from a Domain Controller.
* SMB communication between an endpoint and a server.
* DNS queries to internal infrastructure.
* RDP or WinRM administrative access.
* LDAP queries against Active Directory.
* Lateral-movement attempts using privileged credentials.

## Lateral-Movement Protocols Reviewed

| Protocol | Common Use                          | Security Risk                                        |
| -------- | ----------------------------------- | ---------------------------------------------------- |
| SMB      | File sharing, remote administration | Credential theft, remote execution, lateral movement |
| RDP      | Remote desktop administration       | Unauthorized interactive access                      |
| WinRM    | Remote PowerShell administration    | Remote command execution                             |
| LDAP     | Active Directory queries            | Domain reconnaissance and identity exposure          |
| Kerberos | Enterprise authentication           | Ticket abuse and privilege escalation                |
| DNS      | Name resolution                     | Internal discovery and command-and-control signaling |
| RPC      | Windows service communication       | Remote administration and service abuse              |
| ICMP     | Network diagnostics                 | Host discovery and reconnaissance                    |

## Enterprise East-West Analysis Methodology

```text
Asset Identification
        │
        ▼
Traffic Baseline
        │
        ▼
Protocol and Service Discovery
        │
        ▼
Firewall Policy Review
        │
        ▼
IDS and SIEM Investigation
        │
        ▼
Lateral-Movement Risk Assessment
        │
        ▼
Remediation Recommendations
        │
        ▼
Residual-Risk Review
```

## Analysis Activities

### 1. Internal Asset and Service Identification

The first step was identifying the systems that participate in internal enterprise communication.

Key assets included:

* Windows client endpoints.
* Active Directory Domain Controller.
* pfSense firewall and routing infrastructure.
* Kali Linux security engineering workstation.
* Splunk Enterprise SIEM platform.
* Suricata IDS sensor.

The analysis considered both required business communication and unnecessary service exposure.

### 2. Internal Port and Service Validation

Controlled validation was used to identify exposed internal services and understand which protocols were reachable between systems.

Examples of services reviewed:

* SMB on TCP `445`
* RDP on TCP `3389`
* WinRM on TCP `5985` and `5986`
* LDAP on TCP `389`
* LDAPS on TCP `636`
* Kerberos on TCP/UDP `88`
* DNS on TCP/UDP `53`
* RPC on TCP `135`
* ICMP for host discovery

The objective was not simply to identify open ports, but to determine whether each path was necessary, appropriately restricted, and monitored.

### 3. Firewall Policy Review

pfSense policy controls determine whether internal hosts can communicate freely or whether traffic is segmented by role.

Key review areas included:

* Broad allow rules between internal systems.
* Unnecessary access to administrative services.
* Management-interface exposure.
* Logging coverage for internal traffic.
* Segmentation between endpoint, server, management, and Tier Zero systems.
* Rule order and explicit deny behavior.

### 4. Suricata IDS Visibility

Suricata was used to validate whether suspicious internal traffic could be observed and investigated.

Relevant detection categories included:

* Port scans and service discovery.
* SMB activity.
* ICMP-based host discovery.
* Suspicious connection attempts.
* Policy violations.
* Emerging Threats signatures where applicable.

Suricata `eve.json` telemetry was preserved as evidence and prepared for centralized analysis through Splunk.

### 5. Windows Authentication and Identity Evidence

Windows event telemetry provides critical context for east-west analysis because many internal connections are tied to identity activity.

Relevant events include:

| Event ID | Meaning                           | East-West Relevance                                   |
| -------- | --------------------------------- | ----------------------------------------------------- |
| `4624`   | Successful logon                  | Validates authentication activity between systems     |
| `4625`   | Failed logon                      | Identifies brute-force or invalid credential attempts |
| `4768`   | Kerberos TGT requested            | Indicates initial Kerberos authentication             |
| `4769`   | Kerberos service ticket requested | Indicates access to domain services                   |
| `4776`   | Credential validation             | Indicates NTLM authentication activity                |
| `5140`   | Network share accessed            | Indicates SMB share access                            |
| `5145`   | Detailed file-share access        | Supports SMB investigation                            |

### 6. Splunk Investigation

Splunk centralized available firewall, Suricata, and Windows telemetry for investigation.

Example searches used during analysis:

```spl
index=main source=suricata
| table _time alert.signature alert.category alert.severity src_ip dest_ip proto
```

```spl
index=main source=suricata
| stats count by src_ip dest_ip proto alert.signature
| sort - count
```

```spl
index=main EventCode=4624 OR EventCode=4625 OR EventCode=4768 OR EventCode=4769
| table _time host EventCode Account_Name Source_Network_Address
```

These searches help identify repeated connections, suspicious protocol use, authentication patterns, and potential lateral-movement paths.

## East-West Traffic Risk Matrix

| Finding Area          | Risk   | Potential Impact                                | Recommended Control                                          |
| --------------------- | ------ | ----------------------------------------------- | ------------------------------------------------------------ |
| Broad SMB access      | High   | Lateral movement, remote execution, share abuse | Restrict SMB to approved systems and segments                |
| Unrestricted RDP      | High   | Unauthorized interactive access                 | Limit RDP to management networks and approved administrators |
| WinRM exposure        | High   | Remote PowerShell execution                     | Restrict WinRM and enforce privileged access controls        |
| Excessive LDAP access | Medium | Domain reconnaissance                           | Limit LDAP exposure and monitor unusual queries              |
| Kerberos anomalies    | High   | Ticket abuse and privilege escalation           | Monitor Kerberos events and protect privileged accounts      |
| ICMP host discovery   | Medium | Network reconnaissance                          | Limit unnecessary ICMP and monitor scan behavior             |
| Weak segmentation     | High   | Rapid lateral movement                          | Separate users, servers, management, and Tier Zero assets    |
| Insufficient logging  | Medium | Reduced investigation capability                | Centralize firewall, IDS, and Windows telemetry              |

## Recommended Segmentation Model

```text
┌─────────────────────────────────────────────────────────────┐
│                        Enterprise Network                   │
├─────────────────────────────────────────────────────────────┤
│ User Endpoint Segment                                       │
│ - Windows clients                                           │
│ - Restricted access to administrative services              │
├─────────────────────────────────────────────────────────────┤
│ Server Segment                                              │
│ - Application and file services                             │
│ - Controlled SMB, LDAP, DNS, and application access         │
├─────────────────────────────────────────────────────────────┤
│ Management Segment                                          │
│ - Approved administrative workstations                      │
│ - Restricted RDP, WinRM, SSH, and firewall administration   │
├─────────────────────────────────────────────────────────────┤
│ Tier Zero Segment                                           │
│ - Domain Controllers                                        │
│ - Identity infrastructure                                   │
│ - Strict administrative and authentication boundaries       │
└─────────────────────────────────────────────────────────────┘
```

## Evidence Collected

| Evidence Type                      | Purpose                                                        |
| ---------------------------------- | -------------------------------------------------------------- |
| pfSense firewall screenshots       | Validate internal policy enforcement and segmentation controls |
| Suricata alerts                    | Identify suspicious internal traffic and scanning behavior     |
| `eve.json` telemetry               | Preserve structured IDS evidence                               |
| Splunk searches                    | Centralize and investigate internal security telemetry         |
| Windows Security events            | Validate authentication, Kerberos, and share-access activity   |
| Port and service validation output | Identify internal service exposure                             |
| Architecture diagrams              | Document communication paths and segmentation boundaries       |

## Security Outcomes

* Identified common lateral-movement protocols and their associated risk.
* Established visibility into internal traffic through firewall, IDS, and SIEM telemetry.
* Validated the importance of segmentation between endpoints, servers, management systems, and Tier Zero assets.
* Connected network activity with Windows authentication evidence.
* Produced a repeatable methodology for investigating internal communication paths.
* Defined remediation recommendations for reducing unnecessary east-west access.

## Residual Risk

Even after segmentation and monitoring improvements, residual risk may remain because of:

* Required business services such as SMB, Kerberos, DNS, and LDAP.
* Privileged administrator access requirements.
* Configuration drift and newly introduced firewall rules.
* Incomplete logging coverage.
* Credential compromise that occurs before detection.
* Unmanaged or unknown internal assets.

Residual risk should be reviewed through recurring firewall audits, identity reviews, IDS tuning, Splunk monitoring, and remediation tracking.

## Future Improvements

* Implement explicit microsegmentation between critical assets.
* Create Splunk dashboards for east-west protocol trends.
* Add automated detection for SMB, RDP, WinRM, and Kerberos anomalies.
* Expand Suricata-to-MITRE ATT&CK enrichment.
* Build baselines for normal authentication and service-access behavior.
* Add asset criticality and risk scoring to internal traffic investigations.
* Integrate identity-governance controls with network-segmentation policy.
* Automate firewall-rule review and segmentation validation.

## Conclusion

East-west traffic analysis is essential because internal trust relationships often determine how far an attacker can move after initial access. By analyzing protocols, firewall policy, IDS alerts, authentication telemetry, and SIEM evidence together, defenders can identify unnecessary access paths and reduce lateral-movement opportunity.

This project demonstrates how enterprise network security becomes more effective when visibility, segmentation, identity awareness, and continuous validation operate as one defensive system.

---

# 💻 Tech Stack

<div align="center">

![pfSense](https://img.shields.io/badge/pfSense-212121?style=for-the-badge)
![Suricata](https://img.shields.io/badge/Suricata-EF3B2D?style=for-the-badge)
![Splunk](https://img.shields.io/badge/Splunk-000000?style=for-the-badge\&logo=splunk\&logoColor=white)
![Windows Server](https://img.shields.io/badge/Windows_Server-0078D4?style=for-the-badge\&logo=windows\&logoColor=white)
![Active Directory](https://img.shields.io/badge/Active_Directory-003366?style=for-the-badge\&logo=microsoft\&logoColor=white)
![Kali Linux](https://img.shields.io/badge/Kali_Linux-557C94?style=for-the-badge\&logo=kalilinux\&logoColor=white)

![Nmap](https://img.shields.io/badge/Nmap-00457C?style=for-the-badge)
![SMB](https://img.shields.io/badge/SMB-0067B8?style=for-the-badge)
![Kerberos](https://img.shields.io/badge/Kerberos-005A9C?style=for-the-badge)
![LDAP](https://img.shields.io/badge/LDAP-006699?style=for-the-badge)
![WinRM](https://img.shields.io/badge/WinRM-2F4F4F?style=for-the-badge)
![RDP](https://img.shields.io/badge/RDP-005A9C?style=for-the-badge)
![MITRE ATT%26CK](https://img.shields.io/badge/MITRE_ATT%26CK-CC0000?style=for-the-badge)
![Network Segmentation](https://img.shields.io/badge/Network_Segmentation-005A9C?style=for-the-badge)
![Lateral Movement](https://img.shields.io/badge/Lateral_Movement-8B0000?style=for-the-badge)
![Threat Hunting](https://img.shields.io/badge/Threat_Hunting-6A0DAD?style=for-the-badge)

</div>

---

# 📊 GitHub Analytics

<div align="center">

<img height="170" src="https://github-readme-stats.vercel.app/api?username=solomonhenry-afk&show_icons=true&theme=chartreuse-dark&hide_border=true"/>

<img height="170" src="https://github-readme-streak-stats.herokuapp.com/?user=solomonhenry-afk&theme=chartreuse-dark&hide_border=true"/>

</div>

<br>

<div align="center">

<img width="80%" src="https://github-profile-summary-cards.vercel.app/api/cards/profile-details?username=solomonhenry-afk&theme=github_dark"/>

</div>

---

# 📈 Repository Visitors

<div align="center">

![](https://komarev.com/ghpvc/?username=solomonhenry-afk\&style=for-the-badge\&color=brightgreen)

</div>

---

#  Author

## BASSEY SOLOMON HENRY

**Cybersecurity Engineer | SOC Analyst | Detection Engineer | Purple Team | Active Directory Security | SIEM | Enterprise Security**

Passionate about building enterprise-scale security laboratories that simulate real-world attack chains, validate defensive controls, strengthen detection engineering capabilities, and bridge offensive security with enterprise defense through hands-on Purple Team operations.

---

# 🤝 Connect With Me

<div align="center">

 **LinkedIn**

https://www.linkedin.com/in/bassey-solomon-henry/

🌐 **GitHub**

https://github.com/solomonhenry-afk/Bassey-Solomon-Henry

📧 **Email**

[solomon_henry111@outlook.com](mailto:solomon_henry111@outlook.com)

</div>

---

#  Personal Philosophy

> **"A network is only as secure as its internal trust boundaries; every connection should be intentional, observable, and limited to the access the business truly requires."**

### — Solomon Henry

---

<div align="center">

##  Enterprise Security Evolution

*Building modern cybersecurity expertise through enterprise attack simulation, Active Directory security, Detection Engineering, Purple Team validation, Threat Hunting, Digital Forensics, and Security Automation.*

**Enterprise Security Evolution is a multi-domain cybersecurity engineering portfolio documenting the design, execution, validation, and detection of enterprise attack simulations across Active Directory, Detection Engineering, Purple Team Operations, Cloud Security, Threat Hunting, Digital Forensics, and Security Automation. Each domain builds on the previous one to reflect how modern enterprise security teams defend real-world environments.**

 **If you found this project valuable, consider starring the repository and following my cybersecurity journey.**

</div>
