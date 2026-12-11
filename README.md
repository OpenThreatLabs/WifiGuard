<div align="center">

# 🛡️ WiFiGuard

### *Real-Time Rogue Access Point & Evil Twin Detection System*

[![Rust](https://img.shields.io/badge/Rust-Backend%20Engine-000000?style=for-the-badge&logo=rust)](https://www.rust-lang.org/)
[![Axum](https://img.shields.io/badge/Axum-API%20Server-000000?style=for-the-badge&logo=rust)](https://github.com/tokio-rs/axum)
[![Tokio](https://img.shields.io/badge/Tokio-Async%20Runtime-000000?style=for-the-badge&logo=rust)](https://tokio.rs/)

[![Next.js](https://img.shields.io/badge/Next.js-App%20Router-black?style=for-the-badge&logo=next.js)](https://nextjs.org/)
[![React](https://img.shields.io/badge/React-UI%20Framework-20232A?style=for-the-badge&logo=react)](https://react.dev/)
[![TypeScript](https://img.shields.io/badge/TypeScript-Frontend-3178C6?style=for-the-badge&logo=typescript)](https://www.typescriptlang.org/)
[![Tailwind CSS](https://img.shields.io/badge/Tailwind%20CSS-Styling-38B2AC?style=for-the-badge&logo=tailwind-css)](https://tailwindcss.com/)
[![SQLite](https://img.shields.io/badge/SQLite-Database-003B57?style=for-the-badge&logo=sqlite)](https://www.sqlite.org/)

<br />

**Not every familiar Wi-Fi network is trustworthy.**

WiFiGuard is a wireless security monitoring platform designed to identify suspicious access points and potential Evil Twin attacks. By combining wireless telemetry collection, trusted network baselines, multi-indicator anomaly detection, and risk assessment, WiFiGuard provides centralized visibility into nearby wireless threats.

</div>

---

## 📌 Table of Contents

- [⚡ The Problem](#-the-problem)
- [💡 Our Solution](#-our-solution)
- [🎯 Key Features](#-key-features)
- [🧠 Core Innovation: Multi-Indicator Detection Engine](#-core-innovation-multi-indicator-detection-engine)
- [🕹️ Evil Twin Attack Scenario](#️-evil-twin-attack-scenario)
- [🛠️ Tech Stack](#️-tech-stack)
- [🔒 Security Considerations](#-security-considerations)

---

## ⚡ The Problem

Wireless networks are vulnerable to impersonation attacks, particularly **Evil Twin attacks**, where malicious access points imitate legitimate Wi-Fi networks to deceive unsuspecting users.

These attacks introduce several security challenges:

- 🪞 **SSID Impersonation:** Malicious access points replicate the names of trusted wireless networks.
- 🧬 **BSSID Spoofing:** Attackers may manipulate hardware addresses to impersonate legitimate access points.
- 🔓 **Encryption Downgrade:** Fraudulent networks may advertise weaker security configurations.
- 📶 **Signal Anomalies:** Unexpected RSSI variations may indicate suspicious access point behavior.
- 👁️ **Limited Network Visibility:** Users lack centralized tools to monitor and investigate suspicious wireless activity.

Traditional wireless network interfaces primarily provide connectivity information. They do not necessarily explain whether an observed access point is suspicious or why it should be investigated.

---

## 💡 Our Solution

WiFiGuard transforms wireless network monitoring into a structured security analysis process.

It combines multiple detection mechanisms to identify potentially malicious access points:

1. **Wireless Telemetry Collection:** Collects available information about nearby wireless access points.
2. **Trusted Baseline Management:** Maintains reference characteristics of known and trusted networks.
3. **Multi-Indicator Detection:** Evaluates BSSID changes, vendor information, encryption configurations, RSSI, and channel characteristics.
4. **Risk Assessment Engine:** Combines suspicious indicators into an anomaly-based risk score.
5. **Centralized Security Dashboard:** Presents discovered networks, detection results, and security alerts through a unified interface.

### 🔄 Detection Pipeline

```mermaid
flowchart TD
    A["📡 Wireless Environment"] --> B["📥 Telemetry Collector"]
    B --> C["🔍 Network Information Extraction"]
    C --> D["🗄️ Trusted Baseline Comparison"]
    D --> E["🧠 Anomaly Detection Engine"]
    E --> F["📊 Risk Assessment"]
    F --> G["⚙️ Axum API Server"]
    G --> H["🖥️ Next.js Dashboard"]
    H --> I["🚨 Threat Alerts & Network Analysis"]
```

---

## 🎯 Key Features

| Feature | Description |
| :--- | :--- |
| **📡 Wireless Monitoring** | Collects available information about nearby wireless access points. |
| **🪞 Evil Twin Detection** | Identifies potential access point impersonation through trusted baseline comparison. |
| **🧬 BSSID Analysis** | Examines access point identifiers and suspicious changes. |
| **🏷️ Vendor Verification** | Uses MAC address OUI information as a supporting detection indicator. |
| **🔐 Encryption Analysis** | Identifies unexpected wireless security configuration changes. |
| **📶 Signal Analysis** | Evaluates RSSI and channel variations for suspicious behavior. |
| **📊 Risk Assessment** | Calculates anomaly-based risk scores for observed access points. |
| **🚨 Threat Alerts** | Highlights suspicious networks and their associated detection indicators. |
| **🖥️ Security Dashboard** | Provides a centralized view of wireless network activity and security status. |

---

## 🧠 Core Innovation: Multi-Indicator Detection Engine

WiFiGuard does not rely on a single network characteristic to identify suspicious access points.

Instead, it evaluates multiple wireless indicators together to provide a more meaningful assessment of potential threats.

### 🔬 Detection Indicators

| Indicator | Purpose |
| :--- | :--- |
| **SSID** | Identifies networks advertising known network names. |
| **BSSID** | Compares observed access point identifiers against trusted records. |
| **Vendor OUI** | Checks hardware vendor information for inconsistencies. |
| **Encryption** | Identifies unexpected changes in advertised security configurations. |
| **RSSI** | Evaluates unusual signal-strength variations. |
| **Channel** | Examines channel differences and suspicious changes. |

### 📊 Risk Classification

WiFiGuard uses an anomaly-based scoring model to classify suspicious network behavior.

| Risk Score | Classification | Severity |
| :---: | :--- | :--- |
| **0–25** | 🟢 Low | Normal |
| **26–65** | 🟡 Medium | Suspicious |
| **66–100** | 🔴 High | Critical |

The risk score represents the severity of observed anomalies, not a statistically calibrated probability of an attack.

> **Detection Principle:** A different BSSID with the same SSID does not independently prove an Evil Twin attack. Legitimate networks can have multiple access points sharing an SSID. WiFiGuard evaluates multiple indicators together.

---

## 🕹️ Evil Twin Attack Scenario

Consider a user connecting to a familiar wireless network in a public location.

An additional access point appears with characteristics resembling the trusted network.

### Scenario: Suspicious Access Point Detected

```text
┌────────────────────────────────────────────────────┐
│                  TRUSTED NETWORK                   │
├────────────────────────────────────────────────────┤
│ SSID     : Campus_WiFi                             │
│ BSSID    : AA:BB:CC:11:22:33                       │
│ Security : WPA2                                    │
│ Channel  : 6                                       │
└────────────────────────────────────────────────────┘
                           |
                           | Network Monitoring
                           v
┌────────────────────────────────────────────────────┐
│              SUSPICIOUS ACCESS POINT               │
├────────────────────────────────────────────────────┤
│ SSID     : Campus_WiFi                             │
│ BSSID    : DD:EE:FF:44:55:66                       │
│ Security : Open                                    │
│ Channel  : 11                                      │
└────────────────────────────────────────────────────┘
                           |
                           v
┌────────────────────────────────────────────────────┐
│               WIFI GUARD DETECTION                 │
├────────────────────────────────────────────────────┤
│ - BSSID differs from trusted baseline              │
│ - Vendor information requires verification         │
│ - Encryption configuration differs                 │
│ - Channel characteristics differ                   │
└────────────────────────────────────────────────────┘
                           |
                           v
┌────────────────────────────────────────────────────┐
│                  RISK ASSESSMENT                   │
├────────────────────────────────────────────────────┤
│                                                    │
│          Suspicious Network Identified             │
│             Risk Score Calculated                  │
│            Security Alert Generated                │
│                                                    │
└────────────────────────────────────────────────────┘
```

*Illustrative scenario. The observed differences are investigation indicators, not conclusive proof of an Evil Twin attack.*

---

## 🛠️ Tech Stack

| Category | Technology |
| :--- | :--- |
| **Backend Language** | Rust |
| **Backend Framework** | Axum |
| **Asynchronous Runtime** | Tokio |
| **Frontend Framework** | Next.js |
| **UI Library** | React |
| **Frontend Language** | TypeScript |
| **Styling** | Tailwind CSS |
| **Data Exchange** | JSON |
| **Database** | SQLite |
| **Supported Environments** | Windows / Linux |

---

## 🔒 Security Considerations

WiFiGuard is designed for defensive wireless security monitoring, academic research, and authorized network testing.

- **Authorized Monitoring:** Monitor only wireless environments you have permission to assess.
- **Baseline Reliability:** Trusted reference information is essential for meaningful anomaly detection.
- **False Positive Awareness:** Individual indicators should not be treated as definitive proof of an attack.
- **Data Protection:** Protect collected wireless telemetry and associated identifying information.
- **Responsible Testing:** Avoid connecting to suspicious access points during security assessments.

---

<div align="center">

### 🛡️ Making Wireless Networks More Transparent. One Access Point at a Time.

**WiFiGuard — Wireless Security Monitoring & Evil Twin Detection**

<sub>Built with a focus on cybersecurity, wireless network visibility, and proactive threat detection.</sub>

</div>