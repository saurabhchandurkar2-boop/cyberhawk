"""Threat knowledge: MITRE ATT&CK mapping and defensive playbooks."""

THREATS = {
    "port_scan": {
        "name": "Port scan", "severity": "Medium", "mitre": "T1046 Network Service Discovery",
        "meaning": "One source is probing many ports to find which services are open.",
        "actions": ["Block or rate-limit the source at the firewall", "Close services that need not be exposed",
                    "Check whether the same source later connected successfully"]},
    "brute_force": {
        "name": "Brute-force login", "severity": "High", "mitre": "T1110 Brute Force",
        "meaning": "Repeated similar login sessions suggest password guessing.",
        "actions": ["Check authentication logs for a successful login from this source", "Enable MFA and account lockout",
                    "Block the source and restrict remote access to a VPN"]},
    "dos": {
        "name": "Denial of service", "severity": "High", "mitre": "T1498 Network Denial of Service",
        "meaning": "Very high packet volume is aimed at a service and may exhaust it.",
        "actions": ["Apply rate limiting and SYN cookies", "Ask the ISP or CDN to filter upstream",
                    "Monitor service health and capacity"]},
    "botnet_beacon": {
        "name": "Botnet beaconing", "severity": "Critical", "mitre": "T1071 Application Layer Protocol (C2)",
        "meaning": "A host sends small, very regular connections, typical of malware checking in.",
        "actions": ["Isolate the host from the network", "Run an endpoint malware scan and review processes",
                    "Block the destination and search other hosts for the same pattern"]},
    "data_exfiltration": {
        "name": "Data exfiltration", "severity": "Critical", "mitre": "T1048 Exfiltration Over Alternative Protocol",
        "meaning": "An unusually large, mostly outbound transfer may be data leaving the network.",
        "actions": ["Confirm with the host owner whether this was a backup or upload",
                    "Isolate the host and block the destination if unexplained", "Identify which files were accessed"]},
    "unknown_anomaly": {
        "name": "Unknown anomaly", "severity": "Low", "mitre": "Not mapped",
        "meaning": "Traffic does not match learned normal behaviour or any known attack class.",
        "actions": ["Review the flow details manually", "Check whether a new application or job was deployed",
                    "If legitimate, include it in the next training set"]},
}
SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
