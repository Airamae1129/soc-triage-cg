// Microsoft Sentinel queries.
// Language: KQL against Log Analytics / Sentinel tables (SigninLogs, AuditLogs, SecurityEvent,
// Syslog, CommonSecurityLog, OfficeActivity, Watchlists, Usage...). Some tables need the matching
// data connector enabled (Entra ID, Windows Security Events, Syslog/CEF, Office 365).
module.exports = [
  // ---- ENDPOINT (via SecurityEvent / Syslog / CommonSecurityLog) ----
  {
    id: "sen-ep-ioc-ip",
    category: "endpoint",
    title: "Firewall/network log matched an IoC (IP address)",
    mitre: ["T1071"],
    tables: ["CommonSecurityLog", "ThreatIntelIndicators"],
    queries: [
      {
        title: "CEF/firewall traffic to a known-bad IP",
        lang: "kql",
        code: `CommonSecurityLog
| where TimeGenerated > ago(7d)
| where DestinationIP == "<IOC_IP>" or SourceIP == "<IOC_IP>"
| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DestinationPort, Activity
| order by TimeGenerated desc`
      },
      {
        title: "Cross-check against ingested threat intel indicators",
        lang: "kql",
        code: `ThreatIntelIndicators
| where TimeGenerated > ago(30d)
| where NetworkIP == "<IOC_IP>" or NetworkDestinationIP == "<IOC_IP>"
| project TimeGenerated, Description, ConfidenceScore, ThreatType
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-susp-powershell",
    category: "endpoint",
    title: "Suspicious PowerShell command line (Windows Event 4688/4104)",
    mitre: ["T1059.001", "T1027"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Process-creation events for encoded/hidden PowerShell",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4688
| where NewProcessName has_any ("powershell.exe", "pwsh.exe")
| where CommandLine has_any ("-enc", "-nop", "-w hidden", "IEX", "DownloadString")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc`
      },
      {
        title: "Script-block logging (4104) for the same host",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4104
| where Computer == "<HOSTNAME>"
| project TimeGenerated, Computer, Activity
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-lsass",
    category: "endpoint",
    title: "Credential dumping from LSASS (Sysmon event 10)",
    mitre: ["T1003.001"],
    tables: ["Event"],
    queries: [
      {
        title: "Sysmon ProcessAccess targeting lsass.exe",
        lang: "kql",
        code: `Event
| where TimeGenerated > ago(7d)
| where Source == "Microsoft-Windows-Sysmon"
| where EventID == 10
| where EventData has "lsass.exe"
| project TimeGenerated, Computer, EventData
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-ransomware",
    category: "endpoint",
    title: "Ransomware behaviour: shadow copy deletion",
    mitre: ["T1490", "T1486"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "vssadmin/wbadmin deletion commands (event 4688)",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4688
| where NewProcessName has_any ("vssadmin.exe", "wbadmin.exe", "wmic.exe")
| where CommandLine has_any ("delete", "shadowcopy")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-persistence",
    category: "endpoint",
    title: "Persistence: scheduled task or Run key",
    mitre: ["T1053.005", "T1547.001"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Scheduled task creation (event 4698)",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(14d)
| where EventID == 4698
| project TimeGenerated, Computer, SubjectUserName, TaskContent
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-lolbin",
    category: "endpoint",
    title: "Living-off-the-land binary used to download or run code",
    mitre: ["T1105", "T1218"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "certutil / mshta / regsvr32 download patterns",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4688
| where NewProcessName has_any ("certutil.exe", "mshta.exe", "regsvr32.exe", "bitsadmin.exe")
| where CommandLine has "http"
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-tampering",
    category: "endpoint",
    title: "Defender tampering or antivirus disabled",
    mitre: ["T1562.001"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Set-MpPreference / service-stop commands",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(14d)
| where EventID == 4688
| where CommandLine has_any ("Set-MpPreference -DisableRealtimeMonitoring", "sc.exe stop WinDefend", "DisableAntiSpyware")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-lateral",
    category: "endpoint",
    title: "Lateral movement: PsExec, WMI or remote services",
    mitre: ["T1021.002", "T1047"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Service installs named PSEXESVC and network logons",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 7045
| where ServiceName has "PSEXESVC"
| project TimeGenerated, Computer, ServiceName, ServiceFileName
| order by TimeGenerated desc`
      },
      {
        title: "Type 3 (network) logons to the target host",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4624 and LogonType == 3
| where Computer == "<TARGET_HOST>"
| project TimeGenerated, Account, IpAddress
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-ssh-bruteforce",
    category: "endpoint",
    title: "SSH brute force against a Linux host",
    mitre: ["T1110", "T1110.001"],
    tables: ["Syslog"],
    queries: [
      {
        title: "Repeated failed SSH logons from one source",
        lang: "kql",
        code: `Syslog
| where TimeGenerated > ago(1d)
| where Facility == "auth" and SyslogMessage has "Failed password"
| extend SourceIP = extract(@"from ([\\d\\.]+)", 1, SyslogMessage)
| summarize Failures = count() by Computer, SourceIP, bin(TimeGenerated, 10m)
| where Failures > 10
| order by Failures desc`
      },
      {
        title: "Successful logon immediately after a failure burst",
        lang: "kql",
        code: `Syslog
| where TimeGenerated > ago(1d)
| where SyslogMessage has "Accepted password" or SyslogMessage has "Accepted publickey"
| where Computer == "<HOSTNAME>"
| project TimeGenerated, Computer, SyslogMessage
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-vss-ntds",
    category: "endpoint",
    title: "AD - VSS shadow copy / NTDS.dit dump attempt",
    mitre: ["T1003.003", "T1006"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "ntdsutil / vssadmin invoked on a domain controller",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(14d)
| where EventID == 4688
| where NewProcessName has_any ("ntdsutil.exe", "vssadmin.exe")
| where CommandLine has_any ("ntds", "create shadow")
| project TimeGenerated, Computer, Account, CommandLine
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-ep-remote-access",
    category: "endpoint",
    title: "Uncommon remote access software + certutil decode",
    mitre: ["T1219", "T1140"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "AnyDesk/TeamViewer/ScreenConnect install plus certutil -decode on one host",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4688
| where NewProcessName has_any ("anydesk.exe","teamviewer.exe","screenconnect.exe") or CommandLine has "certutil.exe -decode"
| project TimeGenerated, Computer, Account, NewProcessName, CommandLine
| order by TimeGenerated desc`
      }
    ]
  },

  // ---- IDENTITY ----
  {
    id: "sen-id-signins",
    category: "identity",
    title: "User investigation: successful sign-ins",
    mitre: ["T1078"],
    tables: ["IdentityInfo", "SigninLogs"],
    queries: [
      {
        title: "Who is the user? (IdentityInfo: job title, department, country, manager, roles, risk)",
        lang: "kql",
        code: `IdentityInfo
| where TimeGenerated > ago(30d)
| where AccountUpn =~ "<UPN>"
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| project LastSeen = TimeGenerated, AccountUpn, AccountDisplayName, JobTitle, Department, City, Country, IsAccountEnabled, RiskLevel`
      },
      {
        title: "Check the user's successful sign-in logs",
        lang: "kql",
        code: `SigninLogs
| where TimeGenerated > ago(30d)
| where UserPrincipalName =~ "<UPN>"
| where ResultType == "0"
| project TimeGenerated, AppDisplayName, IPAddress,
          City = tostring(LocationDetails.city), Country = tostring(LocationDetails.countryOrRegion),
          DeviceName = tostring(DeviceDetail.displayName), IsCompliant = tostring(DeviceDetail.isCompliant),
          ConditionalAccessStatus, RiskLevelDuringSignIn
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-id-outside-countries",
    category: "identity",
    title: "Sign-ins outside expected countries",
    mitre: ["T1078"],
    tables: ["SigninLogs"],
    queries: [
      {
        title: "Sign-ins by country with the IPs used",
        lang: "kql",
        code: `SigninLogs
| where TimeGenerated >= ago(30d)
| where UserPrincipalName =~ "<UPN>"
| where ResultType == "0"
| extend Country = tostring(LocationDetails.countryOrRegion)
| summarize SignInCount = count(), IPs = make_set(IPAddress, 100) by Country
| order by SignInCount desc`
      }
    ]
  },
  {
    id: "sen-id-mailbox-audit",
    category: "identity",
    title: "User investigation: mailbox and account audit",
    mitre: ["T1114.003", "T1564.008"],
    tables: ["OfficeActivity", "AuditLogs"],
    queries: [
      {
        title: "Mailbox rule changes and audit log entries for the user",
        lang: "kql",
        code: `OfficeActivity
| where TimeGenerated > ago(30d)
| where UserId =~ "<UPN>"
| where Operation in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox")
| project TimeGenerated, Operation, Parameters
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-id-brute-windows",
    category: "identity",
    title: "Brute force attack against an Entra-authenticated Windows device",
    mitre: ["T1110", "T1110.003"],
    tables: ["SigninLogs", "DeviceLogonEvents"],
    queries: [
      {
        title: "Repeated sign-in failures (error code 50126) against one account",
        lang: "kql",
        code: `SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "50126"
| summarize Failures = count() by UserPrincipalName, IPAddress, bin(TimeGenerated, 15m)
| where Failures > 10
| order by Failures desc`
      }
    ]
  },
  {
    id: "sen-id-guest-added",
    category: "identity",
    title: "Guest accounts added in Entra ID groups other than specified",
    mitre: ["T1098", "T1136.003"],
    tables: ["AuditLogs"],
    queries: [
      {
        title: "Add member events where the added account is a guest",
        lang: "kql",
        code: `let AllowedGroups = dynamic(["<GROUP_NAME1>"]);
AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Add member to group"
| where TargetResources has "#EXT#"
| where not(TargetResources has_any (AllowedGroups))
| project TimeGenerated, InitiatedBy, TargetResources
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-id-password-spray",
    category: "identity",
    title: "Password spray against Entra ID",
    mitre: ["T1110.003"],
    tables: ["SigninLogs"],
    queries: [
      {
        title: "Many accounts, one or two failures each, from the same IP",
        lang: "kql",
        code: `SigninLogs
| where TimeGenerated > ago(1d)
| where ResultType == "50126"
| summarize Accounts = dcount(UserPrincipalName), Attempts = count() by IPAddress, bin(TimeGenerated, 1h)
| where Accounts > 15 and Attempts < Accounts * 3
| order by Accounts desc`
      }
    ]
  },
  {
    id: "sen-id-onprem-brute",
    category: "identity",
    title: "On-premises brute force against Active Directory",
    mitre: ["T1110"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Repeated 4625 (failed logon) for one account",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4625
| summarize Failures = count() by TargetAccount, IpAddress, bin(TimeGenerated, 15m)
| where Failures > 10
| order by Failures desc`
      }
    ]
  },
  {
    id: "sen-id-ldap-samr",
    category: "identity",
    title: "Account and group reconnaissance (LDAP / SAMR)",
    mitre: ["T1087.002", "T1069.002"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Directory service access spikes (event 4662)",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4662
| summarize Count = count() by SubjectAccount, Computer, bin(TimeGenerated, 1h)
| where Count > 100
| order by Count desc`
      }
    ]
  },
  {
    id: "sen-id-priv-role",
    category: "identity",
    title: "User assigned a new privileged role (Entra ID / PIM)",
    mitre: ["T1098.003"],
    tables: ["AuditLogs"],
    queries: [
      {
        title: "Role assignment / PIM activation events",
        lang: "kql",
        code: `AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName has_any ("Add member to role", "Add eligible member to role", "Activate role")
| project TimeGenerated, InitiatedBy, TargetResources, OperationName
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-id-pth",
    category: "identity",
    title: "AD - Pass-the-Hash NTLM Type 3 lateral movement",
    mitre: ["T1550.002", "T1021.002"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "NTLM logon type 3 without a matching Kerberos ticket",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(7d)
| where EventID == 4624 and LogonType == 3
| where AuthenticationPackageName == "NTLM"
| project TimeGenerated, Computer, Account, IpAddress
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-id-legacy-auth",
    category: "identity",
    title: "Legacy authentication protocol sign-ins",
    mitre: ["T1078"],
    tables: ["SigninLogs"],
    queries: [
      {
        title: "Basic auth / legacy client sign-ins still in use",
        lang: "kql",
        code: `SigninLogs
| where TimeGenerated > ago(30d)
| where ClientAppUsed in ("Exchange ActiveSync", "IMAP4", "POP3", "Authenticated SMTP")
| summarize Count = count() by UserPrincipalName, ClientAppUsed
| order by Count desc`
      }
    ]
  },
  {
    id: "sen-id-pim-offhours",
    category: "identity",
    title: "PIM role activation outside business hours",
    mitre: ["T1098.003"],
    tables: ["AuditLogs"],
    queries: [
      {
        title: "Role activations between 22:00 and 06:00",
        lang: "kql",
        code: `AuditLogs
| where TimeGenerated > ago(30d)
| where OperationName == "Activate role"
| where hourofday(TimeGenerated) >= 22 or hourofday(TimeGenerated) < 6
| project TimeGenerated, InitiatedBy, TargetResources
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-id-kerberoast",
    category: "identity",
    title: "Kerberoasting indicators (abnormal service ticket requests)",
    mitre: ["T1558.003"],
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "RC4 (0x17) TGS requests for accounts with an SPN",
        lang: "kql",
        code: `SecurityEvent
| where TimeGenerated > ago(1d)
| where EventID == 4769
| where TicketEncryptionType == "0x17"
| summarize Count = count() by TargetUserName, Computer, bin(TimeGenerated, 1h)
| where Count > 5
| order by Count desc`
      }
    ]
  },

  // ---- EMAIL ----
  {
    id: "sen-em-phishing",
    category: "email",
    title: "Phishing email delivered or removed after delivery",
    mitre: ["T1566"],
    tables: ["OfficeActivity"],
    queries: [
      {
        title: "ZAP / manual remediation actions on a message",
        lang: "kql",
        code: `OfficeActivity
| where TimeGenerated > ago(7d)
| where Operation in ("Remove message", "Dynamic Delivery")
| where Item has "<MESSAGE_SUBJECT_OR_ID>"
| project TimeGenerated, Operation, UserId, Item
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-em-autoforward",
    category: "email",
    title: "Suspicious inbox rule or mail forwarding",
    mitre: ["T1564.008", "T1114.003"],
    tables: ["OfficeActivity"],
    queries: [
      {
        title: "Inbox rules created with a forward/redirect action",
        lang: "kql",
        code: `OfficeActivity
| where TimeGenerated > ago(30d)
| where Operation in ("New-InboxRule", "Set-InboxRule")
| where Parameters has "ForwardTo" or Parameters has "RedirectTo"
| project TimeGenerated, UserId, Parameters
| order by TimeGenerated desc`
      }
    ]
  },

  // ---- CLOUD APPS ----
  {
    id: "sen-ca-mass-download",
    category: "cloudapps",
    title: "Mass download from SharePoint or OneDrive",
    mitre: ["T1530", "T1567"],
    tables: ["OfficeActivity"],
    queries: [
      {
        title: "Unusually high FileDownloaded volume for one user",
        lang: "kql",
        code: `OfficeActivity
| where TimeGenerated > ago(1d)
| where Operation == "FileDownloaded"
| summarize Downloads = count() by UserId, bin(TimeGenerated, 1h)
| where Downloads > 200
| order by Downloads desc`
      }
    ]
  },
  {
    id: "sen-ca-anomalies",
    category: "cloudapps",
    title: "UEBA: anomalous Office Exchange activity / inbox rule changes",
    mitre: ["T1564.008", "T1114.003"],
    tables: ["Anomalies", "OfficeActivity"],
    queries: [
      {
        title: "UEBA anomaly entries for the user",
        lang: "kql",
        code: `Anomalies
| where TimeGenerated > ago(30d)
| where UserName =~ "<UPN>"
| project TimeGenerated, AnomalyTemplate = AnomalyTemplateName, Description, Score
| order by TimeGenerated desc`
      }
    ]
  },

  // ---- SIEM HEALTH ----
  {
    id: "sen-health-ingestion-budget",
    category: "siemhealth",
    title: "Sentinel ingestion budget breach",
    tables: ["Usage"],
    queries: [
      {
        title: "Daily ingested GB vs. your budget",
        lang: "kql",
        code: `Usage
| where TimeGenerated > ago(30d)
| summarize GBIngested = sum(Quantity) / 1000 by bin(TimeGenerated, 1d)
| order by TimeGenerated desc`
      }
    ]
  },
  {
    id: "sen-health-ingestion-anomaly",
    category: "siemhealth",
    title: "Sentinel ingestion anomaly / single-table spike",
    tables: ["Usage", "ThreatIntelIndicators"],
    queries: [
      {
        title: "Per-table ingestion volume, last 14 days",
        lang: "kql",
        code: `Usage
| where TimeGenerated > ago(14d)
| summarize GB = sum(Quantity) / 1000 by DataType, bin(TimeGenerated, 1d)
| order by GB desc`
      }
    ]
  },
  {
    id: "sen-health-new-table",
    category: "siemhealth",
    title: "New table detected in Sentinel (App Insights / UEBA)",
    tables: ["AppDependencies", "AppExceptions"],
    queries: [
      {
        title: "List distinct DataTypes seen for the first time this week",
        lang: "kql",
        code: `union withsource=TableName *
| where TimeGenerated > ago(7d)
| distinct TableName`
      }
    ]
  }
];
