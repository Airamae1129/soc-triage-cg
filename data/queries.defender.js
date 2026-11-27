// Microsoft Defender (365 Defender / Defender for Endpoint) advanced hunting queries.
// Language: KQL against the Defender XDR schema (Device*, Email*, Identity*, Cloud* tables).
module.exports = [
  // ---- ENDPOINT ----
  {
    id: "def-ep-ioc-ip",
    category: "endpoint",
    title: "Network session matched an IoC (IP address)",
    mitre: ["T1071"],
    tables: ["DeviceNetworkEvents", "DeviceLogonEvents"],
    queries: [
      {
        title: "Outbound connections to a known-bad IP",
        lang: "kql",
        code: `DeviceNetworkEvents
| where Timestamp > ago(7d)
| where RemoteIP == "<IOC_IP>"
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort, RemoteUrl
| order by Timestamp desc`,
        note: "Pivot the DeviceName into step 2 to see what logged on around the same time."
      },
      {
        title: "Who was logged on when the connection happened",
        lang: "kql",
        code: `DeviceLogonEvents
| where Timestamp > ago(7d)
| where DeviceName == "<DEVICE_NAME>"
| project Timestamp, AccountName, LogonType, RemoteIP
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-susp-powershell",
    category: "endpoint",
    title: "Suspicious PowerShell command line",
    mitre: ["T1059.001", "T1027"],
    tables: ["DeviceProcessEvents", "DeviceNetworkEvents"],
    queries: [
      {
        title: "Encoded, hidden-window or download-cradle PowerShell",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine has_any ("-enc", "-EncodedCommand", "-nop", "-w hidden", "-windowstyle hidden", "IEX", "DownloadString", "FromBase64String")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc`
      },
      {
        title: "Follow-on network activity from that PowerShell process",
        lang: "kql",
        code: `DeviceNetworkEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("powershell.exe", "pwsh.exe")
| project Timestamp, DeviceName, RemoteIP, RemoteUrl, InitiatingProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-lsass",
    category: "endpoint",
    title: "Credential dumping from LSASS",
    mitre: ["T1003.001"],
    tables: ["DeviceEvents", "DeviceProcessEvents"],
    queries: [
      {
        title: "Process accessed LSASS memory",
        lang: "kql",
        code: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "ProcessAccessedLsassMemory"
   or (ActionType == "OpenProcessApiCall" and AdditionalFields has "lsass.exe")
| project Timestamp, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, AdditionalFields
| order by Timestamp desc`
      },
      {
        title: "Known dumping tools (procdump, comsvcs, mimikatz-style naming)",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine has_any ("procdump", "comsvcs.dll, MiniDump", "sekurlsa", "mimikatz", "lsass.dmp")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-office-spawn",
    category: "endpoint",
    title: "Office application spawned a suspicious process",
    mitre: ["T1566.001", "T1204.002"],
    tables: ["DeviceProcessEvents", "DeviceFileEvents"],
    queries: [
      {
        title: "Office parent, non-Office child (macro/exploit pattern)",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(14d)
| where InitiatingProcessFileName in~ ("winword.exe","excel.exe","powerpnt.exe","outlook.exe","mshta.exe")
| where FileName in~ ("cmd.exe","powershell.exe","wscript.exe","cscript.exe","rundll32.exe","regsvr32.exe","mshta.exe","certutil.exe")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-ransomware",
    category: "endpoint",
    title: "Ransomware behaviour: shadow copy deletion or mass file changes",
    mitre: ["T1490", "T1486"],
    tables: ["DeviceProcessEvents", "DeviceFileEvents"],
    queries: [
      {
        title: "Shadow copy / backup catalog deletion",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "vssadmin.exe" and ProcessCommandLine has "delete")
   or (FileName =~ "wmic.exe" and ProcessCommandLine has "shadowcopy delete")
   or (FileName =~ "wbadmin.exe" and ProcessCommandLine has "delete catalog")
   or (FileName =~ "bcdedit.exe" and ProcessCommandLine has "recoveryenabled no")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc`
      },
      {
        title: "Mass rename / new-extension file events (encryption pattern)",
        lang: "kql",
        code: `DeviceFileEvents
| where Timestamp > ago(1d)
| where ActionType in ("FileRenamed", "FileCreated")
| summarize FileCount = dcount(FileName) by DeviceName, bin(Timestamp, 5m)
| where FileCount > 100
| order by FileCount desc`
      }
    ]
  },
  {
    id: "def-ep-persistence",
    category: "endpoint",
    title: "Persistence: scheduled task or Run key",
    mitre: ["T1053.005", "T1547.001"],
    tables: ["DeviceProcessEvents", "DeviceEvents"],
    queries: [
      {
        title: "New scheduled task creation",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(14d)
| where FileName =~ "schtasks.exe" and ProcessCommandLine has "/create"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc`
      },
      {
        title: "Registry Run / RunOnce key modification",
        lang: "kql",
        code: `DeviceEvents
| where Timestamp > ago(14d)
| where ActionType == "RegistryValueSet"
| where AdditionalFields has_any (@"\\Run", @"\\RunOnce")
| project Timestamp, DeviceName, InitiatingProcessFileName, AdditionalFields
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-lolbin",
    category: "endpoint",
    title: "Living-off-the-land binary used to download or run code",
    mitre: ["T1105", "T1218"],
    tables: ["DeviceProcessEvents", "DeviceNetworkEvents"],
    queries: [
      {
        title: "certutil / bitsadmin / mshta / regsvr32 download patterns",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "certutil.exe" and ProcessCommandLine has_any ("-urlcache","-decode"))
   or (FileName =~ "bitsadmin.exe" and ProcessCommandLine has "/transfer")
   or (FileName =~ "mshta.exe" and ProcessCommandLine has "http")
   or (FileName =~ "regsvr32.exe" and ProcessCommandLine has "/i:http")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-av-detection",
    category: "endpoint",
    title: "Antivirus detection: did the malware run?",
    mitre: ["T1204"],
    tables: ["DeviceEvents", "DeviceProcessEvents"],
    queries: [
      {
        title: "Defender AV detections, last 7 days",
        lang: "kql",
        code: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType in ("AntivirusDetection", "AntivirusScanCompleted")
| project Timestamp, DeviceName, FileName, FolderPath, ThreatName = AdditionalFields
| order by Timestamp desc`
      },
      {
        title: "Did the detected file execute afterwards?",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName == "<DETECTED_FILE_NAME>"
| project Timestamp, DeviceName, AccountName, ProcessCommandLine, SHA256
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-tampering",
    category: "endpoint",
    title: "Defender tampering or antivirus disabled",
    mitre: ["T1562.001"],
    tables: ["DeviceProcessEvents", "DeviceRegistryEvents"],
    queries: [
      {
        title: "Set-MpPreference / tamper protection toggles",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(14d)
| where ProcessCommandLine has_any ("Set-MpPreference -DisableRealtimeMonitoring", "DisableAntiSpyware", "sc.exe stop WinDefend", "Set-MpPreference -DisableIOAVProtection")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc`
      },
      {
        title: "Registry change to Defender policy keys",
        lang: "kql",
        code: `DeviceRegistryEvents
| where Timestamp > ago(14d)
| where RegistryKey has @"Windows Defender"
| where ActionType == "RegistryValueSet"
| project Timestamp, DeviceName, InitiatingProcessFileName, RegistryKey, RegistryValueName, RegistryValueData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-lateral",
    category: "endpoint",
    title: "Lateral movement: PsExec, WMI or remote services",
    mitre: ["T1021.002", "T1047"],
    tables: ["DeviceProcessEvents", "DeviceLogonEvents"],
    queries: [
      {
        title: "PsExec service creation and WMI process creation",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where (FileName =~ "psexesvc.exe") or (ProcessCommandLine has "PSEXESVC")
   or (InitiatingProcessFileName =~ "wmiprvse.exe" and FileName in~ ("cmd.exe","powershell.exe"))
| project Timestamp, DeviceName, AccountName, FileName, InitiatingProcessFileName, ProcessCommandLine
| order by Timestamp desc`
      },
      {
        title: "Network logons (type 3) that followed",
        lang: "kql",
        code: `DeviceLogonEvents
| where Timestamp > ago(7d)
| where LogonType == "Network"
| where DeviceName == "<TARGET_DEVICE>"
| project Timestamp, AccountName, RemoteIP, LogonType
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-discovery",
    category: "endpoint",
    title: "Discovery commands: user, group and domain reconnaissance",
    mitre: ["T1087.002", "T1482"],
    tables: ["DeviceProcessEvents"],
    queries: [
      {
        title: "whoami / net user / net group / nltest",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("whoami.exe","net.exe","net1.exe","nltest.exe","dsquery.exe")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-taskkill",
    category: "endpoint",
    title: "Stopping multiple processes using taskkill",
    mitre: ["T1489", "T1562.001"],
    tables: ["DeviceProcessEvents", "AlertInfo"],
    queries: [
      {
        title: "Repeated taskkill against security/backup processes",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(1d)
| where FileName =~ "taskkill.exe"
| summarize KillCount = count(), Targets = make_set(ProcessCommandLine) by DeviceName, bin(Timestamp, 10m)
| where KillCount >= 5
| order by KillCount desc`
      },
      {
        title: "Correlated alerts on the same device/time window",
        lang: "kql",
        code: `AlertInfo
| where Timestamp > ago(1d)
| where DeviceName == "<TARGET_DEVICE>"
| project Timestamp, Title, Severity, Category
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-dll-sideload",
    category: "endpoint",
    title: "DLL sideloading / unsigned DLL loaded by a signed process",
    mitre: ["T1574.002"],
    tables: ["DeviceImageLoadEvents", "DeviceProcessEvents"],
    queries: [
      {
        title: "Signed binary loading an unsigned DLL from a non-standard path",
        lang: "kql",
        code: `DeviceImageLoadEvents
| where Timestamp > ago(7d)
| where InitiatingProcessSignerType == "Microsoft" or InitiatingProcessSignerType == "Signed"
| where IsSigned == false
| where FolderPath !startswith @"C:\\Windows\\" and FolderPath !startswith @"C:\\Program Files"
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, FolderPath
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-lolbas-exec",
    category: "endpoint",
    title: "LOLBAS execution via rundll32 / regsvr32 / mshta / wscript",
    mitre: ["T1218.010", "T1218.011"],
    tables: ["DeviceProcessEvents"],
    queries: [
      {
        title: "Rare parameter patterns for LOLBAS binaries",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("rundll32.exe","regsvr32.exe","mshta.exe","wscript.exe","cscript.exe")
| where ProcessCommandLine has_any ("javascript:", "vbscript:", ".sct", "scrobj.dll", "http")
| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine, InitiatingProcessFileName
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-process-injection",
    category: "endpoint",
    title: "Process injection indicators",
    mitre: ["T1055"],
    tables: ["DeviceEvents"],
    queries: [
      {
        title: "CreateRemoteThread / QueueUserAPC into another process",
        lang: "kql",
        code: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType in ("CreateRemoteThreadApiCall", "QueueApcRemoteApiCall")
| project Timestamp, DeviceName, InitiatingProcessFileName, AdditionalFields
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-browser-creds",
    category: "endpoint",
    title: "Browser credential / cookie theft",
    mitre: ["T1555.003", "T1539"],
    tables: ["DeviceFileEvents", "DeviceProcessEvents"],
    queries: [
      {
        title: "Process reading browser Login Data / cookie stores",
        lang: "kql",
        code: `DeviceFileEvents
| where Timestamp > ago(7d)
| where FolderPath has_any (@"\\Google\\Chrome\\User Data", @"\\Microsoft\\Edge\\User Data", @"\\Mozilla\\Firefox\\Profiles")
| where FileName in~ ("Login Data", "cookies.sqlite", "Cookies")
| where ActionType in ("FileRead", "FileCopied")
| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, FolderPath
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-archive-exfil",
    category: "endpoint",
    title: "Mass archive creation before exfil",
    mitre: ["T1560.001"],
    tables: ["DeviceProcessEvents", "DeviceFileEvents"],
    queries: [
      {
        title: "7z/rar/zip of a large folder into a temp path",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("7z.exe","rar.exe","winrar.exe")
| where ProcessCommandLine has_any (@"C:\\Windows\\Temp", @"\\AppData\\Local\\Temp")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-beaconing",
    category: "endpoint",
    title: "Beaconing detection (regular-interval outbound connections)",
    mitre: ["T1071", "T1105"],
    tables: ["DeviceNetworkEvents"],
    queries: [
      {
        title: "Same remote host contacted repeatedly at near-fixed intervals",
        lang: "kql",
        code: `DeviceNetworkEvents
| where Timestamp > ago(1d)
| where RemoteIP == "<SUSPECT_IP>"
| project Timestamp, DeviceName, RemotePort
| order by Timestamp asc
| extend PrevTime = prev(Timestamp)
| extend DeltaSeconds = datetime_diff('second', Timestamp, PrevTime)
| summarize AvgDelta = avg(DeltaSeconds), StdevDelta = stdev(DeltaSeconds), Count = count()`
      }
    ]
  },
  {
    id: "def-ep-new-admin",
    category: "endpoint",
    title: "New local admin account created",
    mitre: ["T1136.001", "T1098"],
    tables: ["DeviceProcessEvents", "DeviceEvents"],
    queries: [
      {
        title: "net user /add followed by net localgroup administrators /add",
        lang: "kql",
        code: `DeviceProcessEvents
| where Timestamp > ago(14d)
| where (FileName =~ "net.exe" and ProcessCommandLine has "user" and ProcessCommandLine has "/add")
   or (ProcessCommandLine has "localgroup administrators" and ProcessCommandLine has "/add")
| project Timestamp, DeviceName, AccountName, ProcessCommandLine
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ep-driver-load",
    category: "endpoint",
    title: "Unsigned or kernel driver load",
    mitre: ["T1014", "T1543.003"],
    tables: ["DeviceEvents"],
    queries: [
      {
        title: "Driver loaded that is not Microsoft-signed",
        lang: "kql",
        code: `DeviceEvents
| where Timestamp > ago(7d)
| where ActionType == "DriverLoad"
| where AdditionalFields !has "Microsoft"
| project Timestamp, DeviceName, FileName, FolderPath, AdditionalFields
| order by Timestamp desc`
      }
    ]
  },

  // ---- IDENTITY ----
  {
    id: "def-id-signins",
    category: "identity",
    title: "User investigation: successful sign-ins",
    mitre: ["T1078"],
    tables: ["IdentityInfo", "AADSignInEventsBeta", "EntraIdSignInEvents"],
    queries: [
      {
        title: "Who is the user? (IdentityInfo)",
        lang: "kql",
        code: `IdentityInfo
| where Timestamp > ago(30d)
| where AccountUpn =~ "<UPN>"
| summarize arg_max(Timestamp, *) by AccountObjectId
| project AccountUpn, AccountDisplayName, JobTitle, Department, City, Country, IsAccountEnabled, RiskLevel`
      },
      {
        title: "Successful sign-ins (Defender XDR, no Sentinel needed)",
        lang: "kql",
        code: `EntraIdSignInEvents
| where Timestamp > ago(30d)
| where AccountUpn =~ "<UPN>" and ErrorCode == 0
| project Timestamp, Application, IPAddress, Country, City, DeviceName = DeviceId
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-outside-countries",
    category: "identity",
    title: "Sign-ins outside expected countries",
    mitre: ["T1078"],
    tables: ["EntraIdSignInEvents"],
    queries: [
      {
        title: "Sign-ins excluding the user's normal countries",
        lang: "kql",
        code: `let ExpectedCountries = dynamic(["<COUNTRY1>", "<COUNTRY2>"]);
EntraIdSignInEvents
| where Timestamp > ago(30d)
| where AccountUpn =~ "<UPN>" and ErrorCode == 0
| where Country !in~ (ExpectedCountries)
| project Timestamp, Application, IPAddress, Country, City
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-mailbox-audit",
    category: "identity",
    title: "User investigation: mailbox and account audit",
    mitre: ["T1114.003", "T1564.008"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Mailbox rule and forwarding changes for the user",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where AccountObjectId == "<USER_OBJECT_ID>"
| where ActionType in ("Set-Mailbox", "New-InboxRule", "Set-InboxRule")
| project Timestamp, ActionType, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-guest-added",
    category: "identity",
    title: "Guest accounts added to Entra ID groups",
    mitre: ["T1098", "T1136.003"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Guest member added to a group outside the allow-list",
        lang: "kql",
        code: `let AllowedGroups = dynamic(["<GROUP_NAME1>"]);
CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Add member to group"
| where RawEventData has "Guest"
| where not(RawEventData has_any (AllowedGroups))
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-mfa-fatigue",
    category: "identity",
    title: "MFA fatigue: repeated MFA denials",
    mitre: ["T1621"],
    tables: ["EntraIdSignInEvents"],
    queries: [
      {
        title: "Multiple MFA failures in a short window",
        lang: "kql",
        code: `EntraIdSignInEvents
| where Timestamp > ago(1d)
| where AccountUpn =~ "<UPN>"
| where ErrorCode in (500121, 50074)
| summarize Denials = count() by AccountUpn, bin(Timestamp, 15m)
| where Denials >= 3
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-atypical-travel",
    category: "identity",
    title: "Atypical travel or sign-in from a new country",
    mitre: ["T1078.004"],
    tables: ["EntraIdSignInEvents"],
    queries: [
      {
        title: "New-country sign-in compared to the prior 30 days",
        lang: "kql",
        code: `let KnownCountries = EntraIdSignInEvents
    | where Timestamp between (ago(37d) .. ago(7d))
    | where AccountUpn =~ "<UPN>" and ErrorCode == 0
    | distinct Country;
EntraIdSignInEvents
| where Timestamp > ago(7d)
| where AccountUpn =~ "<UPN>" and ErrorCode == 0
| where Country !in (KnownCountries)
| project Timestamp, Country, City, IPAddress`
      }
    ]
  },
  {
    id: "def-id-account-recon",
    category: "identity",
    title: "Account and group reconnaissance (LDAP / SAMR)",
    mitre: ["T1087.002", "T1069.002"],
    tables: ["IdentityQueryEvents"],
    queries: [
      {
        title: "Unusual volume of directory queries from one source",
        lang: "kql",
        code: `IdentityQueryEvents
| where Timestamp > ago(1d)
| where QueryType in ("SamrEnumerateUsers", "LdapSearch")
| summarize QueryCount = count() by DeviceName, AccountUpn, bin(Timestamp, 1h)
| where QueryCount > 50
| order by QueryCount desc`
      }
    ]
  },
  {
    id: "def-id-priv-group",
    category: "identity",
    title: "Account added to a privileged group or role",
    mitre: ["T1098", "T1098.003"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Member added to a privileged Entra role/group",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("Add member to role", "Add member to group")
| where RawEventData has_any ("Global Administrator", "Privileged Role Administrator")
| project Timestamp, AccountDisplayName, ActionType, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-legacy-auth",
    category: "identity",
    title: "Legacy authentication protocol sign-ins",
    mitre: ["T1078"],
    tables: ["EntraIdSignInEvents"],
    queries: [
      {
        title: "Basic auth / legacy client sign-ins still in use",
        lang: "kql",
        code: `EntraIdSignInEvents
| where Timestamp > ago(30d)
| where ClientAppUsed in ("Exchange ActiveSync", "IMAP4", "POP3", "Authenticated SMTP", "Other clients")
| summarize Count = count() by AccountUpn, ClientAppUsed
| order by Count desc`
      }
    ]
  },
  {
    id: "def-id-consent-grant",
    category: "identity",
    title: "OAuth consent grant by a non-admin user",
    mitre: ["T1528"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Consent to an app with high-privilege scopes",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Consent to application"
| where RawEventData has_any ("Mail.Read", "Mail.ReadWrite", "Directory.ReadWrite.All", "full_access_as_app")
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-ca-exclusion",
    category: "identity",
    title: "Conditional Access exclusion added for a user or app",
    mitre: ["T1556.009", "T1562"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "CA policy updated to exclude a principal",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Update conditional access policy"
| where RawEventData has "exclude"
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-id-device-anomaly",
    category: "identity",
    title: "Device join/registration anomaly",
    mitre: ["T1098.005"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "New device registered by a user that rarely registers devices",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("Add registered owner to device", "Register device")
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },

  // ---- EMAIL ----
  {
    id: "def-em-phishing",
    category: "email",
    title: "Phishing email delivered or removed after delivery",
    mitre: ["T1566"],
    tables: ["EmailEvents", "EmailPostDeliveryEvents"],
    queries: [
      {
        title: "Delivery status and post-delivery actions for an alert",
        lang: "kql",
        code: `EmailEvents
| where Timestamp > ago(7d)
| where NetworkMessageId == "<MESSAGE_ID>"
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation
| union (
  EmailPostDeliveryEvents
  | where NetworkMessageId == "<MESSAGE_ID>"
  | project Timestamp, Action = ActionType, DeliveryLocation = ResultDescription
)
| order by Timestamp asc`
      }
    ]
  },
  {
    id: "def-em-clicked-link",
    category: "email",
    title: "User clicked a malicious link",
    mitre: ["T1204.001", "T1566.002"],
    tables: ["UrlClickEvents", "DeviceNetworkEvents"],
    queries: [
      {
        title: "Click verdict and what happened after",
        lang: "kql",
        code: `UrlClickEvents
| where Timestamp > ago(7d)
| where AccountUpn =~ "<UPN>"
| project Timestamp, Url, ActionType, IsClickedThrough, ThreatTypes
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-em-attachment",
    category: "email",
    title: "Malicious attachment delivered or opened",
    mitre: ["T1566.001"],
    tables: ["EmailEvents", "EmailAttachmentInfo"],
    queries: [
      {
        title: "Emails with a given attachment hash",
        lang: "kql",
        code: `EmailAttachmentInfo
| where Timestamp > ago(14d)
| where SHA256 == "<FILE_SHA256>"
| join kind=inner EmailEvents on NetworkMessageId
| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, FileName, DeliveryAction`
      }
    ]
  },
  {
    id: "def-em-spoof-domain",
    category: "email",
    title: "Look-alike domain / display-name spoof (BEC)",
    mitre: ["T1566", "T1656"],
    tables: ["EmailEvents"],
    queries: [
      {
        title: "Display name matches an executive but sender domain does not",
        lang: "kql",
        code: `EmailEvents
| where Timestamp > ago(14d)
| where SenderDisplayName has "<EXECUTIVE_NAME>"
| where SenderFromDomain !in~ ("<YOUR_DOMAIN>")
| project Timestamp, SenderDisplayName, SenderFromAddress, RecipientEmailAddress, Subject
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-em-autoforward",
    category: "email",
    title: "External auto-forwarding rule created",
    mitre: ["T1114.003"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Inbox rule forwarding to an external address",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("New-InboxRule", "Set-InboxRule")
| where RawEventData has "ForwardTo" or RawEventData has "RedirectTo"
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-em-reply-hijack",
    category: "email",
    title: "Reply-chain hijack (legit thread used to deliver payload)",
    mitre: ["T1534"],
    tables: ["EmailEvents"],
    queries: [
      {
        title: "Same thread, sudden attachment/link added mid-conversation",
        lang: "kql",
        code: `EmailEvents
| where Timestamp > ago(14d)
| where Subject startswith "RE:" or Subject startswith "FW:"
| where InternetMessageId == "<THREAD_MESSAGE_ID>"
| project Timestamp, SenderFromAddress, Subject, UrlCount, AttachmentCount
| order by Timestamp asc`
      }
    ]
  },

  // ---- CLOUD APPS ----
  {
    id: "def-ca-inbox-rule",
    category: "cloudapps",
    title: "Suspicious inbox rule or mail forwarding",
    mitre: ["T1564.008", "T1114.003"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Rules that hide or move mail (anti-detection pattern)",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType in ("New-InboxRule", "Set-InboxRule")
| where RawEventData has_any ("DeleteMessage", "MarkAsRead", "MoveToFolder")
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ca-mass-download",
    category: "cloudapps",
    title: "Mass download from SharePoint or OneDrive",
    mitre: ["T1530", "T1567"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Unusually high file-download volume for one user",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(1d)
| where ActionType == "FileDownloaded"
| summarize Downloads = count() by AccountDisplayName, bin(Timestamp, 1h)
| where Downloads > 200
| order by Downloads desc`
      }
    ]
  },
  {
    id: "def-ca-oauth-consent",
    category: "cloudapps",
    title: "New OAuth app granted mail or full-access scope",
    mitre: ["T1528"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "App registrations with Mail.ReadWrite / full_access_as_app",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(30d)
| where ActionType == "Consent to application"
| where RawEventData has_any ("Mail.ReadWrite", "full_access_as_app", "Directory.ReadWrite.All")
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ca-public-share",
    category: "cloudapps",
    title: "Public file-share link created on sensitive content",
    mitre: ["T1537"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Anyone-with-the-link sharing events",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(7d)
| where ActionType == "SharingSet"
| where RawEventData has "Anonymous"
| project Timestamp, AccountDisplayName, RawEventData
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "def-ca-anon-proxy",
    category: "cloudapps",
    title: "Activity from an anonymous proxy or TOR",
    mitre: ["T1090.003"],
    tables: ["CloudAppEvents"],
    queries: [
      {
        title: "Sign-ins flagged as anonymous IP",
        lang: "kql",
        code: `CloudAppEvents
| where Timestamp > ago(7d)
| where RawEventData has "AnonymousIP" or RawEventData has "Tor"
| project Timestamp, AccountDisplayName, IPAddress = RawEventData
| order by Timestamp desc`
      }
    ]
  },

  // ---- SIEM HEALTH ----
  {
    id: "def-health-ingestion-spike",
    category: "siemhealth",
    title: "Unusual spike or drop in Defender data volume",
    tables: ["DeviceEvents"],
    queries: [
      {
        title: "Hourly event volume compared over 7 days",
        lang: "kql",
        code: `DeviceEvents
| where Timestamp > ago(7d)
| summarize Events = count() by bin(Timestamp, 1h)
| order by Timestamp asc`
      }
    ]
  }
];
