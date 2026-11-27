// Default seed for the Alerts section. Written to data/alerts.json on first run only.
// Regenerated from the live data/alerts.json after building out the full alert set.
module.exports = [
  {
    "id": "alert-mfa-rejected",
    "name": "MFA Rejected by User (involving one user)",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(30d)\n| where UserPrincipalName =~ UPN\n| extend AuthDetails = parse_json(AuthenticationDetails)\n| extend AuthenticationStepDetail = tostring(AuthDetails[0].authenticationStepResultDetail)\n| extend MFA = strcat(tostring(MfaDetail_dynamic.authMethod), tostring(parse_json(MfaDetail_string).authMethod))\n| where AuthenticationStepDetail has_any (\"MFA denied\", \"MFA Denied; Fraud reported\", \"User declined the authentication\")\n   or ResultType in (\"500121\", \"50074\")\n| project-reorder TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, AuthenticationStepDetail, MFA, ResultType, ResultDescription\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // AccountUpn from the alert\nEntraIdSignInEvents\n| where Timestamp > ago(30d)\n| where AccountUpn =~ UPN\n| where ErrorCode in (500121, 50074)\n| project Timestamp, AccountUpn, Application, IPAddress, Country, City, ErrorCode\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-inactive-account-signin",
    "name": "Attempts to Sign In to an Inactive Account (involving one user)",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nlet LastKnownActivity = toscalar(\n    IdentityInfo\n    | where AccountUPN =~ UPN\n    | summarize arg_max(TimeGenerated, LastSeenDate)\n    | project LastSeenDate\n);\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(30d)\n| where UserPrincipalName =~ UPN\n| extend DaysSinceLastSeen = datetime_diff('day', TimeGenerated, LastKnownActivity)\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ResultDescription, DaysSinceLastSeen\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\";\nlet LastKnownActivity = toscalar(\n    IdentityInfo\n    | where AccountUPN =~ UPN\n    | summarize arg_max(TimeGenerated, LastSeenDate)\n    | project LastSeenDate\n);\nEntraIdSignInEvents\n| where Timestamp > ago(30d)\n| where AccountUpn =~ UPN\n| extend DaysSinceLastSeen = datetime_diff('day', Timestamp, LastKnownActivity)\n| project Timestamp, AccountUpn, IPAddress, Country, City, DaysSinceLastSeen\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-unfamiliar-atypical-travel-correlate",
    "name": "Correlate Unfamiliar Sign-in Properties and Atypical Travel Alerts",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityAlert\n| where TimeGenerated > ago(14d)\n| where AlertName in (\"Unfamiliar sign-in properties\", \"Atypical travel\")\n| extend Entities_ = parse_json(Entities)\n| mv-expand Entities_\n| extend UPN = tostring(Entities_.UserPrincipalName)\n| where isnotempty(UPN)\n| summarize AlertTypes = make_set(AlertName), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Count = count() by UPN\n| where array_length(AlertTypes) > 1\n| order by LastSeen desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-azure-portal-failed-logins",
    "name": "Failed Login Attempts to Azure Portal",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "SigninLogs\n| where TimeGenerated > ago(7d)\n| where AppDisplayName has \"Azure Portal\" or AppId == \"c44b4083-3bb0-49c1-b47d-974e53cbdf3c\"\n| where ResultType != \"0\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ResultDescription\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "EntraIdSignInEvents\n| where Timestamp > ago(7d)\n| where Application has \"Azure Portal\"\n| where ErrorCode != 0\n| project Timestamp, AccountUpn, Application, IPAddress, Country, City, ErrorCode\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-privileged-signin-failure-spikes",
    "name": "Privileged Accounts - Sign-in Failure Spikes",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let PrivilegedUsers = IdentityInfo\n    | where isnotempty(AssignedRoles)\n    | distinct AccountUPN;\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(1d)\n| where UserPrincipalName in (PrivilegedUsers)\n| where ResultType != \"0\"\n| summarize FailureCount = count() by UserPrincipalName, bin(TimeGenerated, 15m)\n| where FailureCount >= 5\n| order by FailureCount desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let PrivilegedUsers = IdentityInfo\n    | where isnotempty(AssignedRoles)\n    | distinct AccountUPN;\nEntraIdSignInEvents\n| where Timestamp > ago(1d)\n| where AccountUpn in (PrivilegedUsers)\n| where ErrorCode != 0\n| summarize FailureCount = count() by AccountUpn, bin(Timestamp, 15m)\n| where FailureCount >= 5\n| order by FailureCount desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-unfamiliar-signin-properties",
    "name": "Unfamiliar Sign-in Properties (involving one user)",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nSigninLogs\n| where TimeGenerated > ago(30d)\n| where UserPrincipalName =~ UPN\n| where RiskEventTypes_V2 has \"unfamiliarFeatures\" or RiskEventTypes has \"unfamiliarFeatures\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, RiskLevelDuringSignIn, RiskEventTypes_V2, RiskState\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-success-ip-fail-different-ip",
    "name": "Successful Logon from IP and Failure from a Different IP",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nlet Lookback = 7d;\nlet KnownGoodIPs = SigninLogs\n    | where TimeGenerated > ago(Lookback)\n    | where UserPrincipalName =~ UPN\n    | where ResultType == \"0\"\n    | distinct IPAddress;\nSigninLogs\n| where TimeGenerated > ago(Lookback)\n| where UserPrincipalName =~ UPN\n| where ResultType != \"0\"\n| where IPAddress !in (KnownGoodIPs)\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, ResultType, ResultDescription\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\";\nlet Lookback = 7d;\nlet KnownGoodIPs = EntraIdSignInEvents\n    | where Timestamp > ago(Lookback)\n    | where AccountUpn =~ UPN and ErrorCode == 0\n    | distinct IPAddress;\nEntraIdSignInEvents\n| where Timestamp > ago(Lookback)\n| where AccountUpn =~ UPN and ErrorCode != 0\n| where IPAddress !in (KnownGoodIPs)\n| project Timestamp, AccountUpn, IPAddress, Country, City, ErrorCode\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-anomalous-signin-location-app",
    "name": "Anomalous Sign-in Location by User Account and Authenticating Application",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Lookback = 1d;\nlet Baseline = 21d;\nlet KnownLocations = SigninLogs\n    | where TimeGenerated between (ago(Baseline + Lookback) .. ago(Lookback))\n    | where ResultType == \"0\"\n    | summarize BaselineLocations = make_set(Location) by UserPrincipalName, AppDisplayName;\nSigninLogs\n| where TimeGenerated > ago(Lookback)\n| where ResultType == \"0\"\n| join kind=leftouter KnownLocations on UserPrincipalName, AppDisplayName\n| where isnotempty(BaselineLocations) and Location !in (BaselineLocations)\n| project TimeGenerated, UserPrincipalName, AppDisplayName, Location, BaselineLocations, IPAddress\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-ip-signinlogs",
    "name": "TI Map IP Entity to SigninLogs (involving one user)",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| extend TI_IP = coalesce(NetworkIP, NetworkDestinationIP)\n| where isnotempty(TI_IP)\n| join kind=inner (\n    SigninLogs\n    | where TimeGenerated > ago(14d)\n    | where UserPrincipalName =~ UPN\n) on $left.TI_IP == $right.IPAddress\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, Description, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-disabled-account-signin",
    "name": "Attempts to Sign In to Disabled Accounts",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "SigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated > ago(7d)\n| where ResultType == \"50057\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ResultType, ResultDescription\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "EntraIdSignInEvents\n| where Timestamp > ago(7d)\n| where ErrorCode == 50057\n| project Timestamp, AccountUpn, Application, IPAddress, Country, City\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-stolen-session-cookie",
    "name": "Stolen Session Cookie Was Used (Attack Disruption)",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityAlert\n| where TimeGenerated > ago(14d)\n| where AlertName has_any (\"Token theft\", \"session cookie\", \"Suspicious token\", \"Attack disruption\")\n| extend Entities_ = parse_json(Entities)\n| project TimeGenerated, AlertName, AlertSeverity, Description, ProviderName, Entities_, SystemAlertId\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "AlertInfo\n| where Timestamp > ago(14d)\n| where Title has_any (\"token theft\", \"session cookie\", \"stolen session\")\n| join kind=inner AlertEvidence on AlertId\n| project Timestamp, Title, Severity, EntityType, AccountName, DeviceName\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-tecabans-malware",
    "name": "An Active 'Tecabans' Malware in a Command Line Was Prevented from Executing",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceEvents\n| where TimeGenerated > ago(14d)\n| where ActionType in (\"AntivirusDetection\", \"AntivirusScanCompleted\")\n| where AdditionalFields has \"Tecabans\" or FileName has \"tecabans\"\n| project TimeGenerated, DeviceName, FileName, FolderPath, ActionType, AdditionalFields, InitiatingProcessCommandLine\n| order by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceEvents\n| where Timestamp > ago(14d)\n| where ActionType in (\"AntivirusDetection\", \"AntivirusScanCompleted\")\n| where AdditionalFields has \"Tecabans\" or FileName has \"tecabans\"\n| project Timestamp, DeviceName, FileName, FolderPath, ActionType, AdditionalFields\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Threat\"\nAND threat.classification contains \"Tecabans\"\n| columns event.time, endpoint.name, threat.file.path, threat.mitigation.status"
          }
        ]
      }
    }
  },
  {
    "id": "alert-defense-evasion-incident-one-user",
    "name": "Defense Evasion Incident Involving One User",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the incident\nSecurityIncident\n| where TimeGenerated > ago(14d)\n| mv-expand AlertIds\n| extend AlertId = tostring(AlertIds)\n| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)) on $left.AlertId == $right.SystemAlertId\n| where Tactics has \"DefenseEvasion\"\n| extend Entities_ = parse_json(Entities)\n| mv-expand Entities_\n| where tostring(Entities_.UserPrincipalName) =~ UPN or tostring(Entities_.AccountName) has UPN\n| project TimeGenerated, IncidentNumber, Title, Severity, Status, AlertName, Tactics\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\";\nAlertInfo\n| where Timestamp > ago(14d)\n| where Category == \"DefenseEvasion\"\n| join kind=inner AlertEvidence on AlertId\n| where AccountName =~ UPN or AccountUpn =~ UPN\n| project Timestamp, Title, Severity, Category, AccountName, DeviceName\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-email-url-click-compromise-one-user",
    "name": "Advanced Email URL Click Compromise Correlation with Threat Intelligence, Endpoint Activity, and Dynamic User Risk Baselining Involving One User",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let Lookback = 30d;\nlet UPN = \"\"; // AccountUpn from the alert\nlet UrlClicks =\nUrlClickEvents\n| where TimeGenerated >= ago(Lookback)\n| where AccountUpn =~ UPN\n| project ClickTime = TimeGenerated, AccountUpn, Url, ActionType, IsClickedThrough, NetworkMessageId;\nlet EmailContext =\nEmailEvents\n| where TimeGenerated >= ago(Lookback)\n| project EmailTime = TimeGenerated, NetworkMessageId, Sender = SenderFromAddress, Recipient = RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation;\nlet EmailUrls =\nEmailUrlInfo\n| where TimeGenerated >= ago(Lookback)\n| project NetworkMessageId, Url;\nlet Attachments =\nEmailAttachmentInfo\n| where TimeGenerated >= ago(Lookback)\n| summarize AttachmentNames = make_set(FileName,20), AttachmentSHA256 = make_set(SHA256,20) by NetworkMessageId;\nUrlClicks\n| join kind=inner EmailContext on NetworkMessageId\n| join kind=leftouter EmailUrls on NetworkMessageId, Url\n| join kind=leftouter Attachments on NetworkMessageId\n| project ClickTime, EmailTime, TimeToClick = ClickTime - EmailTime, AccountUpn, Sender, Recipient, Subject, Url, ActionType, IsClickedThrough, DeliveryAction, DeliveryLocation, AttachmentNames, AttachmentSHA256, NetworkMessageId\n| order by ClickTime desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let Lookback = 30d;\nlet DeviceId_ = \"\"; // device involved per the alert\nlet FileEvents =\nDeviceFileEvents\n| where Timestamp >= ago(Lookback)\n| where DeviceId == DeviceId_\n| project FileTime = Timestamp, DeviceId, DeviceName, FileAction = ActionType, FileName, FolderPath, SHA1, InitiatingProcessFileName, InitiatingProcessCommandLine;\nlet ProcessEvents =\nDeviceProcessEvents\n| where Timestamp >= ago(Lookback)\n| where DeviceId == DeviceId_\n| project ProcessTime = Timestamp, DeviceId, DeviceName, ProcessName = FileName, ProcessFolderPath = FolderPath, ProcessSHA1 = SHA1, ProcessCommandLine, AccountName;\nFileEvents\n| join kind=inner ProcessEvents on DeviceId\n| where ProcessTime between (FileTime .. FileTime + 1h)\n| project FileTime, ProcessTime, TimeToExecution = ProcessTime - FileTime, DeviceName, FileName, FolderPath, SHA1, ProcessName, ProcessCommandLine, AccountName\n| order by ProcessTime desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-email-url-click-compromise-multi-user",
    "name": "Advanced Email URL Click Compromise Correlation with Threat Intelligence, Endpoint Activity, and Dynamic User Risk Baselining Involving Multiple Users",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let Lookback = 7d;\nlet Url_ = \"\"; // malicious URL from the alert\nlet UrlClicks =\nUrlClickEvents\n| where TimeGenerated >= ago(Lookback)\n| where Url == Url_\n| project ClickTime = TimeGenerated, AccountUpn, Url, ActionType, IsClickedThrough, NetworkMessageId;\nlet EmailContext =\nEmailEvents\n| where TimeGenerated >= ago(Lookback)\n| project EmailTime = TimeGenerated, NetworkMessageId, Sender = SenderFromAddress, Recipient = RecipientEmailAddress, Subject, DeliveryAction;\nUrlClicks\n| join kind=inner EmailContext on NetworkMessageId\n| summarize AffectedUsers = make_set(AccountUpn), ClickCount = count(), FirstClick = min(ClickTime), LastClick = max(ClickTime) by Url, Subject, Sender\n| order by ClickCount desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-initial-access-incident-multi-user",
    "name": "Initial Access Incident Involving Multiple Users",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityIncident\n| where TimeGenerated > ago(14d)\n| mv-expand AlertIds\n| extend AlertId = tostring(AlertIds)\n| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)) on $left.AlertId == $right.SystemAlertId\n| where Tactics has \"InitialAccess\"\n| extend Entities_ = parse_json(Entities)\n| mv-expand Entities_\n| extend AffectedUser = tostring(Entities_.UserPrincipalName)\n| where isnotempty(AffectedUser)\n| summarize AffectedUsers = make_set(AffectedUser), AlertCount = count() by IncidentNumber, Title, Severity\n| where array_length(AffectedUsers) > 1\n| order by AlertCount desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-suspicious-powershell-download-cradles",
    "name": "Suspicious PowerShell Download Cradles on Host",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let Hostnames = dynamic([\"\"]); // optional - filter to specific hosts\nlet Usernames = dynamic([\"\"]); // optional - filter to specific users\nDeviceProcessEvents\n| where TimeGenerated > ago(7d)\n| where array_length(Hostnames) == 0 or DeviceName has_any (Hostnames)\n| where array_length(Usernames) == 0 or AccountName has_any (Usernames)\n| where FileName =~ \"powershell.exe\"\n| where ProcessCommandLine has_any (\"Net.WebClient\", \"DownloadString\", \"DownloadFile\", \"Invoke-WebRequest\", \"IEX\", \"-ExecutionPolicy Bypass\")\n| project-reorder TimeGenerated, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName, InitiatingProcessCommandLine\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let Hostnames = dynamic([\"\"]);\nlet Usernames = dynamic([\"\"]);\nDeviceProcessEvents\n| where Timestamp > ago(7d)\n| where array_length(Hostnames) == 0 or DeviceName has_any (Hostnames)\n| where array_length(Usernames) == 0 or AccountName has_any (Usernames)\n| where FileName =~ \"powershell.exe\"\n| where ProcessCommandLine has_any (\"Net.WebClient\", \"DownloadString\", \"DownloadFile\", \"Invoke-WebRequest\", \"IEX\", \"-ExecutionPolicy Bypass\")\n| project-reorder Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Process Creation\"\nAND src.process.name = \"powershell.exe\"\nAND (src.process.cmdline contains \"DownloadString\" OR src.process.cmdline contains \"IEX\" OR src.process.cmdline contains \"Net.WebClient\")\n| columns event.time, endpoint.name, src.process.user, src.process.cmdline"
          }
        ]
      }
    }
  },
  {
    "id": "alert-suspicious-scheduled-task",
    "name": "Suspicious Scheduled Task",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where TimeGenerated > ago(14d)\n| where FileName =~ \"schtasks.exe\"\n| where ProcessCommandLine has \"/create\"\n| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where Timestamp > ago(14d)\n| where FileName =~ \"schtasks.exe\"\n| where ProcessCommandLine has \"/create\"\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine, InitiatingProcessFileName\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Process Creation\"\nAND src.process.name = \"schtasks.exe\"\nAND src.process.cmdline contains \"/create\"\n| columns event.time, endpoint.name, src.process.user, src.process.cmdline"
          }
        ]
      }
    }
  },
  {
    "id": "alert-rare-rdp-connections",
    "name": "Rare RDP Connections",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceLogonEvents\n| where TimeGenerated > ago(14d)\n| where LogonType == \"RemoteInteractive\"\n| summarize ConnectionCount = count(), FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated) by DeviceName, RemoteIP, AccountName\n| where ConnectionCount <= 3\n| order by LastSeen desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceLogonEvents\n| where Timestamp > ago(14d)\n| where LogonType == \"RemoteInteractive\"\n| summarize ConnectionCount = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp) by DeviceName, RemoteIP, AccountName\n| where ConnectionCount <= 3\n| order by LastSeen desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-detected-malware-in-email",
    "name": "Detected Malware in an Email Message",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "EmailEvents\n| where TimeGenerated > ago(14d)\n| where ThreatTypes has \"Malware\"\n| project TimeGenerated, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes, DetectionMethods\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "EmailEvents\n| where Timestamp > ago(14d)\n| where ThreatTypes has \"Malware\"\n| project Timestamp, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject, DeliveryAction, DeliveryLocation, ThreatTypes\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-form-blocked-phishing",
    "name": "Form Blocked Due to Potential Phishing Attempt",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityAlert\n| where TimeGenerated > ago(14d)\n| where AlertName has \"Form\" and AlertName has_any (\"phishing\", \"blocked\")\n| project TimeGenerated, AlertName, AlertSeverity, Description, Entities, SystemAlertId\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-local-admin-workstation",
    "name": "Local Admin Workstation Alerts",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceLogonEvents\n| where TimeGenerated > ago(7d)\n| where IsLocalAdmin == true\n| project TimeGenerated, DeviceName, AccountName, LogonType, RemoteIP\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceLogonEvents\n| where Timestamp > ago(7d)\n| where IsLocalAdmin == true\n| project Timestamp, DeviceName, AccountName, LogonType, RemoteIP\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-local-admin-group-changes",
    "name": "Local Admin Group Changes",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where TimeGenerated > ago(14d)\n| where (FileName =~ \"net.exe\" and ProcessCommandLine has \"localgroup administrators\" and ProcessCommandLine has \"/add\")\n| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where Timestamp > ago(14d)\n| where (FileName =~ \"net.exe\" and ProcessCommandLine has \"localgroup administrators\" and ProcessCommandLine has \"/add\")\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Process Creation\"\nAND src.process.name = \"net.exe\"\nAND src.process.cmdline contains \"localgroup administrators\"\n| columns event.time, endpoint.name, src.process.user, src.process.cmdline"
          }
        ]
      }
    }
  },
  {
    "id": "alert-endpoint-attack-prep-credential-access",
    "name": "Endpoint Attack Preparation and Credential Access Correlation",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityIncident\n| where TimeGenerated > ago(14d)\n| mv-expand AlertIds\n| extend AlertId = tostring(AlertIds)\n| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)) on $left.AlertId == $right.SystemAlertId\n| where Tactics has \"CredentialAccess\" and (Tactics has \"Reconnaissance\" or Tactics has \"ResourceDevelopment\")\n| project TimeGenerated, IncidentNumber, Title, Severity, Tactics\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-browser-credential-theft",
    "name": "Possible Theft of Passwords and Other Sensitive Web Browser Information",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceFileEvents\n| where TimeGenerated > ago(7d)\n| where FolderPath has_any (@\"\\Google\\Chrome\\User Data\", @\"\\Microsoft\\Edge\\User Data\", @\"\\Mozilla\\Firefox\\Profiles\")\n| where FileName in~ (\"Login Data\", \"cookies.sqlite\", \"Cookies\")\n| where ActionType in (\"FileRead\", \"FileCopied\")\n| project TimeGenerated, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, FileName, FolderPath\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceFileEvents\n| where Timestamp > ago(7d)\n| where FolderPath has_any (@\"\\Google\\Chrome\\User Data\", @\"\\Microsoft\\Edge\\User Data\", @\"\\Mozilla\\Firefox\\Profiles\")\n| where FileName in~ (\"Login Data\", \"cookies.sqlite\", \"Cookies\")\n| where ActionType in (\"FileRead\", \"FileCopied\")\n| project Timestamp, DeviceName, InitiatingProcessFileName, FileName, FolderPath\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"File Modification\"\nAND tgt.file.path contains \"User Data\"\n| columns event.time, endpoint.name, src.process.name, tgt.file.path"
          }
        ]
      }
    }
  },
  {
    "id": "alert-ntds-dit-theft",
    "name": "Potential NTDS.dit Credential Theft Activity",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where TimeGenerated > ago(14d)\n| where NewProcessName has_any (\"ntdsutil.exe\", \"vssadmin.exe\") or FileName has_any (\"ntdsutil.exe\", \"vssadmin.exe\")\n| where ProcessCommandLine has_any (\"ntds\", \"create shadow\")\n| project TimeGenerated, DeviceName, AccountName, FileName, ProcessCommandLine\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where Timestamp > ago(14d)\n| where FileName has_any (\"ntdsutil.exe\", \"vssadmin.exe\")\n| where ProcessCommandLine has_any (\"ntds\", \"create shadow\")\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Process Creation\"\nAND src.process.name in (\"ntdsutil.exe\", \"vssadmin.exe\")\nAND (src.process.cmdline contains \"ntds\" OR src.process.cmdline contains \"create shadow\")\n| columns event.time, endpoint.name, src.process.user, src.process.cmdline"
          }
        ]
      }
    }
  },
  {
    "id": "alert-mass-file-mod-ransom-note",
    "name": "Suspicious Mass File Modification or Ransom Note Creation",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceFileEvents\n| where TimeGenerated > ago(1d)\n| where ActionType in (\"FileModified\", \"FileRenamed\", \"FileCreated\")\n| summarize FileEventCount = count(), RansomNoteHits = countif(FileName has_any (\"readme\", \"decrypt\", \"how_to\", \"ransom\")) by DeviceName, bin(TimeGenerated, 5m)\n| where FileEventCount > 100 or RansomNoteHits > 0\n| order by FileEventCount desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceFileEvents\n| where Timestamp > ago(1d)\n| where ActionType in (\"FileModified\", \"FileRenamed\", \"FileCreated\")\n| summarize FileEventCount = count(), RansomNoteHits = countif(FileName has_any (\"readme\", \"decrypt\", \"how_to\", \"ransom\")) by DeviceName, bin(Timestamp, 5m)\n| where FileEventCount > 100 or RansomNoteHits > 0\n| order by FileEventCount desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type in (\"File Modification\", \"File Rename\", \"File Creation\")\n| group endpoint.name\n| columns endpoint.name, count(event.type) as FileEventCount\n| filter FileEventCount > 100"
          }
        ]
      }
    }
  },
  {
    "id": "alert-privilege-escalation-one-endpoint",
    "name": "Privilege Escalation Incident on One Endpoint",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let DeviceName_ = \"\"; // device from the incident\nSecurityIncident\n| where TimeGenerated > ago(14d)\n| mv-expand AlertIds\n| extend AlertId = tostring(AlertIds)\n| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)) on $left.AlertId == $right.SystemAlertId\n| where Tactics has \"PrivilegeEscalation\"\n| where Entities has DeviceName_\n| project TimeGenerated, IncidentNumber, Title, Severity, Tactics\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-credential-access-incident-multi-user",
    "name": "Credential Access Incident Involving Multiple Users",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityIncident\n| where TimeGenerated > ago(14d)\n| mv-expand AlertIds\n| extend AlertId = tostring(AlertIds)\n| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)) on $left.AlertId == $right.SystemAlertId\n| where Tactics has \"CredentialAccess\"\n| extend Entities_ = parse_json(Entities)\n| mv-expand Entities_\n| extend AffectedUser = tostring(Entities_.UserPrincipalName)\n| where isnotempty(AffectedUser)\n| summarize AffectedUsers = make_set(AffectedUser) by IncidentNumber, Title, Severity\n| where array_length(AffectedUsers) > 1\n| order by TimeGenerated_ = IncidentNumber desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-persistence-incident-multi-user",
    "name": "Persistence Incident Involving Multiple Users",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "SecurityIncident\n| where TimeGenerated > ago(14d)\n| mv-expand AlertIds\n| extend AlertId = tostring(AlertIds)\n| join kind=inner (SecurityAlert | where TimeGenerated > ago(14d)) on $left.AlertId == $right.SystemAlertId\n| where Tactics has \"Persistence\"\n| extend Entities_ = parse_json(Entities)\n| mv-expand Entities_\n| extend AffectedUser = tostring(Entities_.UserPrincipalName)\n| where isnotempty(AffectedUser)\n| summarize AffectedUsers = make_set(AffectedUser) by IncidentNumber, Title, Severity\n| where array_length(AffectedUsers) > 1"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-network-protection-blocked",
    "name": "Suspicious Connection Blocked by Network Protection",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceNetworkEvents\n| where TimeGenerated > ago(7d)\n| where ActionType == \"ConnectionBlocked\"\n| project TimeGenerated, DeviceName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemoteUrl, RemotePort\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceNetworkEvents\n| where Timestamp > ago(7d)\n| where ActionType == \"ConnectionBlocked\"\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteIP, RemoteUrl, RemotePort\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-network-quarantine-success",
    "name": "Network Quarantine Performed Successfully",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "AlertInfo\n| where Timestamp > ago(14d)\n| where Title has_any (\"network isolation\", \"quarantine\")\n| project Timestamp, Title, Severity, DeviceName\n| order by Timestamp desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "AlertInfo\n| where Timestamp > ago(14d)\n| where Title has_any (\"network isolation\", \"quarantine\")\n| project Timestamp, Title, Severity, DeviceName\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-cve-2023-4863-exec",
    "name": "Execution of Software Vulnerable to Web Buffer Overflow of CVE-2023-4863",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceTvmSoftwareVulnerabilities\n| where TimeGenerated > ago(30d)\n| where CveId == \"CVE-2023-4863\"\n| join kind=inner (DeviceProcessEvents | where TimeGenerated > ago(7d)) on DeviceId\n| project TimeGenerated, DeviceName, SoftwareName, SoftwareVersion, FileName, ProcessCommandLine\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceTvmSoftwareVulnerabilities\n| where Timestamp > ago(30d)\n| where CveId == \"CVE-2023-4863\"\n| project Timestamp, DeviceName, SoftwareName, SoftwareVersion\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-new-exe-office-fileupload-multi-user",
    "name": "New Executable via Office FileUploaded Operation Involving Multiple Users",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "OfficeActivity\n| where TimeGenerated > ago(7d)\n| where Operation == \"FileUploaded\"\n| where SourceFileExtension in~ (\"exe\", \"dll\", \"ps1\", \"bat\")\n| summarize UploadCount = count(), Files = make_set(SourceFileName) by UserId\n| order by UploadCount desc"
          },
          {
            "title": "Where was the user signed in from around this time? (SigninLogs)",
            "code": "let UPN = \"\"; // UserId from the OfficeActivity event above\nlet EventTime = datetime(null); // TimeGenerated from the OfficeActivity event above\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated between (EventTime - 1h .. EventTime + 1h)\n| where UserPrincipalName =~ UPN\n| where ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ConditionalAccessStatus\n| sort by TimeGenerated desc"
          },
          {
            "title": "Any related Entra ID directory changes by this user? (AuditLogs)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nAuditLogs\n| where TimeGenerated between (EventTime - 2h .. EventTime + 2h)\n| where InitiatedBy has UPN\n| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Where was the user signed in from around this time? (EntraIdSignInEvents)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nEntraIdSignInEvents\n| where Timestamp between (EventTime - 1h .. EventTime + 1h)\n| where AccountUpn =~ UPN and ErrorCode == 0\n| project Timestamp, AccountUpn, IPAddress, Country, City, Application\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-local-user-account-created",
    "name": "Local User Account Created",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where TimeGenerated > ago(14d)\n| where FileName =~ \"net.exe\" and ProcessCommandLine has \"user\" and ProcessCommandLine has \"/add\"\n| project TimeGenerated, DeviceName, AccountName, ProcessCommandLine\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where Timestamp > ago(14d)\n| where FileName =~ \"net.exe\" and ProcessCommandLine has \"user\" and ProcessCommandLine has \"/add\"\n| project Timestamp, DeviceName, AccountName, ProcessCommandLine\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Process Creation\"\nAND src.process.name = \"net.exe\"\nAND src.process.cmdline contains \"/add\"\n| columns event.time, endpoint.name, src.process.user, src.process.cmdline"
          }
        ]
      }
    }
  },
  {
    "id": "alert-nmap-installed",
    "name": "Nmap Installed",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceFileEvents\n| where TimeGenerated > ago(14d)\n| where FileName has \"nmap\"\n| project TimeGenerated, DeviceName, FileName, FolderPath, InitiatingProcessAccountName, InitiatingProcessCommandLine\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceFileEvents\n| where Timestamp > ago(14d)\n| where FileName has \"nmap\"\n| project Timestamp, DeviceName, FileName, FolderPath, InitiatingProcessAccountName\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"File Creation\"\nAND tgt.file.path contains \"nmap\"\n| columns event.time, endpoint.name, tgt.file.path, src.process.name"
          }
        ]
      }
    }
  },
  {
    "id": "alert-malware-reluxpro",
    "name": "Malware - reluxPro.exe",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where TimeGenerated > ago(30d)\n| where FileName =~ \"reluxpro.exe\"\n| project TimeGenerated, DeviceName, AccountName, FolderPath, ProcessCommandLine, SHA256\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "DeviceProcessEvents\n| where Timestamp > ago(30d)\n| where FileName =~ \"reluxpro.exe\"\n| project Timestamp, DeviceName, AccountName, FolderPath, ProcessCommandLine, SHA256\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "event.type = \"Process Creation\"\nAND src.process.name = \"reluxpro.exe\"\n| columns event.time, endpoint.name, src.process.user, src.process.cmdline, src.process.image.sha256"
          }
        ]
      }
    }
  },
  {
    "id": "alert-sharepoint-exfil-deviation",
    "name": "SharePoint Exfiltration Deviation Based on Regular Activity",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Baseline = 21d;\nlet Lookback = 1d;\nlet BaselineAvg = OfficeActivity\n| where TimeGenerated between (ago(Baseline + Lookback) .. ago(Lookback))\n| where RecordType in (\"SharePointFileOperation\", \"OneDrive\")\n| where Operation in (\"FileDownloaded\", \"FileAccessed\")\n| summarize DailyAvg = count() / Baseline by UserId;\nOfficeActivity\n| where TimeGenerated > ago(Lookback)\n| where RecordType in (\"SharePointFileOperation\", \"OneDrive\")\n| where Operation in (\"FileDownloaded\", \"FileAccessed\")\n| summarize TodayCount = count() by UserId\n| join kind=inner BaselineAvg on UserId\n| where TodayCount > DailyAvg * 3\n| order by TodayCount desc"
          },
          {
            "title": "Where was the user signed in from around this time? (SigninLogs)",
            "code": "let UPN = \"\"; // UserId from the OfficeActivity event above\nlet EventTime = datetime(null); // TimeGenerated from the OfficeActivity event above\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated between (EventTime - 1h .. EventTime + 1h)\n| where UserPrincipalName =~ UPN\n| where ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ConditionalAccessStatus\n| sort by TimeGenerated desc"
          },
          {
            "title": "Any related Entra ID directory changes by this user? (AuditLogs)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nAuditLogs\n| where TimeGenerated between (EventTime - 2h .. EventTime + 2h)\n| where InitiatedBy has UPN\n| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Baseline = 21d;\nlet Lookback = 1d;\nlet BaselineAvg = CloudAppEvents\n| where Timestamp between (ago(Baseline + Lookback) .. ago(Lookback))\n| where ActionType in (\"FileDownloaded\", \"FileAccessed\")\n| where Application == \"Microsoft SharePoint Online\"\n| summarize DailyAvg = count() / Baseline by AccountDisplayName;\nCloudAppEvents\n| where Timestamp > ago(Lookback)\n| where ActionType in (\"FileDownloaded\", \"FileAccessed\")\n| where Application == \"Microsoft SharePoint Online\"\n| summarize TodayCount = count() by AccountDisplayName\n| join kind=inner BaselineAvg on AccountDisplayName\n| where TodayCount > DailyAvg * 3\n| order by TodayCount desc"
          },
          {
            "title": "Where was the user signed in from around this time? (EntraIdSignInEvents)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nEntraIdSignInEvents\n| where Timestamp between (EventTime - 1h .. EventTime + 1h)\n| where AccountUpn =~ UPN and ErrorCode == 0\n| project Timestamp, AccountUpn, IPAddress, Country, City, Application\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-external-domain-email-ti-endpoint-correlation",
    "name": "External Domain Email Delivery with Threat Intelligence and Endpoint Activity Correlation Involving Multiple Users",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Domain_ = \"\"; // sender domain from the alert\nlet Lookback = 7d;\nEmailEvents\n| where TimeGenerated > ago(Lookback)\n| where SenderFromDomain =~ Domain_\n| summarize AffectedUsers = make_set(RecipientEmailAddress), EmailCount = count() by SenderFromAddress, Subject\n| order by EmailCount desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Domain_ = \"\";\nEmailEvents\n| where Timestamp > ago(7d)\n| where SenderFromDomain =~ Domain_\n| summarize AffectedUsers = make_set(RecipientEmailAddress), EmailCount = count() by SenderFromAddress, Subject\n| order by EmailCount desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-password-reset-outside-sspr",
    "name": "Password Reset Outside Of SSPR",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "AuditLogs\n| where TimeGenerated > ago(7d)\n| where OperationName has \"Reset password\"\n| extend InitiatingApp = tostring(InitiatedBy.app.displayName)\n| where InitiatingApp != \"Self-Service Password Reset\"\n| extend TargetUser = tostring(TargetResources[0].userPrincipalName)\n| project TimeGenerated, OperationName, InitiatingApp, TargetUser, Result\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-mail-redirect-exo-transport-rule",
    "name": "Mail Redirect via EXO Transport Rule",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "OfficeActivity\n| where TimeGenerated > ago(14d)\n| where Operation in (\"New-TransportRule\", \"Set-TransportRule\")\n| where Parameters has \"RedirectMessageTo\" or Parameters has \"BlindCopyTo\"\n| project TimeGenerated, UserId, Operation, Parameters\n| sort by TimeGenerated desc"
          },
          {
            "title": "Where was the user signed in from around this time? (SigninLogs)",
            "code": "let UPN = \"\"; // UserId from the OfficeActivity event above\nlet EventTime = datetime(null); // TimeGenerated from the OfficeActivity event above\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated between (EventTime - 1h .. EventTime + 1h)\n| where UserPrincipalName =~ UPN\n| where ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ConditionalAccessStatus\n| sort by TimeGenerated desc"
          },
          {
            "title": "Any related Entra ID directory changes by this user? (AuditLogs)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nAuditLogs\n| where TimeGenerated between (EventTime - 2h .. EventTime + 2h)\n| where InitiatedBy has UPN\n| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Where was the user signed in from around this time? (EntraIdSignInEvents)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nEntraIdSignInEvents\n| where Timestamp between (EventTime - 1h .. EventTime + 1h)\n| where AccountUpn =~ UPN and ErrorCode == 0\n| project Timestamp, AccountUpn, IPAddress, Country, City, Application\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-email-thread-hijack-lookalike-domain",
    "name": "Inbound Email Thread Hijack via Lookalike Domain",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "EmailEvents\n| where TimeGenerated > ago(14d)\n| where Subject startswith \"RE:\" or Subject startswith \"FW:\"\n| extend SenderDomain = SenderFromDomain\n| join kind=inner (\n    EmailEvents\n    | where TimeGenerated > ago(90d)\n    | summarize KnownDomains = make_set(SenderFromDomain) by RecipientEmailAddress\n) on RecipientEmailAddress\n| where SenderDomain !in (KnownDomains)\n| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, Subject, SenderDomain\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "EmailEvents\n| where Timestamp > ago(14d)\n| where Subject startswith \"RE:\" or Subject startswith \"FW:\"\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, SenderFromDomain\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-o365-mailbox-rule-forward-external",
    "name": "Office 365 Mailbox Rule Forwarding to External Address",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "OfficeActivity\n| where TimeGenerated > ago(30d)\n| where Operation in (\"New-InboxRule\", \"Set-InboxRule\")\n| where Parameters has \"ForwardTo\" or Parameters has \"RedirectTo\"\n| project TimeGenerated, UserId, Operation, Parameters\n| sort by TimeGenerated desc"
          },
          {
            "title": "Where was the user signed in from around this time? (SigninLogs)",
            "code": "let UPN = \"\"; // UserId from the OfficeActivity event above\nlet EventTime = datetime(null); // TimeGenerated from the OfficeActivity event above\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated between (EventTime - 1h .. EventTime + 1h)\n| where UserPrincipalName =~ UPN\n| where ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ConditionalAccessStatus\n| sort by TimeGenerated desc"
          },
          {
            "title": "Any related Entra ID directory changes by this user? (AuditLogs)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nAuditLogs\n| where TimeGenerated between (EventTime - 2h .. EventTime + 2h)\n| where InitiatedBy has UPN\n| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Where was the user signed in from around this time? (EntraIdSignInEvents)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nEntraIdSignInEvents\n| where Timestamp between (EventTime - 1h .. EventTime + 1h)\n| where AccountUpn =~ UPN and ErrorCode == 0\n| project Timestamp, AccountUpn, IPAddress, Country, City, Application\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-known-malicious-spam",
    "name": "Known Malicious Spam",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "EmailEvents\n| where TimeGenerated > ago(14d)\n| where ThreatTypes has \"Spam\" and DeliveryAction != \"Blocked\"\n| project TimeGenerated, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction, DeliveryLocation\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "EmailEvents\n| where Timestamp > ago(14d)\n| where ThreatTypes has \"Spam\" and DeliveryAction != \"Blocked\"\n| project Timestamp, SenderFromAddress, RecipientEmailAddress, Subject, ThreatTypes, DeliveryAction, DeliveryLocation\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-unethical-copilot-behavior",
    "name": "Unethical Behavior in Copilot",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "// Confirm the exact Copilot interaction table/RecordType for your workspace before relying on this.\nOfficeActivity\n| where TimeGenerated > ago(14d)\n| where RecordType has \"Copilot\" or Operation has \"Copilot\"\n| project TimeGenerated, UserId, Operation, RecordType\n| sort by TimeGenerated desc"
          },
          {
            "title": "Where was the user signed in from around this time? (SigninLogs)",
            "code": "let UPN = \"\"; // UserId from the OfficeActivity event above\nlet EventTime = datetime(null); // TimeGenerated from the OfficeActivity event above\nSigninLogs\n| union AADNonInteractiveUserSignInLogs\n| where TimeGenerated between (EventTime - 1h .. EventTime + 1h)\n| where UserPrincipalName =~ UPN\n| where ResultType == \"0\"\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ConditionalAccessStatus\n| sort by TimeGenerated desc"
          },
          {
            "title": "Any related Entra ID directory changes by this user? (AuditLogs)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nAuditLogs\n| where TimeGenerated between (EventTime - 2h .. EventTime + 2h)\n| where InitiatedBy has UPN\n| project TimeGenerated, OperationName, Result, InitiatedBy, TargetResources\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Where was the user signed in from around this time? (EntraIdSignInEvents)",
            "code": "let UPN = \"\";\nlet EventTime = datetime(null);\nEntraIdSignInEvents\n| where Timestamp between (EventTime - 1h .. EventTime + 1h)\n| where AccountUpn =~ UPN and ErrorCode == 0\n| project Timestamp, AccountUpn, IPAddress, Country, City, Application\n| order by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-ip-fortinet-outbound",
    "name": "TI Map IP Entity to Fortinet (Outbound)",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| where isnotempty(NetworkIP)\n| join kind=inner (\n    CommonSecurityLog\n    | where TimeGenerated > ago(14d)\n    | where DeviceVendor == \"Fortinet\"\n) on $left.NetworkIP == $right.DestinationIP\n| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DestinationPort, DeviceAction, Activity, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-ip-devicenetworkevents-custom",
    "name": "TI Map IP Entity to DeviceNetworkEvents-CUSTOM",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| extend TI_IP = coalesce(NetworkIP, NetworkDestinationIP)\n| where isnotempty(TI_IP)\n| join kind=inner (\n    DeviceNetworkEvents\n    | where TimeGenerated > ago(14d)\n) on $left.TI_IP == $right.RemoteIP\n| project TimeGenerated, DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName, InitiatingProcessCommandLine, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-url-web-session-asim",
    "name": "TI Map URL Entity to Web Session Events (ASIM Web Session Schema)",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| where isnotempty(Url)\n| join kind=inner (\n    _Im_WebSession\n    | where TimeGenerated > ago(14d)\n) on $left.Url == $right.Url\n| project TimeGenerated, SrcIpAddr, Url, HttpStatusCode, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-port-misuse-static-threshold-asim",
    "name": "Detect Port Misuse by Static Threshold (ASIM Network Session Schema)",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let PortThreshold = 100; // adjust to your environment's baseline\n_Im_NetworkSession\n| where TimeGenerated > ago(1d)\n| summarize DistinctPorts = dcount(DstPortNumber) by SrcIpAddr\n| where DistinctPorts > PortThreshold\n| order by DistinctPorts desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-match-networksourceipv4-csl",
    "name": "Threat Intelligence Match for NetworkSourceIPv4 Observed in CommonSecurityLog",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| where isnotempty(NetworkSourceIPv4)\n| join kind=inner (\n    CommonSecurityLog\n    | where TimeGenerated > ago(14d)\n) on $left.NetworkSourceIPv4 == $right.SourceIP\n| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DeviceAction, Activity, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-domain-securityalert",
    "name": "TI Map Domain Entity to SecurityAlert",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "// Entities on SecurityAlert is a JSON blob - this does a text match rather than a\n// structured join; verify match quality for your workspace before relying on it.\nThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| where isnotempty(DomainName)\n| join kind=inner (\n    SecurityAlert\n    | where TimeGenerated > ago(14d)\n) on $left.DomainName == $right.Entities\n| project TimeGenerated, AlertName, DomainName, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-domain-syslog",
    "name": "TI Map Domain Entity to Syslog",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| where isnotempty(DomainName)\n| join kind=inner (\n    Syslog\n    | where TimeGenerated > ago(14d)\n) on $left.DomainName == $right.HostName\n| project TimeGenerated, Computer, HostName, SyslogMessage, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-match-networksourceipv4-syslog",
    "name": "Threat Intelligence Match for NetworkSourceIPv4 Observed in Syslog",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| where isnotempty(NetworkSourceIPv4)\n| join kind=inner (\n    Syslog\n    | where TimeGenerated > ago(14d)\n    | extend SourceIP = extract(@\"\\b(\\d+\\.\\d+\\.\\d+\\.\\d+)\\b\", 0, SyslogMessage)\n) on $left.NetworkSourceIPv4 == $right.SourceIP\n| project TimeGenerated, Computer, SourceIP, SyslogMessage, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-ti-map-ip-csl-custom",
    "name": "TI Map IP Entity to CommonSecurityLog-Custom",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "ThreatIntelIndicators\n| where TimeGenerated > ago(14d)\n| extend TI_IP = coalesce(NetworkIP, NetworkDestinationIP, NetworkSourceIPv4)\n| where isnotempty(TI_IP)\n| join kind=inner (\n    CommonSecurityLog\n    | where TimeGenerated > ago(14d)\n) on $left.TI_IP == $right.SourceIP\n| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DeviceAction, Activity, Reason, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-log4j-log4shell-ip-ioc-one-user",
    "name": "Log4j Vulnerability Exploit aka Log4Shell IP IOC Involving One User",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nlet Log4jIndicators = ThreatIntelIndicators\n| where TimeGenerated > ago(30d)\n| where Description has_any (\"Log4j\", \"Log4Shell\", \"CVE-2021-44228\")\n| extend TI_IP = coalesce(NetworkIP, NetworkDestinationIP);\nSigninLogs\n| where TimeGenerated > ago(30d)\n| where UserPrincipalName =~ UPN\n| join kind=inner Log4jIndicators on $left.IPAddress == $right.TI_IP\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-log4j-log4shell-ip-ioc",
    "name": "Log4j Vulnerability Exploit aka Log4Shell IP IOC",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Log4jIndicators = ThreatIntelIndicators\n| where TimeGenerated > ago(30d)\n| where Description has_any (\"Log4j\", \"Log4Shell\", \"CVE-2021-44228\")\n| extend TI_IP = coalesce(NetworkIP, NetworkDestinationIP);\nCommonSecurityLog\n| where TimeGenerated > ago(30d)\n| join kind=inner Log4jIndicators on $left.SourceIP == $right.TI_IP\n| project TimeGenerated, DeviceVendor, SourceIP, DestinationIP, DeviceAction, ThreatType, ConfidenceScore\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-lfi-web-requests-asim-one-user",
    "name": "Detect Local File Inclusion (LFI) in Web Requests (ASIM Web Session) Involving One User",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "_Im_WebSession\n| where TimeGenerated > ago(14d)\n| where Url has_any (\"../\", \"..%2f\", \"/etc/passwd\", \"boot.ini\", \"php://filter\")\n| project TimeGenerated, SrcIpAddr, Url, HttpUserAgent, HttpStatusCode, DstIpAddr\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-sql-server-firewall-rule-change",
    "name": "SQL Server Firewall Rule Change",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "AzureActivity\n| where TimeGenerated > ago(14d)\n| where OperationNameValue has \"firewallRules\"\n| where ResourceProvider has \"Sql\"\n| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue, ResourceGroup, ActivityStatusValue\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-new-risky-app",
    "name": "New Risky App",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "CloudAppEvents\n| where TimeGenerated > ago(7d)\n| where ActionType == \"Consent to application\"\n| where RawEventData has_any (\"Mail.ReadWrite\", \"Directory.ReadWrite.All\", \"full_access_as_app\")\n| project TimeGenerated, AccountDisplayName, RawEventData\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "CloudAppEvents\n| where Timestamp > ago(7d)\n| where ActionType == \"Consent to application\"\n| where RawEventData has_any (\"Mail.ReadWrite\", \"Directory.ReadWrite.All\", \"full_access_as_app\")\n| project Timestamp, AccountDisplayName, RawEventData\n| sort by Timestamp desc"
          }
        ]
      },
      "sentinelone": null
    }
  },
  {
    "id": "alert-mass-cloud-resource-deletions-one-user",
    "name": "Mass Cloud Resource Deletions Time Series Anomaly Involving One User",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let UPN = \"\"; // user principal name from the alert\nAzureActivity\n| where TimeGenerated > ago(1d)\n| where OperationNameValue has \"delete\"\n| where Caller =~ UPN\n| summarize DeleteCount = count() by Caller, bin(TimeGenerated, 15m)\n| where DeleteCount > 10\n| order by DeleteCount desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-lacework-severity-3",
    "name": "Lacework Event with Severity 3",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "// Adjust to the actual custom table your Lacework connector ingests to.\nLaceworkAlerts_CL\n| where TimeGenerated > ago(7d)\n| where Severity_s == \"3\"\n| project TimeGenerated, EventType_s, Severity_s, AlertName_s, Details_s\n| sort by TimeGenerated desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-dc-silent-one-hour",
    "name": "Domain Controller: Has Been Silent for More Than One Hour",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let DomainControllers = dynamic([\"\"]); // DC hostnames to monitor\nHeartbeat\n| where TimeGenerated > ago(1d)\n| where array_length(DomainControllers) == 0 or Computer has_any (DomainControllers)\n| summarize LastHeartbeat = max(TimeGenerated) by Computer\n| where LastHeartbeat < ago(1h)\n| order by LastHeartbeat asc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-stale-firewall-ingestion",
    "name": "Stale Firewall and Data Source Ingestion Detection",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let ExpectedSources = dynamic([\"CommonSecurityLog\", \"Syslog\"]);\nUsage\n| where TimeGenerated > ago(1d)\n| where DataType in (ExpectedSources)\n| summarize LastIngested = max(TimeGenerated) by DataType\n| where LastIngested < ago(6h)\n| order by LastIngested asc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-azure-devops-audit-staleness",
    "name": "Azure DevOps Audit Data Staleness",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "AzureDevOpsAuditing\n| where TimeGenerated > ago(1d)\n| summarize LastEvent = max(TimeGenerated)\n| extend HoursSinceLastEvent = datetime_diff('hour', now(), LastEvent)\n| where HoursSinceLastEvent > 24"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-sentinel-ingestion-threshold",
    "name": "Sentinel Ingestion Threshold Alert",
    "platforms": {
      "sentinel": {
        "status": "Documentation-Based",
        "queries": [
          {
            "title": "Query",
            "code": "let DailyBudgetGB = 50; // adjust to your workspace's budget\nUsage\n| where TimeGenerated > ago(1d)\n| summarize GBIngested = sum(Quantity) / 1000\n| where GBIngested > DailyBudgetGB"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  },
  {
    "id": "alert-higher-than-usual-activity-anomalous-time",
    "name": "Higher Than Usual Activity Count at Anomalous Time",
    "platforms": {
      "sentinel": {
        "status": "Requires Log Verification",
        "queries": [
          {
            "title": "Query",
            "code": "let Baseline = 21d;\nlet HourlyBaseline =\n    SigninLogs\n    | where TimeGenerated between (ago(Baseline + 1d) .. ago(1d))\n    | summarize Count = count() by bin(TimeGenerated, 1h), Hour = hourofday(TimeGenerated)\n    | summarize AvgHourlyCount = avg(Count) by Hour;\nSigninLogs\n| where TimeGenerated > ago(1d)\n| summarize ActualCount = count() by Hour = hourofday(TimeGenerated)\n| join kind=inner HourlyBaseline on Hour\n| where ActualCount > AvgHourlyCount * 3\n| project Hour, ActualCount, AvgHourlyCount\n| order by ActualCount desc"
          }
        ]
      },
      "defender": null,
      "sentinelone": null
    }
  }
];
