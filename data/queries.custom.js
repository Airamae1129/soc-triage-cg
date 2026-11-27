// Custom tab - your own working queries, carried over as-is (minor typo fixes only:
// "Hearteat"/"Where" -> "Heartbeat"/"where"). These don't use the <PLACEHOLDER> tokens
// the built-in playbooks use - edit the dynamic([...]) lists directly after copying.
module.exports = [
  {
    id: "custom-heartbeat-status",
    category: "siemhealth",
    title: "Agent heartbeat / health status check",
    tables: ["Heartbeat"],
    queries: [
      {
        title: "Is the agent still reporting? (Running / Not Running)",
        lang: "kql",
        code: `let TimeThreshold = 5m; // Define the time threshold for recent heartbeats
Heartbeat
| where Computer has_any ("")
| where TimeGenerated >= ago(2d)
| summarize LastHeartbeat = max(TimeGenerated) by Computer, Category
| extend Status = iff(LastHeartbeat >= ago(TimeThreshold), "Running", "Not Running")
| project Computer, LastHeartbeat, Status, Category
| order by LastHeartbeat desc`
      }
    ]
  },
  {
    id: "custom-file-sha1",
    category: "endpoint",
    title: "File lookup by SHA1 hash",
    tables: ["DeviceFileEvents"],
    queries: [
      {
        title: "Every file event matching a SHA1 hash",
        lang: "kql",
        code: `DeviceFileEvents
| where SHA1 =~ ""
| project Timestamp, DeviceName, FileName, FolderPath, SHA1,
          ActionType, InitiatingProcessFileName,
          InitiatingProcessCommandLine, InitiatingProcessAccountName
| order by Timestamp desc`
      }
    ]
  },
  {
    id: "custom-signin-investigation-compact",
    category: "identity",
    title: "Sign-in investigation (compact summary, device + auth + CA)",
    tables: ["SigninLogs", "AADNonInteractiveUserSignInLogs"],
    queries: [
      {
        title: "Grouped sign-in summary with device, token protection and CA status",
        lang: "kql",
        code: `let Lookback = 90d;
let Users = dynamic([""]);
let IPs = dynamic([]);
let SessionIds = dynamic([]);
let SigninStatus = 0; // 0=Success, 1=Failed, 2=All
let Apps = dynamic([]);
SigninLogs
| union isfuzzy=true AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(Lookback)
// Filters
| where array_length(Users) == 0
    or UserPrincipalName in~ (Users)
    or Identity has_any (Users)
| where array_length(IPs) == 0
    or IPAddress in~ (IPs)
| where array_length(SessionIds) == 0
    or SessionId in~ (SessionIds)
| where SigninStatus == 2
    or (SigninStatus == 0 and ResultType == 0)
    or (SigninStatus == 1 and ResultType != 0)
//
// Sign-In Type
//
| where array_length(Apps) == 0
    or AppDisplayName in~ (Apps)
| extend SignInType =
    iff(
        Type == "AADNonInteractiveUserSignInLogs",
        "Non-Interactive",
        "Interactive"
    )
//
// Device Details
//
| extend DeviceInfo =
    coalesce(
        column_ifexists("DeviceDetail_dynamic", dynamic(null)),
        parse_json(column_ifexists("DeviceDetail_string", "{}"))
    )
| extend
    DeviceName = tostring(DeviceInfo.displayName),
    OperatingSystem = tostring(DeviceInfo.operatingSystem),
    Browser = tostring(DeviceInfo.browser),
    DeviceTrust = tostring(DeviceInfo.trustType),
    DeviceCompliant = tostring(DeviceInfo.isCompliant)
//
// Authentication Details
//
| extend AuthenticationDetailsJson =
    parse_json(AuthenticationDetails)
| extend
    PrimaryAuthMethod =
        tostring(AuthenticationDetailsJson[0].authenticationMethod),
    AuthenticationResult =
        tostring(AuthenticationDetailsJson[0].authenticationStepResultDetail)
| extend MFAMethod =
    coalesce(
        tostring(MfaDetail_dynamic.authMethod),
        tostring(parse_json(MfaDetail_string).authMethod)
    )
| extend AuthSucceeded = tostring(parse_json(AuthenticationDetails)[0].succeeded)
//
// Network Location
//
| extend NamedNetworkLocation =
    tostring(
        parse_json(
            tostring(
                parse_json(NetworkLocationDetails)[0].networkNames
            )
        )[0]
    )
//
// STATUS
//
| extend StatusObj = coalesce(Status_dynamic, parse_json(Status_string))
| extend
ErrorCode = tostring(StatusObj.errorCode),
FailureReason = tostring(StatusObj.failureReason)
//
// Token Protection
//
| extend TokenProtectionDetails =
    coalesce(
        TokenProtectionStatusDetails_dynamic,
        parse_json(TokenProtectionStatusDetails_string)
    )
| extend TokenProtection =
    case(
        tostring(TokenProtectionDetails.signInSessionStatus) == "bound",
            "Token tied to device",
        tostring(TokenProtectionDetails.signInSessionStatus) == "unbound",
            "Token not tied to device",
        tostring(TokenProtectionDetails.signInSessionStatus) == "none",
            "No token protection",
        "Unknown"
    )
//
// Incoming Token (easy-to-read)
//
| extend IncomingToken =
    case(
        IncomingTokenType == "primaryRefreshToken",
            "SSO from trusted device",
        IncomingTokenType == "refreshToken",
            "Existing session token",
        isempty(IncomingTokenType),
            "",
        IncomingTokenType
    )
//
// Summary
//
| summarize
    FirstObserved = min(TimeGenerated),
    LastObserved = max(TimeGenerated),
    SignInCount = count(),
    SourceIPs = make_set(IPAddress, 100)
by
    // ===== Core =====
    SignInType,
    // Identity,
    UserPrincipalName,
    ResultSignature,
    // ===== Location =====
    Location,
    // ===== Device =====
    DeviceName,
    DeviceTrust,
    DeviceCompliant,
    OperatingSystem,
    // Browser,
    // UserAgent,
    // ===== STATUS =====
    tostring(StatusObj),
    // ErrorCode,
    // FailureReason,
    // ===== Application =====
    // AppDisplayName,
    // ClientAppUsed,
    // ResourceDisplayName,
    // ServicePrincipalName,
    // ===== Authentication =====
    // PrimaryAuthMethod,
    // MFAMethod,
    // AuthenticationResult,
    // AuthSucceeded,
    // AuthenticationDetails,
    // IncomingToken,
    // AuthenticationRequirement,
    // ===== Conditional Access =====
    CA_Status = ConditionalAccessStatus
    //NamedNetworkLocation
    // ===== Advanced =====
    // TokenProtection
    // RiskLevelAggregated,
    // RiskState,
    // RiskDetail,
    // IncomingTokenType
| sort by LastObserved desc`
      }
    ]
  },
  {
    id: "custom-signin-investigation-detailed",
    category: "identity",
    title: "Sign-in investigation (detailed, configurable grouping)",
    tables: ["SigninLogs", "AADNonInteractiveUserSignInLogs"],
    queries: [
      {
        title: "Same investigation with a DetailLevel switch (Basic/Device/App/Auth/Full)",
        lang: "kql",
        code: `let Lookback = 30d;
let Users = dynamic([]);
let IPs = dynamic([]);
let SessionIds = dynamic([]);
let SigninStatus = 0;
let DetailLevel = "Full"; // Basic, Device, App, Auth, Full
SigninLogs
| union isfuzzy=true AADNonInteractiveUserSignInLogs
| where TimeGenerated > ago(Lookback)
| where array_length(Users) == 0 or UserPrincipalName in~ (Users) or Identity has_any (Users)
| where array_length(IPs) == 0 or IPAddress in~ (IPs)
| where array_length(SessionIds) == 0 or SessionId in~ (SessionIds)
| where SigninStatus == 2 or (SigninStatus == 0 and ResultType == 0) or (SigninStatus == 1 and ResultType != 0)
| extend SignInType=iff(Type=="AADNonInteractiveUserSignInLogs","Non-Interactive","Interactive")
| extend DeviceInfo=coalesce(column_ifexists("DeviceDetail_dynamic",dynamic(null)),parse_json(column_ifexists("DeviceDetail_string","{}")))
| extend DeviceName=tostring(DeviceInfo.displayName),OperatingSystem=tostring(DeviceInfo.operatingSystem),Browser=tostring(DeviceInfo.browser),DeviceTrust=tostring(DeviceInfo.trustType),DeviceCompliant=tostring(DeviceInfo.isCompliant)
| extend AuthenticationDetailsJson=parse_json(AuthenticationDetails)
| extend PrimaryAuthenticationMethod=tostring(AuthenticationDetailsJson[0].authenticationMethod),AuthenticationResult=tostring(AuthenticationDetailsJson[0].authenticationStepResultDetail)
| extend MFAMethod=coalesce(tostring(MfaDetail_dynamic.authMethod),tostring(parse_json(MfaDetail_string).authMethod))
| extend NamedNetworkLocation=tostring(parse_json(tostring(parse_json(NetworkLocationDetails)[0].networkNames))[0])
| extend TokenProtectionDetails=coalesce(TokenProtectionStatusDetails_dynamic,parse_json(TokenProtectionStatusDetails_string))
| extend TokenProtection=case(tostring(TokenProtectionDetails.signInSessionStatus)=="bound","Token tied to device",tostring(TokenProtectionDetails.signInSessionStatus)=="unbound","Token not tied to device",tostring(TokenProtectionDetails.signInSessionStatus)=="none","No token protection","Unknown")
| extend IncomingToken=case(IncomingTokenType=="primaryRefreshToken","SSO from trusted device",IncomingTokenType=="refreshToken","Existing session token",isempty(IncomingTokenType),"",IncomingTokenType)
| extend BrowserGroup=iff(DetailLevel in ("Device","Full"),Browser,"")
| extend AppGroup=iff(DetailLevel in ("App","Full"),AppDisplayName,"")
| extend ClientAppGroup=iff(DetailLevel in ("App","Full"),ClientAppUsed,"")
| extend ResourceGroup=iff(DetailLevel in ("App","Full"),ResourceDisplayName,"")
| extend MFAGroup=iff(DetailLevel in ("Auth","Full"),MFAMethod,"")
| extend AuthRequirementGroup=iff(DetailLevel in ("Auth","Full"),AuthenticationRequirement,"")
| extend TokenProtectionGroup=iff(DetailLevel=="Full",TokenProtection,"")
| summarize
    FirstObserved=min(TimeGenerated),
    LastObserved=max(TimeGenerated),
    SignInCount=count(),
    SourceIPs=make_set(IPAddress,100)
by
    SignInType,
    Identity,
    ResultSignature,
    Location,
    DeviceName,
    DeviceTrust,
    DeviceCompliant,
    OperatingSystem,
    BrowserGroup,
    AppGroup,
    ClientAppGroup,
    ResourceGroup,
    PrimaryAuthenticationMethod,
    MFAGroup,
    AuthenticationResult,
    AuthRequirementGroup,
    ConditionalAccessStatus,
    NamedNetworkLocation,
    TokenProtectionGroup
| sort by LastObserved desc`
      }
    ]
  },
  {
    id: "custom-pim-role-audit",
    category: "identity",
    title: "PIM role assignment audit",
    tables: ["AuditLogs"],
    queries: [
      {
        title: "Who was added to a role via PIM, and by whom",
        lang: "kql",
        code: `let startTime = datetime(2026-10-21T00:00:00Z);
let endTime = datetime(2026-10-21T23:59:00Z);
AuditLogs
| where TimeGenerated between (startTime .. endTime)
| where tostring(InitiatedBy.app.displayName) =~ "MS-PIM"
      or LoggedByService contains "PIM"
| where OperationName contains "Add member"
| extend InitiatingApp = tostring(InitiatedBy.app.displayName)
| extend InitiatingUserUPN = tostring(InitiatedBy.user.userPrincipalName)
| extend InitiatingDisplayName = tostring(parse_json(tostring(InitiatedBy.user)).displayName)
| extend Initiator = coalesce(InitiatingApp, InitiatingUserUPN, InitiatingDisplayName)
| extend AddedToRole = tostring(parse_json(tostring(parse_json(tostring(TargetResources[0].modifiedProperties))[1].newValue)))
| mv-expand TR = TargetResources
| extend
    ResourceType = tostring(TR.type),
    ResourceName = tostring(TR.displayName),
    ResourceUPN = tostring(TR.userPrincipalName)
| summarize
    TargetUser = maxif(ResourceUPN, ResourceType == "User"),
    TargetUserDisplayName = maxif(ResourceName, ResourceType == "User"),
    TargetGroup = maxif(ResourceName, ResourceType == "Group"),
    TargetOther = maxif(ResourceName, ResourceType == "Other"),
    RoleObject = maxif(ResourceName, ResourceType == "Role"),
    AddedToRole = max(AddedToRole)
by
    TimeGenerated,
    OperationName,
    Result,
    Initiator,
    LoggedByService,
    CorrelationId,
    AADOperationType,
    Category,
    ResultReason
| project
    TimeGenerated,
    OperationName,
    Result,
    ResultReason,
    Initiator,
    LoggedByService,
    AADOperationType,
    TargetUser,
    TargetUserDisplayName,
    TargetGroup,
    RoleObject,
    AddedToRole,
    Category,
    CorrelationId
| order by TimeGenerated asc`
      }
    ]
  },
  {
    id: "custom-identity-profile-lookup",
    category: "identity",
    title: "Identity profile lookup (risk, roles, groups, blast radius)",
    tables: ["IdentityInfo"],
    queries: [
      {
        title: "Full identity profile, sorted by investigation priority",
        lang: "kql",
        code: `let identities = dynamic([""]);
IdentityInfo
| where TimeGenerated > ago(190d)
| where array_length(identities) == 0
    or AccountUPN has_any(identities)
    or AccountName has_any(identities)
    or MailAddress has_any(identities)
    or AccountSID has_any(identities)
    or AccountObjectId has_any(identities)
    or EmployeeId has_any(identities)
    or AccountDisplayName has_any(identities)
| summarize arg_max(TimeGenerated, *) by AccountObjectId
| extend AccountAgeDays = toint((now() - AccountCreationTime)/1d)
| extend NewAccount = case(
    AccountAgeDays <= 30, "YES",
    "NO"
    ),
    GroupCount = array_length(GroupMembership),
    RoleCount = array_length(AssignedRoles),
    RelatedAccountCount = array_length(RelatedAccounts)
| project
    TimeGenerated,
    DisplayName = AccountDisplayName,
    UPN = AccountUPN,
    AccountName,
    SAMAccountName,
   //  AccountSID,
   //  AccountObjectId,
    EmployeeId,
    Department,
    JobTitle,
    Manager,
    UserType,
    AccountCreationTime,
    AccountAgeDays,
    NewAccount,
    IsAccountEnabled,
    IsServiceAccount,
    IsMFARegistered,
    GroupCount,
    RoleCount,
    RelatedAccountCount,
    AssignedRoles,
    GroupMembership,
    RiskLevel,
    RiskLevelDetails,
    RiskState,
    EntityRiskScore,
    BlastRadius,
    InvestigationPriority,
    InvestigationPriorityPercentile,
    UserState,
    Country,
    State,
    City,
    LastSeenDate,
    RelatedAccounts,
    Applications,
    ServicePrincipals,
    AccountCloudSID,
    ChangeSource,
    SourceSystem,
    Tags
| order by InvestigationPriority desc, RiskLevel desc, TimeGenerated desc`
      }
    ]
  },
  {
    id: "custom-office-file-access",
    category: "cloudapps",
    title: "File access tracking in SharePoint/OneDrive",
    tables: ["OfficeActivity"],
    queries: [
      {
        title: "Who touched a specific file, and how",
        lang: "kql",
        code: `let list_Account = dynamic([
    ""
]);
OfficeActivity
| where TimeGenerated >= ago(14d)
| where UserId in (list_Account)
| where SourceFileName has_any (
    "James & Faith Berardi - HECM Reverse Mortgage Application 11-16-26.pdf"
)
| extend AADSessionId = tostring(AppAccessContext.AADSessionId)
| extend ClientAppName = tostring(AppAccessContext.ClientAppName)
| project TimeGenerated, UserId, Operation, IsManagedDevice, ClientIP, SourceFileName, Site_Url
| summarize Count = count() by Operation, SourceFileName, IsManagedDevice`
      }
    ]
  },
  {
    id: "custom-firewall-source-ip",
    category: "endpoint",
    title: "Firewall traffic by source IP",
    tables: ["CommonSecurityLog"],
    queries: [
      {
        title: "Full field set for one or more source IPs",
        lang: "kql",
        code: `CommonSecurityLog
| where TimeGenerated > ago(1d)
| where SourceIP has_any("87.236.176.108", "87.236.176.189", "195.96.139.97")
| project TimeGenerated,Computer,DeviceName,DeviceProduct,DeviceVersion,SourceIP,
    SourcePort,ApplicationProtocol,Activity,ReceivedBytes,SentBytes,Reason,DeviceAction,
    DestinationIP,DestinationPort,DeviceVendor,DeviceEventClassID,LogSeverity,AdditionalExtensions,
    ProcessName,DestinationHostName,Message,RequestURL`
      },
      {
        title: "Reordered core columns for quick scanning",
        lang: "kql",
        code: `CommonSecurityLog
| where SourceIP has_any ()
| project-reorder TimeGenerated, DeviceVendor, Activity, Reason, DeviceAction, SourceIP, DestinationIP, SourcePort, DestinationPort`
      },
      {
        title: "Summary: destinations and actions per source IP (90d)",
        lang: "kql",
        code: `CommonSecurityLog
| where TimeGenerated > ago(90d)
| where SourceIP has_any ("")
| project-reorder TimeGenerated, DeviceVendor, Activity, Reason, DeviceAction, SourceIP, DestinationIP, SourcePort, DestinationPort
| summarize make_set(DestinationIP), make_set(DeviceAction) by Reason, SourceIP`
      }
    ]
  },
  {
    id: "custom-syslog-parse",
    category: "endpoint",
    title: "Parse FortiGate-style syslog fields",
    tables: ["Syslog"],
    queries: [
      {
        title: "Extract action/device/IP/port/message fields from raw syslog text",
        lang: "kql",
        code: `Syslog
| extend
    action = extract('action=\\"([^\\"]+)\\"', 1, SyslogMessage),
    devname = extract('devname=\\"([^\\"]+)\\"', 1, SyslogMessage),
    devid = extract('devid=\\"([^\\"]+)\\"', 1, SyslogMessage),
    log_type = extract('type=\\"([^\\"]+)\\"', 1, SyslogMessage),
    subtype = extract('subtype=\\"([^\\"]+)\\"', 1, SyslogMessage),
    level = extract('level=\\"([^\\"]+)\\"', 1, SyslogMessage),
dstcountry = extract('dstcountry=\\"([^\\"]+)\\"', 1, SyslogMessage),
policyname = extract('policyname=\\"([^\\"]+)\\"', 1, SyslogMessage),
dstip = extract(@"dstip=([0-9]{1,3}(?:\\.[0-9]{1,3}){3})", 1, SyslogMessage),
    dstport = extract(@"dstport=(\\d+)", 1, SyslogMessage),
    srcip = extract(@"srcip=([0-9]{1,3}(?:\\.[0-9]{1,3}){3})", 1, SyslogMessage),
    srcport = extract(@"srcport=(\\d+)", 1, SyslogMessage),
    date_field = extract("date=(\\\\d{4}-\\\\d{2}-\\\\d{2})", 1, SyslogMessage),
    msg = extract('msg="(.*?)"', 1, SyslogMessage)
|project-reorder TimeGenerated, action, devname, devid, dstcountry, dstcountry, policyname, dstip, srcip, dstip, srcport, dstport, msg`
      }
    ]
  },
  {
    id: "custom-syslog-volume",
    category: "siemhealth",
    title: "Syslog volume / ingestion check by host",
    tables: ["Syslog", "Heartbeat"],
    queries: [
      {
        title: "Hourly syslog event count per computer and collector",
        lang: "kql",
        code: `Syslog
| where TimeGenerated > ago(15d)
| where Computer contains ""
| summarize count() by bin(TimeGenerated, 1h), Computer, CollectorHostName`
      },
      {
        title: "Quick heartbeat filter by computer name",
        lang: "kql",
        code: `Heartbeat
| where Computer contains ""`
      }
    ]
  },
  {
    id: "custom-windows-logon-activity",
    category: "identity",
    title: "Windows logon activity",
    tables: ["SecurityEvent"],
    queries: [
      {
        title: "Reordered core logon columns for quick scanning",
        lang: "kql",
        code: `SecurityEvent
| project-reorder TimeGenerated, TargetAccount, Computer, WorkstationName, Account, Activity, Status, SubStatus, IpAddress, LogonTypeName, Process, ProcessId, ProcessName`
      },
      {
        title: "Filtered to specific target accounts",
        lang: "kql",
        code: `SecurityEvent
| where TargetAccount has_any ("", "", "", "", "")
| project-reorder TimeGenerated, TargetAccount, Computer, WorkstationName, Account, Activity, Status, SubStatus, IpAddress, LogonTypeName, Process, ProcessId, ProcessName`
      }
    ]
  }
];
