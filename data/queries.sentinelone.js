// SentinelOne Singularity queries.
// Language: Deep Visibility / PowerQuery (S1QL). Field names assume a fairly recent Deep Visibility
// schema (event.type, src.process.*, tgt.process.*, event.network.*) - adjust to your console's
// exact field catalog (Visibility > Query reference) since S1 revises fields between releases.
module.exports = [
  // ---- ENDPOINT ----
  {
    id: "s1-ep-ioc-ip",
    category: "endpoint",
    title: "Network session matched an IoC (IP address)",
    mitre: ["T1071"],
    tables: ["Deep Visibility: Network events"],
    queries: [
      {
        title: "Outbound connections to a known-bad IP",
        lang: "s1ql",
        code: `event.type = "IP Connect"
AND dst.ip.address = "<IOC_IP>"
| columns event.time, endpoint.name, src.process.name, src.process.cmdline, dst.ip.address, dst.port.number`
      }
    ]
  },
  {
    id: "s1-ep-susp-powershell",
    category: "endpoint",
    title: "Suspicious PowerShell command line",
    mitre: ["T1059.001", "T1027"],
    tables: ["Deep Visibility: Process events"],
    queries: [
      {
        title: "Encoded / hidden-window PowerShell",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND src.process.name = "powershell.exe"
AND (src.process.cmdline contains "-enc" OR src.process.cmdline contains "-EncodedCommand" OR src.process.cmdline contains "-w hidden" OR src.process.cmdline contains "IEX")
| columns event.time, endpoint.name, src.process.user, src.process.cmdline, src.process.parent.name`
      }
    ]
  },
  {
    id: "s1-ep-lsass",
    category: "endpoint",
    title: "Credential dumping from LSASS",
    mitre: ["T1003.001"],
    tables: ["Deep Visibility: Process access events"],
    queries: [
      {
        title: "Process opened a handle to lsass.exe",
        lang: "s1ql",
        code: `event.type = "Process Access"
AND tgt.process.name = "lsass.exe"
| columns event.time, endpoint.name, src.process.name, src.process.cmdline, src.process.user`
      }
    ]
  },
  {
    id: "s1-ep-ransomware",
    category: "endpoint",
    title: "Ransomware behaviour: shadow copy deletion or mass file changes",
    mitre: ["T1490", "T1486"],
    tables: ["Deep Visibility: Process + file events"],
    queries: [
      {
        title: "vssadmin / wmic shadow copy deletion",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND (src.process.name = "vssadmin.exe" AND src.process.cmdline contains "delete")
   OR (src.process.name = "wmic.exe" AND src.process.cmdline contains "shadowcopy delete")
| columns event.time, endpoint.name, src.process.user, src.process.cmdline`
      },
      {
        title: "High-volume file modification/rename in a short window",
        lang: "s1ql",
        code: `event.type in ("File Modification", "File Rename")
| group event.time, endpoint.name
| columns endpoint.name, count(event.type) as FileEventCount
| filter FileEventCount > 100`
      }
    ]
  },
  {
    id: "s1-ep-persistence",
    category: "endpoint",
    title: "Persistence: scheduled task or Run key",
    mitre: ["T1053.005", "T1547.001"],
    tables: ["Deep Visibility: Process + registry events"],
    queries: [
      {
        title: "schtasks /create",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND src.process.name = "schtasks.exe"
AND src.process.cmdline contains "/create"
| columns event.time, endpoint.name, src.process.user, src.process.cmdline`
      },
      {
        title: "Registry Run key write",
        lang: "s1ql",
        code: `event.type = "Registry Value Modified"
AND registry.keypath contains "\\\\Run"
| columns event.time, endpoint.name, src.process.name, registry.keypath, registry.value`
      }
    ]
  },
  {
    id: "s1-ep-lolbin",
    category: "endpoint",
    title: "Living-off-the-land binary used to download or run code",
    mitre: ["T1105", "T1218"],
    tables: ["Deep Visibility: Process events"],
    queries: [
      {
        title: "certutil / mshta / regsvr32 download patterns",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND src.process.name in ("certutil.exe", "mshta.exe", "regsvr32.exe", "bitsadmin.exe")
AND src.process.cmdline contains "http"
| columns event.time, endpoint.name, src.process.user, src.process.cmdline`
      }
    ]
  },
  {
    id: "s1-ep-av-detection",
    category: "endpoint",
    title: "Antivirus detection: did the malware run?",
    mitre: ["T1204"],
    tables: ["Threats (Incident view)"],
    queries: [
      {
        title: "Threats detected in the last 7 days",
        lang: "s1ql",
        code: `-- Use the Threats view / Threats API rather than Deep Visibility for verdicts:
-- GET /web/api/v2.1/threats?createdAt__gte=<ISO_DATE>&endpointId=<ENDPOINT_ID>
-- Then pivot the involved file hash into Deep Visibility below.
event.type = "File Creation"
AND tgt.file.sha256 = "<FILE_SHA256>"
| columns event.time, endpoint.name, tgt.file.path, src.process.name`
      }
    ]
  },
  {
    id: "s1-ep-tampering",
    category: "endpoint",
    title: "Defender/agent tampering or antivirus disabled",
    mitre: ["T1562.001"],
    tables: ["Deep Visibility: Process events", "Agent events"],
    queries: [
      {
        title: "Attempt to stop or uninstall the S1 agent / Defender",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND (src.process.cmdline contains "sentinelctl" OR src.process.cmdline contains "Set-MpPreference -DisableRealtimeMonitoring" OR src.process.cmdline contains "sc.exe stop WinDefend")
| columns event.time, endpoint.name, src.process.user, src.process.cmdline`
      }
    ]
  },
  {
    id: "s1-ep-lateral",
    category: "endpoint",
    title: "Lateral movement: PsExec, WMI or remote services",
    mitre: ["T1021.002", "T1047"],
    tables: ["Deep Visibility: Process events"],
    queries: [
      {
        title: "PSEXESVC service / WMI-spawned shell",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND (tgt.process.name = "PSEXESVC.exe" OR (src.process.name = "WmiPrvSE.exe" AND tgt.process.name in ("cmd.exe","powershell.exe")))
| columns event.time, endpoint.name, src.process.name, tgt.process.name, tgt.process.cmdline`
      }
    ]
  },
  {
    id: "s1-ep-discovery",
    category: "endpoint",
    title: "Discovery commands: user, group and domain reconnaissance",
    mitre: ["T1087.002", "T1482"],
    tables: ["Deep Visibility: Process events"],
    queries: [
      {
        title: "whoami / net user / nltest",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND src.process.name in ("whoami.exe", "net.exe", "net1.exe", "nltest.exe")
| columns event.time, endpoint.name, src.process.user, src.process.cmdline`
      }
    ]
  },
  {
    id: "s1-ep-taskkill",
    category: "endpoint",
    title: "Stopping multiple processes using taskkill",
    mitre: ["T1489", "T1562.001"],
    tables: ["Deep Visibility: Process events"],
    queries: [
      {
        title: "Repeated taskkill invocations on one endpoint",
        lang: "s1ql",
        code: `event.type = "Process Creation"
AND src.process.name = "taskkill.exe"
| group event.time, endpoint.name
| columns endpoint.name, count(event.type) as KillCount
| filter KillCount >= 5`
      }
    ]
  },
  {
    id: "s1-ep-beaconing",
    category: "endpoint",
    title: "Beaconing detection (regular-interval outbound connections)",
    mitre: ["T1071", "T1105"],
    tables: ["Deep Visibility: Network events"],
    queries: [
      {
        title: "Same destination IP contacted repeatedly from one endpoint",
        lang: "s1ql",
        code: `event.type = "IP Connect"
AND dst.ip.address = "<SUSPECT_IP>"
| columns event.time, endpoint.name, src.process.name, dst.ip.address, dst.port.number`
      }
    ]
  },
  {
    id: "s1-ep-dll-sideload",
    category: "endpoint",
    title: "DLL sideloading / unsigned DLL loaded by a signed process",
    mitre: ["T1574.002"],
    tables: ["Deep Visibility: Module load events"],
    queries: [
      {
        title: "Unsigned module loaded from a non-standard path",
        lang: "s1ql",
        code: `event.type = "Module Load"
AND module.is_signed = false
AND NOT module.path contains "\\\\Windows\\\\"
| columns event.time, endpoint.name, src.process.name, module.path`
      }
    ]
  }
];
