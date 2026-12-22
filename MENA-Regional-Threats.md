# Threats to the region

Eleven queries on groups, malware and lures that are aimed at the Arabian Gulf and its neighbours, and three lists of recipients to add to a mail query.

The addresses in this file have no date and no source. Check them against a current list before you act on a match.

## MuddyWater

Hidden or encoded PowerShell, scripts with ordinary names under AppData, the names of the group’s tools, and four address ranges.

Reads `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`. ATT&CK T1566.001, T1059.001.

**Worth changing.** A range such as `185.161.208.0/24` never equals an address, so that part is silent. Write `ipv4_is_in_any_range(RemoteIP, dynamic([…]))`.

```kql
// MuddyWater
union DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents
| where Timestamp > ago(24h)
| where (
    // PowerShell execution patterns
    (ProcessCommandLine has_any (
        "-w hidden -noni -nop -c",
        "System.Net.WebClient",
        "DownloadString",
        "IEX(",
        "Invoke-Expression",
        "FromBase64String",
        "-enc",
        "POWERSTATS",
        "SHARPSTATS"
    ))
    or
    // File creation patterns
    (FileName has_any (
        "temp.ps1",
        "update.vbs",
        "system.bat",
        "adobe.exe",
        "word.exe" // Masquerading filenames
    ) and FolderPath has "\\AppData\\")
    or
    // Network communication to known infrastructure
    (RemoteIP in (
        "185.161.208.0/24",    // reported for MuddyWater, check the date
        "185.161.209.0/24",
        "5.34.180.0/24",
        "185.161.211.0/24"
    ))
)
| where not (ProcessCommandLine has_any (
    "Microsoft Office",
    "Adobe Reader",
    "Windows Update"
))
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    FileName,
    RemoteIP,
    ActionType
| order by Timestamp desc
```

## APT33

The names of the group’s tools, DNS used as a tunnel, `certutil` that decodes a file, a run key, or an Office program that starts a shell.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1071.004, T1140, T1547.001.

**Worth changing.** `RemoteIP` holds an address and never a name. Search `.ir`, `wordpress.com` and `blogspot.com` in `RemoteUrl`.

```kql
// APT33
DeviceProcessEvents
| where Timestamp > ago(24h)
| where ProcessCommandLine has_any (
    "TURNEDUP",         // Known APT33 backdoor
    "DROPSHOT",         // APT33 dropper
    "SHAPESHIFT",       // APT33 wiper
    "nslookup -q=TXT",  // DNS tunneling technique
    "certutil -decode", // Certificate utility abuse
    "schtasks /create /tn \"Adobe\"", // Persistence mechanism
    "reg add HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"
) or InitiatingProcessCommandLine has_any (
    "winword.exe",
    "excel.exe",
    "outlook.exe"
) and ProcessCommandLine has_any (
    "powershell.exe",
    "cmd.exe /c",
    "rundll32.exe"
)
| join kind=leftouter (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where RemotePort in (80, 443, 53)
    | where RemoteIP has_any (
        ".ir",              // Iranian TLD
        "185.15.247.140",   // reported for APT33, check the date
        "wordpress.com",    // Compromised WordPress sites
        "blogspot.com"      // Compromised blog platforms
    )
    | summarize NetworkActivity = count() by DeviceName
) on DeviceName
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessCommandLine,
    NetworkActivity
| order by Timestamp desc
```

## Mail to government bodies

Mail to government addresses in eight countries with a subject such as account verification or budget approval, or a risky attachment.

Reads `EmailEvents`. ATT&CK T1566.001.

**Change first.** The names of attachments are in `EmailAttachmentInfo`. Join it on `NetworkMessageId`, or take `AttachmentName` out of both places. `!has_any` does not exist: write `not (SenderFromAddress has_any (…))`.

```kql
// Mail to government bodies
EmailEvents
| where Timestamp > ago(24h)
| where RecipientEmailAddress has_any (
    ".gov.kw",          // Kuwait government
    ".gov.sa",          // Saudi Arabia government
    ".gov.ae",          // UAE government
    ".gov.qa",          // Qatar government
    ".gov.om",          // Oman government
    ".gov.bh",          // Bahrain government
    ".gov.jo",          // Jordan government
    ".gov.eg",          // Egypt government
    "@moi.",            // Ministry of Interior variants
    "@mof.",            // Ministry of Finance variants
    "@mod.",            // Ministry of Defense variants
    "@parliament.",     // Parliamentary institutions
    "@cbk.gov.kw",      // Central Bank of Kuwait
    "@sama.gov.sa"      // Saudi Arabian Monetary Authority
) and (
    Subject has_any (
        "Urgent: Security Update",
        "Account Verification Required",
        "Document Sharing",
        "Meeting Request",
        "Budget Approval",
        "Security Alert",
        "System Maintenance",
        "Regional Conference"
    ) or AttachmentName has_any (
        ".scr", ".pif", ".exe",
        ".docm", ".xlsm", ".pptm",
        "Invoice.pdf", "Document.pdf"
    )
)
| where SenderFromAddress !has_any (
    ".gov.kw", ".gov.sa", ".gov.ae",
    "@microsoft.com", "@office.com"
)
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    Subject,
    AttachmentName,
    ThreatTypes,
    DeliveryAction
| order by Timestamp desc
```

## Energy and industrial machines

A machine named after SCADA, a PLC or a refinery, or running WinCC, FactoryTalk or Citect, that connects to a public address on an unusual port, looks around the network or copies and packs files.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1020.

```kql
// Energy and industrial machines
union DeviceProcessEvents, DeviceNetworkEvents
| where Timestamp > ago(24h)
| where DeviceName has_any (
    "SCADA", "HMI", "PLC", "RTU",        // Industrial control systems
    "ARAMCO", "ADNOC", "DEMOENERGY-A", "QP", // Major regional energy companies (DEMOENERGY-A is a fictional placeholder)
    "REFINERY", "PIPELINE", "DRILLING"    // Infrastructure keywords
) or ProcessCommandLine has_any (
    "Wonderware",       // SCADA software
    "FactoryTalk",      // Rockwell Automation
    "WinCC",            // Siemens SCADA
    "Citect",           // Schneider Electric
    "GE iFIX",          // GE Digital SCADA
    "Historian",        // Process data historians
    "OPC",              // OLE Process Control
    "Modbus",           // Industrial protocol
    "DNP3"              // Distributed Network Protocol
)
| where (
    // Suspicious network activity
    (RemoteIPType == "Public" and RemotePort !in (80, 443, 53))
    or
    // Suspicious process execution
    (ProcessCommandLine has_any (
        "net user", "net group", "whoami",
        "systeminfo", "tasklist", "netstat",
        "ping", "nslookup", "tracert"
    ))
    or
    // File system access
    (ActionType == "ProcessCreated" and ProcessCommandLine has_any (
        "copy", "xcopy", "robocopy",
        "7z", "winrar", "zip"
    ))
)
| project
    Timestamp,
    DeviceName,
    ActionType,
    ProcessCommandLine,
    RemoteIP,
    RemotePort,
    AccountName
| order by Timestamp desc
```

## Mail to banks

Mail to banks of the region from an address such as swift@ or treasury@, about a transfer, a KYC update or a circular, with the number of its links on free endings.

Reads `EmailEvents`, `EmailUrlInfo`. ATT&CK T1566.001.

**Change first.** The names of attachments are in `EmailAttachmentInfo`. Join it on `NetworkMessageId`, or take `AttachmentName` out of both places.

```kql
// Mail to banks
EmailEvents
| where Timestamp > ago(24h)
| where RecipientEmailAddress has_any (
    "@demobank-a.example", "@cbk.gov.kw", // Kuwait (demobank-a.example is a fictional placeholder)
    "@samba.com", "@alrajhi-bank.com", "@riyadbank.com",  // Saudi Arabia
    "@adcb.com", "@nbad.com", "@fab.ae",                  // UAE
    "@qnb.com", "@cbq.qa",                                // Qatar
    "@bankdhofar.com", "@bankmuscat.com",                 // Oman
    "@bbb.com.bh", "@nbonline.com.bh",                    // Bahrain
    "@nbe.com.eg", "@banquemisr.com"                      // Egypt
) and (
    SenderFromAddress has_any (
        "noreply@", "no-reply@", "donotreply@",
        "security@", "admin@", "support@",
        "swift@", "correspondent@", "treasury@"
    ) and Subject has_any (
        "SWIFT Message", "Wire Transfer",
        "Account Security", "KYC Update",
        "Compliance Alert", "AML Notice",
        "Correspondent Banking", "Settlement",
        "Regulatory Update", "CBK Circular"
    )
) or AttachmentName has_any (
    "swift_message.pdf", "transfer_details.xlsx",
    "kyc_form.docm", "compliance.xlsm",
    "statement.pdf", "invoice.scr"
)
| where not (SenderFromAddress has_any (
    "@swift.com", "@mastercard.com", "@visa.com",
    "@reuters.com", "@bloomberg.com"
))
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where Url has_any (".tk", ".ml", ".ga", ".cf") // Suspicious TLDs
    | summarize SuspiciousUrls = count() by NetworkMessageId
) on NetworkMessageId
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    Subject,
    AttachmentName,
    SuspiciousUrls,
    ThreatTypes
| order by Timestamp desc
```

## Agent Tesla

Programs that run from Temp or AppData, files such as passwords.txt under Roaming, and a run key that names the malware.

Reads `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`. ATT&CK T1056.001, T1041.

**Worth changing.** The ranges and the mail services are compared with an address, so that part is silent. Use `ipv4_is_in_any_range` for the ranges and `RemoteUrl` for the names.

```kql
// Agent Tesla
union DeviceProcessEvents, DeviceFileEvents, DeviceRegistryEvents
| where Timestamp > ago(24h)
| where (
    // Process indicators
    (ProcessCommandLine has_any (
        "AgentTesla", "tesla", "agent.exe",
        "Stub.exe", "Client.exe", "Server.exe",
        "temp.exe", "update.exe", "install.exe"
    ) and FolderPath has_any ("\\Temp\\", "\\AppData\\"))
    or
    // File system indicators
    (FileName has_any (
        "kl.txt", "passwords.txt", "cookies.txt",
        "history.txt", "screenshots.jpg"
    ) and FolderPath has "\\AppData\\Roaming\\")
    or
    // Registry persistence
    (RegistryKey has_any (
        "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
        "SOFTWARE\\Classes\\exefile\\shell\\open\\command"
    ) and RegistryValueData has_any (
        "tesla", "agent", "stub", "client"
    ))
)
| join kind=leftouter (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where RemoteIP has_any (
        // reported for Agent Tesla, check the date
        "185.183.96.0/24",
        "185.244.25.0/24",
        "193.29.187.0/24",
        "mail.ru", "yandex.ru", // Common exfil destinations
        "tutanota.com", "protonmail.com"
    )
    | summarize C2Communications = count() by DeviceName
) on DeviceName
| project
    Timestamp,
    DeviceName,
    ActionType,
    ProcessCommandLine,
    FileName,
    RegistryKey,
    C2Communications
| order by Timestamp desc
```

## Lokibot

A program that closes the browser and reads its profile, the Wi-Fi keys, the stored Windows passwords or a wallet, with the number of files such as cookies.txt on the same machine.

Reads `DeviceProcessEvents`, `DeviceFileEvents`. ATT&CK T1555, T1005.

```kql
// Lokibot
DeviceProcessEvents
| where Timestamp > ago(24h)
| where ProcessCommandLine has_any (
    "sqlite3.exe", "sqlite.exe",     // Database access tools
    "taskkill /im chrome.exe",       // Browser process termination
    "taskkill /im firefox.exe",
    "taskkill /im opera.exe",
    "reg query HKCU\\Software",      // Registry enumeration
    "dir /s *.txt", "dir /s *.db",   // File system enumeration
    "netsh wlan show profiles",      // WiFi password extraction
    "cmdkey /list"                   // Windows credential manager
) or InitiatingProcessCommandLine has_any (
    "rundll32.exe", "regsvr32.exe",
    "mshta.exe", "wscript.exe"
) and ProcessCommandLine has_any (
    "Local\\Google\\Chrome\\User Data",
    "AppData\\Roaming\\Mozilla\\Firefox",
    "AppData\\Roaming\\Opera",
    "Microsoft\\Protect\\", // DPAPI
    "Application Data\\Bitcoin",
    "wallet.dat"
)
| join kind=leftouter (
    DeviceFileEvents
    | where Timestamp > ago(24h)
    | where FileName has_any (
        "passwords.txt", "cookies.txt", "autofill.txt",
        "history.txt", "bookmarks.txt", "wallets.txt"
    )
    | summarize StolenFiles = count() by DeviceName
) on DeviceName
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessCommandLine,
    StolenFiles
| order by Timestamp desc
```

## Telecom machines

A sign-in over the network to a telecom machine or account, where more than five commands name SS7, Diameter, subscribers or billing.

Reads `DeviceLogonEvents`, `DeviceProcessEvents`. ATT&CK T1021.

```kql
// Telecom machines
DeviceLogonEvents
| where Timestamp > ago(24h)
| where DeviceName has_any (
    "TELECOM", "MOBILE", "STC", "ETISALAT",
    "DEMOTEL-B", "DEMOTEL-A", "DU", "DEMOTEL-C", "ORANGE"  // DEMOTEL names are fictional placeholders
) or AccountName has_any (
    "telecom", "network", "radius", "diameter",
    "hss", "mme", "sgw", "pgw"  // 4G/5G core network elements
)
| where LogonType in ("Network", "RemoteInteractive")
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp > ago(24h)
    | where ProcessCommandLine has_any (
        "ss7", "sigtran", "diameter", "gtp",  // Telecom protocols
        "snmp", "netconf", "cli",             // Network management
        "subscriber", "imsi", "imei",         // Subscriber management
        "hlr", "hss", "auc",                  // Telecom databases
        "charging", "billing", "cdr"          // Billing systems
    )
    | summarize TelecomProcesses = count() by DeviceName
) on DeviceName
| where TelecomProcesses > 5
| project
    Timestamp,
    DeviceName,
    AccountName,
    LogonType,
    RemoteIP,
    TelecomProcesses
| order by Timestamp desc
```

## Lures from the news

A subject about a country, a summit or oil prices, or a sender who claims to be an embassy or a news agency, with the number of short or file sharing links.

Reads `EmailEvents`, `EmailUrlInfo`. ATT&CK T1566.002.

**Change first.** `and not SenderFromAddress has_any (…)` needs brackets: `and not (SenderFromAddress has_any (…))`.

```kql
// Lures from the news
EmailEvents
| where Timestamp > ago(24h)
| where Subject has_any (
    "Yemen", "Syria", "Iran", "Israel", "Palestine",
    "Saudi", "Qatar", "Emirates", "Kuwait", "Bahrain",
    "Regional Summit", "GCC Meeting", "Arab League",
    "Nuclear Deal", "Oil Prices", "OPEC",
    "Military Exercise", "Defense Cooperation"
) or SenderDisplayName has_any (
    "Ministry of Foreign Affairs",
    "Embassy", "Consulate", "Ambassador",
    "Regional Office", "Press Office",
    "News Agency", "Media Center"
) and not SenderFromAddress has_any (
    "@reuters.com", "@ap.org", "@bbc.com",
    "@cnn.com", "@aljazeera.com"
)
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where Url has_any (
        ".tk", ".ml", ".ga", ".cf",     // Free domains
        "bit.ly", "tinyurl.com",        // URL shorteners
        "dropbox.com", "drive.google.com" // File sharing
    )
    | summarize SuspiciousUrls = count() by NetworkMessageId
) on NetworkMessageId
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    Subject,
    SuspiciousUrls,
    DeliveryAction
| order by Timestamp desc
```

## Your own list of addresses

Any connection to an address on a list that you keep at the top of the query.

Reads `DeviceNetworkEvents`.

**Worth changing.** For ranges write `ipv4_is_in_any_range(RemoteIP, RegionalIOCs)`.

```kql
// Your own list of addresses
let RegionalIOCs = pack_array(
    "185.183.96.0/24",    // examples, put your own list here
    "185.244.25.0/24",
    "193.29.187.0/24"
);
DeviceNetworkEvents
| where RemoteIP in (RegionalIOCs)
| project Timestamp, DeviceName, RemoteIP, LocalPort, RemotePort
```

## A list kept in MISP

The same, with the list read from a MISP server.

Reads `DeviceNetworkEvents`.

**Worth changing.** The address in the query is an example. Write the address of an export on your own server that Microsoft can reach.

```kql
// A list kept in MISP
externaldata(Indicator:string, Type:string, Source:string)
[@"https://misp.example/attributes/restSearch.json"]
with(format="json")
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
) on $left.Indicator == $right.RemoteIP
```

## Lists of recipients

Lines to add to a query on `EmailEvents`. The `.example` names are invented: put your own in their place.

Kuwait

```kusto
| where RecipientEmailAddress has_any (
    ".gov.kw", "@kuna.net.kw", "@cbk.gov.kw",
    "@demobank-a.example", "@demobank-b.example", "@demobank-c.example",
    "@demoenergy-a.example", "@demoenergy-b.example", "@demoenergy-c.example"
)
```

United Arab Emirates

```kusto
| where RecipientEmailAddress has_any (
    ".gov.ae", ".ac.ae", "@adnoc.ae",
    "@emirates.com", "@etisalat.ae", "@du.ae",
    "@adcb.com", "@nbad.com", "@fab.ae"
)
```

Saudi Arabia

```kusto
| where RecipientEmailAddress has_any (
    ".gov.sa", ".edu.sa", "@aramco.com",
    "@saudia.com", "@stc.com.sa", "@sabic.com",
    "@samba.com", "@alrajhi-bank.com"
)
```
