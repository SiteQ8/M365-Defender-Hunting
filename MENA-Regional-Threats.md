# Threats to the region

Eleven queries on groups, malware and lures that are aimed at the Arabian Gulf and its neighbours, and three lists of recipients to add to a mail query. They need Defender for Endpoint Plan 2, and those on mail Defender for Office 365 Plan 2.

The addresses and domains of the groups have their source and its date beside them. They are old and change hands, so a match is a reason to look and not yet a finding.

## MuddyWater

Hidden or encoded PowerShell, scripts with ordinary names under AppData, the names of the group’s tools, or a connection to an address from the CISA advisory on the group.

Reads `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`. ATT&CK T1059.001, T1036.005, T1547.001.

**Keep in mind.** The addresses, and the folder `OutlookMicrosift` with its spelling mistake, come from the advisory [AA22-055A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa22-055a) of 24 February 2022. The names of the tools are those of [MITRE ATT&CK](https://attack.mitre.org/groups/G0069/).

```kql
// MuddyWater
let KnownAddresses = dynamic([     // CISA AA22-055A, 24 February 2022
    "5.199.133.149", "45.142.213.17", "45.142.212.61", "45.153.231.104", "46.166.129.159",
    "80.85.158.49", "87.236.212.22", "88.119.170.124", "88.119.171.213", "89.163.252.232",
    "95.181.161.49", "95.181.161.50", "164.132.237.65", "185.25.51.108", "185.45.192.228",
    "185.117.75.34", "185.118.164.21", "185.141.27.143", "185.141.27.248", "185.183.96.7",
    "185.183.96.44", "192.210.191.188", "192.210.226.128"
]);
union DeviceProcessEvents, DeviceFileEvents, DeviceRegistryEvents, DeviceNetworkEvents
| where Timestamp > ago(24h)
| extend Found = case(
    ActionType == "ProcessCreated" and FileName in~ ("powershell.exe", "pwsh.exe")
        and ProcessCommandLine matches regex @"(?i)\s[-/]e(c|n|nc|ncodedcommand)?\s", "EncodedPowerShell",
    ActionType == "ProcessCreated" and FileName in~ ("powershell.exe", "pwsh.exe")
        and ProcessCommandLine matches regex @"(?i)\s[-/]w(indowstyle)?\s+hidden", "HiddenPowerShell",
    ActionType == "ProcessCreated"
        and ProcessCommandLine has_any ("POWERSTATS", "SHARPSTATS", "PowGoop"), "NameOfATool",
    ActionType == "FileCreated" and FolderPath has @"\AppData\"
        and FileName in~ ("temp.ps1", "update.vbs", "system.bat", "adobe.exe", "word.exe"), "OrdinaryName",
    FolderPath has "OutlookMicrosift" or RegistryValueName has "OutlookMicrosift", "SmallSieve",
    RemoteIP in (KnownAddresses), "KnownAddress",
    "")
| where isnotempty(Found)
| project
    Timestamp,
    DeviceName,
    Found,
    ActionType,
    Account = coalesce(AccountName, InitiatingProcessAccountName),
    FileName,
    FolderPath,
    ProcessCommandLine,
    RemoteIP,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

## APT33

The names of the group’s tools, DNS used as a tunnel, `certutil` that decodes a file, a run key, an Office program that starts a shell, or a connection to a domain from the report of 2017 on the group.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1071.004, T1140, T1547.001.

**Keep in mind.** The names and the domains come from the [FireEye report of 20 September 2017](https://cloud.google.com/blog/topics/threat-intelligence/apt33-insights-into-iranian-cyber-espionage) on the group.

```kql
// APT33
let KnownDomains = dynamic([     // FireEye, 20 September 2017
    "managehelpdesk.com", "microsoftupdated.com", "microsoftupdated.net", "osupd.com",
    "chromup.com", "securityupdated.com", "googlmail.net", "mywinnetwork.ddns.net",
    "syn.broadcaster.rocks"
]);
union
    (DeviceProcessEvents
    | where Timestamp > ago(24h)
    | extend Found = case(
        ProcessCommandLine has_any ("TURNEDUP", "DROPSHOT", "SHAPESHIFT"), "NameOfATool",
        FileName =~ "nslookup.exe" and ProcessCommandLine matches regex @"(?i)-(q|type|querytype)=txt", "DnsTunnel",
        FileName =~ "certutil.exe" and ProcessCommandLine matches regex @"(?i)[-/]decode", "CertutilDecodes",
        FileName =~ "reg.exe" and ProcessCommandLine has "add" and ProcessCommandLine has @"CurrentVersion\Run", "RunKey",
        InitiatingProcessFileName in~ ("winword.exe", "excel.exe", "outlook.exe")
            and FileName in~ ("powershell.exe", "cmd.exe", "rundll32.exe", "wscript.exe", "mshta.exe"), "OfficeStartsAShell",
        "")
    | where isnotempty(Found)),
    (DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where RemoteUrl has_any (KnownDomains)
    | extend Found = "KnownDomain")
| project
    Timestamp,
    DeviceName,
    Found,
    Account = coalesce(AccountName, InitiatingProcessAccountName),
    FileName,
    ProcessCommandLine,
    RemoteUrl,
    RemoteIP,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

## Mail to government bodies

Mail from outside to government addresses in eight countries with a subject such as account verification or budget approval, or a risky attachment.

Reads `EmailEvents`, `EmailAttachmentInfo`. ATT&CK T1566.001.

**Keep in mind.** A tenant sees only its own mail. This one is for a government body, or for whoever runs the mail of several.

```kql
// Mail to government bodies
let Government = @"(?i)\.gov\.(kw|sa|ae|qa|om|bh|jo|eg)$";
EmailEvents
| where Timestamp > ago(24h)
| where EmailDirection == "Inbound"
| where RecipientEmailAddress matches regex Government
| where not (SenderFromDomain matches regex Government)
| join kind=leftouter (
    EmailAttachmentInfo
    | where Timestamp > ago(24h)
    | where tolower(extract(@"\.([A-Za-z0-9]+)$", 1, FileName)) in ("exe", "js", "vbs", "lnk", "iso", "zip", "rar", "docm", "xlsm")
    | summarize RiskyFiles = make_set(FileName, 10) by NetworkMessageId, RecipientEmailAddress
) on NetworkMessageId, RecipientEmailAddress
| where Subject has_any (
    "Security Update",
    "Account Verification",
    "Document Sharing",
    "Meeting Request",
    "Budget Approval",
    "Security Alert",
    "System Maintenance",
    "Regional Conference"
) or array_length(RiskyFiles) > 0
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderDisplayName,
    Subject,
    RiskyFiles,
    ThreatTypes,
    DeliveryAction
| order by Timestamp desc
```

## Energy and industrial machines

A machine named after SCADA, a PLC or a refinery, or running WinCC, FactoryTalk or Citect, that connects to a public address on an unusual port, looks around the network or copies and packs files.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1082, T1560.

```kql
// Energy and industrial machines
let PlantMachines = materialize(
    DeviceProcessEvents
    | where Timestamp > ago(7d)
    | where DeviceName has_any (
        "SCADA", "HMI", "PLC", "RTU",               // control systems
        "REFINERY", "PIPELINE", "DRILLING",
        "DEMOENERGY-A"                              // an invented name, put the pattern of your own here
    ) or ProcessCommandLine has_any (
        "Wonderware", "FactoryTalk", "WinCC", "Citect", "iFIX", "Historian"
    )
    | distinct DeviceId
);
union
    (DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where DeviceId in (PlantMachines)
    | where ActionType != "InboundConnectionAccepted"
    | where RemoteIPType == "Public" and RemotePort !in (80, 443, 53)
    | extend Found = "UnusualPort"),
    (DeviceProcessEvents
    | where Timestamp > ago(24h)
    | where DeviceId in (PlantMachines)
    | extend Found = case(
        FileName in~ ("net.exe", "whoami.exe", "systeminfo.exe", "tasklist.exe", "netstat.exe", "nslookup.exe", "tracert.exe"), "LooksAround",
        FileName in~ ("xcopy.exe", "robocopy.exe", "7z.exe", "winrar.exe", "rar.exe"), "CopiesOrPacks",
        "")
    | where isnotempty(Found))
| project
    Timestamp,
    DeviceName,
    Found,
    Account = coalesce(AccountName, InitiatingProcessAccountName),
    FileName,
    ProcessCommandLine,
    RemoteIP,
    RemotePort,
    InitiatingProcessFileName
| order by Timestamp desc
```

## Mail to banks

Mail to a bank from an address outside such as swift@ or treasury@, about a transfer, a KYC update or a circular, with the number of its links on much abused endings.

Reads `EmailEvents`, `EmailUrlInfo`. ATT&CK T1566.002, T1684.001.

**Keep in mind.** A tenant sees only its own mail, so put the domains of your own bank in place of the invented one.

```kql
// Mail to banks
let BankDomains = @"(?i)@(demobank-a\.example|demobank-b\.example)$";      // your own domains
let AbusedEndings = @"(?i)\.(top|xyz|icu|sbs|cfd|vip|cc|xin|rest|help|cyou)$";
EmailEvents
| where Timestamp > ago(24h)
| where EmailDirection == "Inbound"
| where RecipientEmailAddress matches regex BankDomains
| where SenderFromAddress matches regex @"(?i)^(no-?reply|donotreply|security|admin|support|swift|correspondent|treasury)@"
| where Subject has_any (
    "SWIFT Message", "Wire Transfer",
    "Account Security", "KYC Update",
    "Compliance Alert", "AML Notice",
    "Correspondent Banking", "Settlement",
    "Regulatory Update", "CBK Circular"
)
| where not (SenderFromDomain matches regex @"(?i)(^|\.)(swift\.com|cbk\.gov\.kw|mastercard\.com|visa\.com)$")
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where UrlDomain matches regex AbusedEndings
    | summarize AbusedLinks = dcount(Url) by NetworkMessageId
) on NetworkMessageId
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderDisplayName,
    Subject,
    AbusedLinks = coalesce(AbusedLinks, 0),
    ThreatTypes,
    DeliveryAction
| order by AbusedLinks desc, Timestamp desc
```

## Agent Tesla

Programs with throwaway names that run from Temp or AppData, files such as passwords.txt under Roaming, and a run key that starts one of them, with the number of connections that programs in those folders made to mail and FTP ports.

Reads `DeviceProcessEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceNetworkEvents`. ATT&CK T1056.001, T1048.003, T1547.001.

**Keep in mind.** This malware sends what it stole by mail, by FTP or over the web ([MITRE ATT&CK S0331](https://attack.mitre.org/software/S0331/)). A program in AppData that talks to port 587 and is not a mail program is the strongest of these signs.

```kql
// Agent Tesla
let SendsOut = DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where RemoteIPType == "Public" and RemotePort in (21, 25, 465, 587)      // FTP and mail
    | where InitiatingProcessFolderPath has_any (@"\Temp\", @"\AppData\")
    | summarize MailOrFtpConnections = count(), SentBy = make_set(InitiatingProcessFileName, 10) by DeviceId;
union DeviceProcessEvents, DeviceFileEvents, DeviceRegistryEvents
| where Timestamp > ago(24h)
| extend Found = case(
    ActionType == "ProcessCreated" and FolderPath has_any (@"\Temp\", @"\AppData\")
        and FileName in~ ("agent.exe", "stub.exe", "client.exe", "server.exe", "temp.exe", "install.exe"), "ThrowawayName",
    ActionType == "FileCreated" and FolderPath has @"\AppData\Roaming\"
        and FileName in~ ("kl.txt", "passwords.txt", "cookies.txt", "history.txt", "screenshots.jpg"), "StolenData",
    ActionType == "RegistryValueSet" and RegistryKey has @"CurrentVersion\Run"
        and RegistryValueData has_any (@"\Temp\", @"\AppData\")
        and RegistryValueData has_any ("tesla", "agent.exe", "stub.exe", "client.exe", "server.exe"), "RunKey",
    "")
| where isnotempty(Found)
| join kind=leftouter SendsOut on DeviceId
| project
    Timestamp,
    DeviceName,
    Found,
    MailOrFtpConnections = coalesce(MailOrFtpConnections, 0),
    SentBy,
    FileName,
    FolderPath,
    ProcessCommandLine,
    RegistryKey,
    RegistryValueData,
    InitiatingProcessFileName
| order by MailOrFtpConnections desc, Timestamp desc
```

## Lokibot

A command that closes the browser, or reads its profile, the Wi-Fi keys, the stored Windows passwords or a wallet, with the number of files such as cookies.txt on the same machine.

Reads `DeviceProcessEvents`, `DeviceFileEvents`. ATT&CK T1555, T1555.003.

**Keep in mind.** What it takes is in the advisory [AA20-266A](https://us-cert.cisa.gov/ncas/alerts/aa20-266a) of 22 September 2020. The malware reads most of it from inside its own process and leaves no command line, so this query sees the kits that call other programs for it.

```kql
// Lokibot
DeviceProcessEvents
| where Timestamp > ago(24h)
| extend Found = case(
    FileName =~ "taskkill.exe" and ProcessCommandLine has_any ("chrome.exe", "msedge.exe", "firefox.exe", "opera.exe"), "ClosesTheBrowser",
    FileName =~ "netsh.exe" and ProcessCommandLine has "wlan" and ProcessCommandLine has_any ("profile", "profiles"), "WiFiKeys",
    FileName =~ "cmdkey.exe" and ProcessCommandLine has "list", "StoredPasswords",
    FileName in~ ("sqlite3.exe", "sqlite.exe"), "ReadsADatabase",
    ProcessCommandLine has_any (
        @"Google\Chrome\User Data",
        @"Microsoft\Edge\User Data",
        @"Mozilla\Firefox\Profiles",
        @"Microsoft\Protect\"            // the keys that Windows protects passwords with
    ) and FileName in~ ("cmd.exe", "powershell.exe", "xcopy.exe", "robocopy.exe", "rundll32.exe"), "BrowserProfile",
    ProcessCommandLine has "wallet.dat", "Wallet",
    "")
| where isnotempty(Found)
| join kind=leftouter (
    DeviceFileEvents
    | where Timestamp > ago(24h)
    | where ActionType == "FileCreated"
    | where FileName in~ (
        "passwords.txt", "cookies.txt", "autofill.txt",
        "history.txt", "bookmarks.txt", "wallets.txt"
    )
    | summarize StolenFiles = count() by DeviceId
) on DeviceId
| project
    Timestamp,
    DeviceName,
    AccountName,
    Found,
    StolenFiles = coalesce(StolenFiles, 0),
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by StolenFiles desc, Timestamp desc
```

## Telecom machines

A sign-in over the network to a telecom machine or account, where more than five commands name SS7, Diameter, subscribers or billing.

Reads `DeviceLogonEvents`, `DeviceProcessEvents`. ATT&CK T1021.

```kql
// Telecom machines
DeviceLogonEvents
| where Timestamp > ago(24h)
| where ActionType == "LogonSuccess"
| where LogonType in ("Network", "RemoteInteractive")
| where DeviceName has_any (
    "TELECOM", "HLR", "HSS", "MME", "BILLING",
    "DEMOTEL-A"                                    // an invented name, put the pattern of your own here
) or AccountName has_any ("telecom", "radius", "diameter", "hss", "mme", "sgw", "pgw")
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp > ago(24h)
    | where ProcessCommandLine has_any (
        "ss7", "sigtran", "diameter", "gtp",       // the protocols between networks
        "subscriber", "imsi", "imei",              // subscribers
        "hlr", "hss", "auc",                       // the databases that hold them
        "charging", "billing", "cdr"               // billing
    )
    | summarize TelecomCommands = count() by DeviceId
    | where TelecomCommands > 5
) on DeviceId
| project
    Timestamp,
    DeviceName,
    AccountName,
    LogonType,
    RemoteIP,
    RemoteDeviceName,
    TelecomCommands
| order by Timestamp desc
```

## Lures from the news

Mail from outside with a subject about a country, a summit or oil prices, or a sender who claims to be an embassy or a news agency, with the number of short or file sharing links. Those with the most links come first.

Reads `EmailEvents`, `EmailUrlInfo`. ATT&CK T1566.002.

**Keep in mind.** Leave your own country out of the list. Its name is in half of your mail.

```kql
// Lures from the news
EmailEvents
| where Timestamp > ago(24h)
| where EmailDirection == "Inbound"
| where Subject has_any (
    "Yemen", "Syria", "Iran", "Israel", "Palestine",
    "Saudi", "Qatar", "Emirates", "Bahrain",
    "Regional Summit", "GCC Meeting", "Arab League",
    "Nuclear Deal", "Oil Prices", "OPEC",
    "Military Exercise", "Defense Cooperation"
) or SenderDisplayName has_any (
    "Ministry of Foreign Affairs",
    "Embassy", "Consulate", "Ambassador",
    "Regional Office", "Press Office",
    "News Agency", "Media Center"
)
| where SenderFromDomain !in~ ("reuters.com", "ap.org", "bbc.com", "cnn.com", "aljazeera.com")
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where UrlDomain in~ (
        "bit.ly", "tinyurl.com", "t.co",                                  // shorteners
        "dropbox.com", "www.dropbox.com", "drive.google.com", "mega.nz"   // file sharing
    ) or UrlDomain matches regex @"(?i)\.(top|xyz|icu|sbs|cfd|vip|cc|xin|rest|help|cyou)$"
    | summarize Links = dcount(Url), LinkDomains = make_set(UrlDomain, 10) by NetworkMessageId
) on NetworkMessageId
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderDisplayName,
    Subject,
    Links = coalesce(Links, 0),
    LinkDomains,
    DeliveryAction
| order by Links desc, Timestamp desc
```

## Your own list of addresses

Any connection to an address on a list that you keep at the top of the query.

Reads `DeviceNetworkEvents`.

```kql
// Your own list of addresses
let MyList = dynamic([
    "192.0.2.0/24",         // three ranges that are kept for examples and belong to nobody
    "198.51.100.0/24",      // put your own list here
    "203.0.113.0/24"
]);
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where ipv4_is_in_any_range(RemoteIP, MyList)
| project Timestamp, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## A list kept in MISP

The same, with the list read from a text file that you export from a MISP server.

Reads `DeviceNetworkEvents`.

**Keep in mind.** The address in the query is an example. Put your export, one address on each line, where Microsoft can read it over HTTPS without signing in, because `externaldata` sends no key to your server.

```kql
// A list kept in MISP
let MispAddresses = externaldata(Indicator: string)
    [@"https://misp.example/exports/addresses.txt"]
    with (format = "txt");
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where RemoteIP in (MispAddresses)
| project Timestamp, DeviceName, ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessCommandLine
| order by Timestamp desc
```

## Lists of recipients

Lines to add to a query on `EmailEvents` when you run the mail of several organisations and want to see one country at a time. The `.example` names are invented: put your own in their place.

Kuwait

```kusto
| where RecipientEmailAddress matches regex @"(?i)(\.gov\.kw|@kuna\.net\.kw|\.edu\.kw|@demobank-a\.example|@demoenergy-a\.example)$"
```

United Arab Emirates

```kusto
| where RecipientEmailAddress matches regex @"(?i)(\.gov\.ae|\.ac\.ae|@bank-uae\.example)$"
```

Saudi Arabia

```kusto
| where RecipientEmailAddress matches regex @"(?i)(\.gov\.sa|\.edu\.sa|@bank-ksa\.example)$"
```
