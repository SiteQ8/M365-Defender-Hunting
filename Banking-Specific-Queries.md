# Banking machines

Eight queries for ATMs, payment terminals, teller machines and SWIFT servers. All of them need Defender for Endpoint Plan 2.

A machine is known here by its name. Put your own naming pattern in place of `ATM`, `POS`, `TELLER` and `SWIFT` before anything else, and your own programs in place of the invented ones such as `AuthorizedPOS.exe`. `has_any` looks for whole words, so `ATM` finds `ATM-014` and not `ATM014`. If your names run together, write `DeviceName startswith "ATM"` instead.

## ATM malware

A program on an ATM that has a name from the FBI warning about jackpotting of February 2026, or whose command line names XFS or the software of an ATM maker.

Reads `DeviceProcessEvents`. ATT&CK T1657.

**Keep in mind.** The names come from [FBI FLASH-20260219-001](https://www.ic3.gov/CSA/2026/260219.pdf) of 19 February 2026. A gang can rename its files in a minute, so a program that talks to XFS and is not on your list is worth more than a name that matches.

```kql
// ATM malware
let JackpotNames = dynamic([     // FBI FLASH-20260219-001, 19 February 2026
    "Newage.exe", "Color.exe", "Levantaito.exe", "NCRApp.exe", "Promo.exe",
    "WinMonitor.exe", "WinMonitorCheck.exe", "Anydesk1.exe", "sdelete.exe"
]);
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("ATM", "NCR", "DIEBOLD", "WINCOR")
| where FileName in~ (JackpotNames)
    or InitiatingProcessFileName in~ (JackpotNames)
    or ProcessCommandLine has_any (
        "Restaurar.bat", "Restauraropteva.bat",   // from the same FBI warning
        "XFS", "MSXFS",                           // eXtensions for Financial Services, the layer that drives the dispenser
        "APTRA",                                  // ATM software of NCR
        "AGILIS",                                 // ATM software of Diebold
        "PROCASH"                                 // ATM software of Diebold Nixdorf
    )
    or (InitiatingProcessFileName in~ ("rundll32.exe", "regsvr32.exe") and InitiatingProcessCommandLine contains "xfs")
| where FileName !in~ ("legitATMService.exe", "authorizedATMUpdate.exe")
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    FolderPath,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    ProcessId,
    MD5
| order by Timestamp desc
```

## ATM network traffic

An ATM that connects to public addresses on ports other than 80, 443 and 53, more than ten times or to more than five of them.

Reads `DeviceNetworkEvents`. ATT&CK T1041.

```kql
// ATM network traffic
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("ATM", "NCR", "DIEBOLD", "WINCOR")
| where ActionType != "InboundConnectionAccepted"
| where RemoteIPType == "Public"       // leaves your own networks out
| where RemotePort !in (80, 443, 53)   // the web and DNS
| summarize
    ConnectionCount = count(),
    UniqueRemoteIPs = dcount(RemoteIP),
    RemoteIPs = make_set(RemoteIP, 20),
    RemotePorts = make_set(RemotePort, 20),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, LocalIP
| where ConnectionCount > 10 or UniqueRemoteIPs > 5
| order by ConnectionCount desc
```

## Card data files

A file created, changed or deleted whose name or folder points to card data: track1, cvv, pan, pinblock, `\POS\`, `\CardData\`.

Reads `DeviceFileEvents`. ATT&CK T1005.

```kql
// Card data files
DeviceFileEvents
| where Timestamp > ago(24h)
| where ActionType in ("FileCreated", "FileModified", "FileDeleted")
| where FileName has_any (
    "track1", "track2", "track3",     // the magnetic stripe
    "cvv", "cvv2", "cvc", "cvc2",     // the card verification code
    "pan", "cardnum",                 // the card number
    "pinblock", "pinverify",          // the PIN
    "iso8583", "atmprot"              // payment messages
) or FolderPath has_any (
    @"\POS\",
    @"\Payment\",
    @"\CardData\",
    @"\Transaction\",
    @"\Terminal\",
    @"\Acquirer\"
)
| where InitiatingProcessFileName !in~ (
    "AuthorizedPOS.exe",
    "BankTerminal.exe",
    "SecurePayment.exe"
)
| project
    Timestamp,
    DeviceName,
    ActionType,
    FileName,
    FolderPath,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

## Payment terminals

A terminal that changes its Wi-Fi or registry, sets up a task, runs encoded PowerShell, downloads or packs files, and has more than twenty connections to public addresses on unusual ports.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1074, T1560.

```kql
// Payment terminals
let EncodedPowerShell = @"(?i)\s[-/]e(c|n|nc|ncodedcommand)?\s";   // -e, -ec, -en, -enc and -EncodedCommand
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("POS", "TERMINAL", "PAYMENT", "ACQUIRER")
| where (FileName =~ "netsh.exe" and ProcessCommandLine has "wlan")
    or (FileName =~ "reg.exe" and ProcessCommandLine has "add")
    or (FileName =~ "schtasks.exe" and ProcessCommandLine has "create")
    or (FileName in~ ("powershell.exe", "pwsh.exe") and ProcessCommandLine matches regex EncodedPowerShell)
    or (FileName =~ "bitsadmin.exe" and ProcessCommandLine has "transfer")
    or FileName in~ ("curl.exe", "wget.exe")
    or FileName in~ ("7z.exe", "7za.exe", "winrar.exe", "rar.exe")
| where not (ProcessCommandLine has_any (
    "AuthorizedUpdate.exe",
    "TerminalMaintenance.exe",
    "BankApprovedScript.ps1"
))
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where ActionType != "InboundConnectionAccepted"
    | where RemoteIPType == "Public"
    | where RemotePort !in (80, 443, 53)
    | summarize NetworkConnections = count() by DeviceId
    | where NetworkConnections > 20
) on DeviceId
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    NetworkConnections
| order by Timestamp desc
```

## Core banking files and registry

A change in the folders or registry keys of T24, Flexcube, Finacle, Avaloq and other core banking software, by a program that is not on your list.

Reads `DeviceFileEvents`, `DeviceRegistryEvents`. ATT&CK T1565.001, T1112.

```kql
// Core banking files and registry
union DeviceFileEvents, DeviceRegistryEvents
| where Timestamp > ago(24h)
| where (
    ActionType in ("FileCreated", "FileModified", "FileDeleted", "FileRenamed")
    and FolderPath has_any (
        @"\CoreBanking\",
        @"\CBS\",
        @"\BankingCore\",
        @"\FinancialSoft\",
        @"\T24\",            // Temenos T24
        @"\Flexcube\",       // Oracle Flexcube
        @"\Finacle\",        // Infosys Finacle
        @"\SAP Banking\",
        @"\Avaloq\",
        @"\Silverlake\"      // Silverlake Axis
    )
    and not (FolderPath startswith @"C:\Windows\")   // Windows keeps a CBS folder of its own there
) or (
    ActionType in ("RegistryValueSet", "RegistryValueDeleted", "RegistryKeyCreated", "RegistryKeyDeleted")
    and RegistryKey has_any (
        @"SOFTWARE\CoreBanking",
        @"SOFTWARE\CBS",
        @"SOFTWARE\T24",
        @"SOFTWARE\Flexcube",
        @"SOFTWARE\Finacle",
        @"SOFTWARE\SAP\Banking"
    )
)
| where InitiatingProcessFileName !in~ (
    "BankingUpdate.exe",
    "CBSPatch.exe",
    "AuthorizedMaintenance.exe",
    "BankApproved.exe"
)
| project
    Timestamp,
    DeviceName,
    ActionType,
    TargetResource = iff(isnotempty(FileName), FileName, RegistryKey),
    Location = iff(isnotempty(FolderPath), FolderPath, RegistryValueName),
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

## SWIFT servers

A command on a SWIFT or Alliance server that names a message type such as MT103 or pacs.008, or runs from the SWIFT folders, with the number of connections the server made to public addresses that day.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1020, T1041.

**Keep in mind.** Since 22 November 2025 a cross-border payment goes out as pacs.008 or pacs.009 and no longer as MT103 or MT202. A server that also shows connections to public addresses needs an explanation first, because a SWIFT server has little to look for on the internet.

```kql
// SWIFT servers
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("SWIFT", "SWIFTNet", "ALLIANCE", "SAA")
| where ProcessCommandLine has_any (
    "pacs.008",     // customer credit transfer, in place of MT103
    "pacs.009",     // transfer between banks, in place of MT202
    "MT103",
    "MT202",
    "MT940",        // statement for a customer
    "MT950",        // statement
    "MT999",        // free text
    "MQHA",         // the link between Alliance Access and IBM MQ
    "SNL"           // SWIFTNet Link
) or FolderPath has_any (
    @"\SWIFT\",
    @"\Alliance\",
    @"\SWIFTNet\",
    @"\MessageStore\",
    @"\MQHA\",
    @"\SNL\"
)
| where FileName !in~ (
    "SwiftAuthorized.exe",
    "AllianceUpdate.exe",
    "SwiftMaintenance.exe"
)
| join kind=leftouter (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where ActionType != "InboundConnectionAccepted"
    | where RemoteIPType == "Public"
    | summarize PublicConnections = count() by DeviceId
) on DeviceId
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    PublicConnections = coalesce(PublicConnections, 0)
| order by PublicConnections desc, Timestamp desc
```

## Busy teller machines

A teller or branch machine with more than a hundred matching commands in a day, more than twenty of them within half an hour, or more than twenty accounts signed in. It sees sign-ins and programs, not transactions: those are in the core banking log, which Defender does not read.

Reads `DeviceLogonEvents`, `DeviceProcessEvents`. ATT&CK T1078.

```kql
// Busy teller machines
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("TELLER", "CASHIER", "BRANCH", "WORKSTATION")
| where ProcessCommandLine has_any (
    "TRANSACTION",
    "TRANSFER",
    "WITHDRAW",
    "DEPOSIT",
    "BALANCE",
    "ACCOUNT"
)
| summarize
    CommandCount = count(),
    FirstCommand = min(Timestamp),
    LastCommand = max(Timestamp)
    by DeviceId, DeviceName
| join kind=inner (
    DeviceLogonEvents
    | where Timestamp > ago(24h)
    | where ActionType == "LogonSuccess" and LogonType == "Interactive"
    | summarize UniqueAccounts = dcount(AccountSid) by DeviceId
) on DeviceId
| extend Minutes = datetime_diff('minute', LastCommand, FirstCommand)
| where CommandCount > 100
    or UniqueAccounts > 20
    or (CommandCount > 20 and Minutes < 30)
| project DeviceName, CommandCount, UniqueAccounts, Minutes, FirstCommand, LastCommand
| order by CommandCount desc
```

## After hours

A sign-in to a banking machine, at its keyboard or from afar, before 6, after 20 or at the weekend. The hours are those of Kuwait and the weekend is Friday and Saturday.

Reads `DeviceLogonEvents`, `DeviceProcessEvents`. ATT&CK T1078, T1021.

```kql
// After hours
DeviceLogonEvents
| where Timestamp > ago(7d)
| where ActionType == "LogonSuccess"
| where LogonType in ("Interactive", "RemoteInteractive")
| where DeviceName has_any ("BANK", "CORE", "CBS", "TELLER", "BRANCH")
| extend LocalTime = Timestamp + 3h             // the logs are in UTC, Kuwait is three hours ahead
| extend Hour = datetime_part("hour", LocalTime)
| extend Weekend = dayofweek(LocalTime) in (5d, 6d)   // Friday and Saturday
| where Hour < 6 or Hour >= 20 or Weekend
| where not (AccountName has_any ("service", "system"))
| join kind=leftouter (
    DeviceProcessEvents
    | where Timestamp > ago(7d)
    | where ProcessCommandLine has_any ("BANKING", "TRANSACTION", "TRANSFER")
    | summarize ProcessCount = count() by DeviceId, AccountName
) on DeviceId, AccountName
| project
    LocalTime,
    DeviceName,
    AccountName,
    LogonType,
    Hour,
    Weekend,
    RemoteIP,
    ProcessCount = coalesce(ProcessCount, 0)
| order by LocalTime desc
```
