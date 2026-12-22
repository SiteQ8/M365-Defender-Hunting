# Banking machines

Eight queries for ATMs, payment terminals, teller machines and SWIFT servers. All of them read Defender for Endpoint.

A machine is known here by its name. Put your own naming pattern in place of `ATM`, `POS`, `TELLER` and `SWIFT` before anything else, and your own programs in place of the invented ones such as `AuthorizedPOS.exe`.

## ATM malware

A program on an ATM whose command line names XFS, the cash dispenser or the software of an ATM maker.

Reads `DeviceProcessEvents`. ATT&CK T1657.

**Change first.** `ParentProcessName` is not a column of this table. Write `InitiatingProcessFileName`.

```kql
// ATM malware
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("ATM", "NCR", "DIEBOLD", "WINCOR")
| where ProcessCommandLine has_any (
    "CSCSERVICE.EXE",    // Common ATM jackpot malware
    "DISPENSR",          // Cash dispenser interface
    "XFS",               // eXtensions for Financial Services
    "MSXFS",             // Microsoft XFS
    "AGILIS",            // ATM software component
    "APTRA",             // NCR ATM software
    "PROCASH",           // ATM cash management
    "*.xfs"              // XFS configuration files
) or InitiatingProcessCommandLine has_any (
    "svchost.exe -k CSCSERVICE",
    "rundll32.exe *xfs*",
    "regsvr32.exe *xfs*"
)
| where not (ProcessCommandLine has_any ("legitATMService.exe", "authorizedATMUpdate.exe"))
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessCommandLine,
    ProcessId,
    ParentProcessName,
    MD5 = tostring(MD5)
| order by Timestamp desc
```

## ATM network traffic

An ATM that connects to public addresses on ports other than 80, 443 and 53, more than ten times or to more than five of them.

Reads `DeviceNetworkEvents`. ATT&CK T1041.

**Change first.** The table holds no traffic size. Take out the two lines with `BytesSent` and `BytesReceived`, and `or DataSent > 10000000` further down.

```kql
// ATM network traffic
DeviceNetworkEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("ATM", "NCR", "DIEBOLD", "WINCOR")
| where RemoteIPType == "Public"
| where not (RemoteIP has_any (
    "10.",      // Internal networks
    "172.",     // Internal networks
    "192.168.", // Internal networks
    "banknetwork.local",
    "atmnetwork.internal"
))
| where RemotePort !in (80, 443, 53) // Exclude standard web/DNS traffic
| summarize
    ConnectionCount = count(),
    UniqueRemoteIPs = dcount(RemoteIP),
    DataSent = sum(BytesSent),
    DataReceived = sum(BytesReceived),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by DeviceName, LocalIP
| where ConnectionCount > 10 or UniqueRemoteIPs > 5 or DataSent > 10000000
| order by ConnectionCount desc
```

## Card data files

A file created, changed or deleted whose name or folder points to card data: track1, cvv, pan, pinblock, `\POS\`, `\CardData\`.

Reads `DeviceFileEvents`. ATT&CK T1005.

```kql
// Card data files
DeviceFileEvents
| where Timestamp > ago(24h)
| where FileName has_any (
    "track1", "track2", "track3",     // Magnetic stripe data
    "cvv", "cvv2", "cvc", "cvc2",     // Card verification codes
    "pan", "cardnum",                  // Primary Account Number
    "pinblock", "pinverify",           // PIN verification
    "iso8583", "atmprot"               // Payment protocols
) or FolderPath has_any (
    "\\POS\\",           // Point of Sale
    "\\Payment\\",       // Payment processing
    "\\CardData\\",      // Card data storage
    "\\Transaction\\",   // Transaction logs
    "\\Terminal\\",      // Terminal data
    "\\Acquirer\\"       // Payment acquirer data
)
| where ActionType in ("FileCreated", "FileModified", "FileDeleted")
| where not (InitiatingProcessFileName has_any (
    "AuthorizedPOS.exe",
    "BankTerminal.exe",
    "SecurePayment.exe"
))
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

**Change first.** `and not ProcessCommandLine has_any (…)` needs brackets: `and not (ProcessCommandLine has_any (…))`. Write `InitiatingProcessFileName` for `ParentProcessName`.

```kql
// Payment terminals
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("POS", "TERMINAL", "PAYMENT", "ACQUIRER")
| where ProcessCommandLine has_any (
    "netsh wlan",              // WiFi profile manipulation
    "reg add",                 // Registry modification
    "schtasks /create",        // Scheduled task creation
    "powershell -enc",         // Encoded PowerShell
    "cmd.exe /c echo",         // Command execution
    "bitsadmin /transfer",     // File transfer
    "curl", "wget",            // Download tools
    "7z", "winrar", "zip"      // Archive creation
) and not ProcessCommandLine has_any (
    "AuthorizedUpdate.exe",
    "TerminalMaintenance.exe",
    "BankApprovedScript.ps1"
)
| join kind=inner (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where RemoteIPType == "Public"
    | where RemotePort !in (80, 443, 53)
    | summarize NetworkConnections = count() by DeviceName
    | where NetworkConnections > 20
) on DeviceName
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    ParentProcessName,
    NetworkConnections
| order by Timestamp desc
```

## Core banking files and registry

A change in the folders or registry keys of T24, Flexcube, Finacle, Avaloq and other core banking software, by a program that is not on your list.

Reads `DeviceFileEvents`, `DeviceRegistryEvents`. ATT&CK T1565.001, T1112.

**Change first.** KQL names a column before its value. Write `TargetResource = iif(…)` and `Location = iif(…)`, without `as`.

```kql
// Core banking files and registry
union DeviceFileEvents, DeviceRegistryEvents
| where Timestamp > ago(24h)
| where (
    // Banking application files
    (FolderPath has_any (
        "\\CoreBanking\\",
        "\\CBS\\",
        "\\BankingCore\\",
        "\\FinancialSoft\\",
        "\\T24\\",           // Temenos T24
        "\\Flexcube\\",      // Oracle Flexcube
        "\\Finacle\\",       // Infosys Finacle
        "\\SAP Banking\\",   // SAP Banking Platform
        "\\Avaloq\\",        // Avaloq Core Banking
        "\\Silverlake\\"     // Silverlake Axis
    ) and ActionType in ("FileCreated", "FileModified", "FileDeleted"))
    or
    // Banking registry modifications
    (RegistryKey has_any (
        "SOFTWARE\\CoreBanking",
        "SOFTWARE\\CBS",
        "SOFTWARE\\T24",
        "SOFTWARE\\Flexcube",
        "SOFTWARE\\Finacle",
        "SOFTWARE\\SAP\\Banking"
    ) and ActionType in ("RegistryValueSet", "RegistryKeyDeleted"))
)
| where not (InitiatingProcessFileName has_any (
    "BankingUpdate.exe",
    "CBSPatch.exe",
    "AuthorizedMaintenance.exe",
    "BankApproved.exe"
))
| project
    Timestamp,
    DeviceName,
    ActionType,
    iif(isnotempty(FileName), FileName, RegistryKey) as TargetResource,
    iif(isnotempty(FolderPath), FolderPath, RegistryValueName) as Location,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine
| order by Timestamp desc
```

## SWIFT servers

A command on a SWIFT or Alliance server that names a message type such as MT103, or runs from the SWIFT folders, with the number of connections on ports 7541 to 7543.

Reads `DeviceProcessEvents`, `DeviceNetworkEvents`. ATT&CK T1020, T1041.

**Change first.** `ParentProcessName` is not a column of this table. Write `InitiatingProcessFileName`.

```kql
// SWIFT servers
DeviceProcessEvents
| where Timestamp > ago(24h)
| where DeviceName has_any ("SWIFT", "SWIFTNet", "ALLIANCE", "SAA")
| where ProcessCommandLine has_any (
    "MT103",        // Single customer credit transfer
    "MT202",        // General financial institution transfer
    "MT950",        // Statement message
    "MT940",        // Customer statement message
    "MT999",        // Free format message
    "FIN.COPY",     // SWIFT message copying
    "MQHA",         // Message Queue Host Adapter
    "SNL",          // SWIFTNet Link
    "AUTOKEY",      // SWIFT security
    "HSM"           // Hardware Security Module
) or FolderPath has_any (
    "\\SWIFT\\",
    "\\Alliance\\",
    "\\SWIFTNet\\",
    "\\MessageStore\\",
    "\\MQHA\\",
    "\\SNL\\"
)
| where not (ProcessCommandLine has_any (
    "SwiftAuthorized.exe",
    "AllianceUpdate.exe",
    "SwiftMaintenance.exe"
))
| join kind=leftouter (
    DeviceNetworkEvents
    | where Timestamp > ago(24h)
    | where RemotePort in (7541, 7542, 7543) // SWIFT network ports
    | summarize SWIFTConnections = count() by DeviceName
) on DeviceName
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    ParentProcessName,
    SWIFTConnections
| order by Timestamp desc
```

## Busy teller machines

A teller or branch machine with more than a hundred matching events, more than twenty accounts, or all of it within half an hour. It sees sign-ins and programs, not transactions: those are in the core banking log, which Defender does not read.

Reads `DeviceLogonEvents`, `DeviceProcessEvents`. ATT&CK T1078.

```kql
// Busy teller machines
DeviceLogonEvents
| where Timestamp > ago(24h)
| where LogonType == "Interactive"
| where DeviceName has_any ("TELLER", "CASHIER", "BRANCH", "WORKSTATION")
| join kind=inner (
    DeviceProcessEvents
    | where Timestamp > ago(24h)
    | where ProcessCommandLine has_any (
        "TRANSACTION",
        "TRANSFER",
        "WITHDRAW",
        "DEPOSIT",
        "BALANCE",
        "ACCOUNT"
    )
) on DeviceName
| summarize
    TransactionCount = count(),
    UniqueAccounts = dcount(AccountName),
    TimeSpan = datetime_diff('minute', max(Timestamp), min(Timestamp)),
    FirstTransaction = min(Timestamp),
    LastTransaction = max(Timestamp)
    by DeviceName
| where TransactionCount > 100 or UniqueAccounts > 20 or TimeSpan < 30
| order by TransactionCount desc
```

## After hours

A sign-in to a banking machine, at its keyboard or from afar, before 6, after 20 or at the weekend.

Reads `DeviceLogonEvents`, `DeviceProcessEvents`. ATT&CK T1078, T1021.

**Change first.** `!has_any` does not exist: write `not (AccountName has_any (…))`. `dayofweek` gives a span of days counted from Sunday, so Friday and Saturday are `in (5d, 6d)`. The hours are UTC: for Kuwait write `Timestamp + 3h` in both places.

```kql
// After hours
DeviceLogonEvents
| where Timestamp > ago(7d)
| extend Hour = datetime_part("hour", Timestamp)
| extend DayOfWeek = dayofweek(Timestamp)
| where DeviceName has_any ("BANK", "CORE", "CBS", "TELLER", "BRANCH")
| where (Hour < 6 or Hour > 20) or DayOfWeek in (0, 6) // Before 6 AM, after 8 PM, or weekends
| where LogonType in ("Interactive", "RemoteInteractive")
| where AccountName !has_any ("service", "system", "admin")
| join kind=leftouter (
    DeviceProcessEvents
    | where Timestamp > ago(7d)
    | where ProcessCommandLine has_any ("BANKING", "TRANSACTION", "TRANSFER")
    | summarize ProcessCount = count() by DeviceName, AccountName
) on DeviceName, AccountName
| project
    Timestamp,
    DeviceName,
    AccountName,
    LogonType,
    Hour,
    DayOfWeek,
    RemoteIP,
    ProcessCount
| order by Timestamp desc
```
