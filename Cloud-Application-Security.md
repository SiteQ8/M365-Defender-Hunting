# SharePoint, Teams, Exchange and Power Platform

Twelve queries on what people do in SharePoint, OneDrive, Teams, Exchange Online and Power Platform. All of them read Defender for Cloud Apps, and one also reads the sign-in log.

The names of the actions differ from tenant to tenant. See yours first with `CloudAppEvents | summarize count() by Application, ActionType`.

The details of an event, such as the site, the recipient or the parameters of a rule, are kept in `RawEventData`. These queries look for them in `AdditionalFields`. When one of those columns comes back empty, change the one to the other.

## A large download

Fifty downloads, or twenty documents, by one person within an hour.

Reads `CloudAppEvents`. ATT&CK T1020, T1567.002.

**Worth changing.** The size is worked out from the address of the site and stays empty. Go by the number of files.

```kql
// A large download
CloudAppEvents
| where Timestamp > ago(24h)
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull", "FileDownloadedViaMobileApp")
| extend FileExtension = extract(@"\.([^.]+)$", 1, ObjectName)
| extend FileSizeMB = round(todouble(AdditionalFields.SiteUrl) / 1024 / 1024, 2)
| summarize
    DownloadCount = count(),
    TotalSizeMB = sum(FileSizeMB),
    UniqueFiles = dcount(ObjectName),
    FileTypes = make_set(FileExtension),
    SensitiveFiles = countif(FileExtension in ("docx", "xlsx", "pdf", "pptx", "txt")),
    TimeSpan = datetime_diff('minute', max(Timestamp), min(Timestamp)),
    Sites = make_set(AdditionalFields.SiteUrl),
    IPs = make_set(IPAddress)
    by AccountDisplayName, bin(Timestamp, 1h)
| where DownloadCount >= 50 or TotalSizeMB >= 500 or SensitiveFiles >= 20
| extend ExfiltrationScore =
    (iff(DownloadCount > 100, 4, 2) +
     iff(TotalSizeMB > 1000, 3, 1) +
     iff(TimeSpan < 60, 3, 0) +  // Rapid downloads
     iff(SensitiveFiles > 50, 2, 0) +
     iff(array_length(IPs) > 1, 1, 0) +  // Multiple IPs
     iff(array_length(Sites) > 5, 1, 0))  // Multiple sites
| where ExfiltrationScore >= 5
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    ExfiltrationScore,
    DownloadCount,
    TotalSizeMB,
    SensitiveFiles,
    TimeSpan,
    FileTypes,
    Sites,
    IPs
| order by ExfiltrationScore desc, DownloadCount desc
```

## Sharing with outsiders

What one person shared within four hours: three links that open for anyone, more than ten documents, or more than twenty-five shares of any kind.

Reads `CloudAppEvents`. ATT&CK T1537.

```kql
// Sharing with outsiders
CloudAppEvents
| where Timestamp > ago(24h)
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
| where ActionType has_any ("SharingSet", "AnonymousLinkCreated", "ExternalUserAdded", "SharingInvitationCreated")
| extend ShareType = case(
    ActionType == "AnonymousLinkCreated", "Anonymous_Link",
    ActionType == "SharingInvitationCreated", "External_Invitation",
    ActionType == "ExternalUserAdded", "External_User_Added",
    ActionType == "SharingSet", "Sharing_Permissions_Set",
    "Other_Sharing"
)
| extend ExternalDomain = extract(@"@(.+)$", 1, tostring(AdditionalFields.TargetUserOrGroupName))
| extend FileExtension = extract(@"\.([^.]+)$", 1, ObjectName)
| where ExternalDomain !in ("company.com", "organization.org")  // Replace with your domains
| summarize
    SharingEvents = count(),
    ShareTypes = make_set(ShareType),
    ExternalDomains = make_set(ExternalDomain),
    SharedFiles = make_set(ObjectName),
    SensitiveFiles = countif(FileExtension in ("docx", "xlsx", "pdf", "pptx")),
    AnonymousLinks = countif(ShareType == "Anonymous_Link"),
    Sites = make_set(AdditionalFields.SiteUrl)
    by AccountDisplayName, bin(Timestamp, 4h)
| where SharingEvents >= 10 or AnonymousLinks >= 3 or SensitiveFiles >= 5
| extend SharingRisk =
    (iff(SharingEvents > 25, 4, 2) +
     iff(AnonymousLinks > 5, 4, iff(AnonymousLinks > 0, 2, 0)) +
     iff(SensitiveFiles > 10, 3, 1) +
     iff(array_length(ExternalDomains) > 5, 2, 0) +
     iff(ExternalDomains has_any ("gmail.com", "hotmail.com", "yahoo.com"), 1, 0))
| where SharingRisk >= 5
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    SharingRisk,
    SharingEvents,
    AnonymousLinks,
    SensitiveFiles,
    ShareTypes,
    ExternalDomains,
    Sites
| order by SharingRisk desc, SharingEvents desc
```

## Ransomware in shared files

Within half an hour, five files with an ending such as .locked or a name such as how_to_decrypt, or a wave of renames.

Reads `CloudAppEvents`. ATT&CK T1486.

```kql
// Ransomware in shared files
CloudAppEvents
| where Timestamp > ago(6h)
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
| where ActionType in ("FileModified", "FileRenamed", "FileDeleted", "FileUploaded")
| extend FileExtension = extract(@"\.([^.]+)$", 1, ObjectName)
| extend SuspiciousExtension = FileExtension in~ (
    "encrypted", "locked", "crypto", "crypt", "enc", "lock",
    "xxx", "zzz", "aaa", "micro", "teslacrypt", "locky",
    "cerber", "dharma", "maze", "ryuk", "revil"
)
| extend RansomwareFileName = ObjectName has_any (
    "readme", "decrypt", "ransom", "recovery", "unlock",
    "how_to_decrypt", "restore_files", "files_encrypted"
)
| summarize
    TotalFileChanges = count(),
    SuspiciousFiles = countif(SuspiciousExtension or RansomwareFileName),
    FileTypes = make_set(FileExtension),
    RenamedFiles = countif(ActionType == "FileRenamed"),
    DeletedFiles = countif(ActionType == "FileDeleted"),
    ModifiedFiles = countif(ActionType == "FileModified"),
    TimeSpan = datetime_diff('minute', max(Timestamp), min(Timestamp)),
    AffectedSites = dcount(AdditionalFields.SiteUrl)
    by AccountDisplayName, bin(Timestamp, 30m)
| where (
    SuspiciousFiles >= 5 or
    (RenamedFiles >= 20 and TimeSpan < 30) or
    (ModifiedFiles >= 50 and TimeSpan < 60)
)
| extend RansomwareScore =
    (iff(SuspiciousFiles > 10, 5, iff(SuspiciousFiles > 0, 3, 0)) +
     iff(RenamedFiles > 50, 4, iff(RenamedFiles > 20, 2, 0)) +
     iff(TimeSpan < 15, 3, iff(TimeSpan < 30, 2, 0)) +
     iff(DeletedFiles > 10, 2, 0) +
     iff(AffectedSites > 1, 1, 0))
| where RansomwareScore >= 5
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    RansomwareScore,
    TotalFileChanges,
    SuspiciousFiles,
    RenamedFiles,
    DeletedFiles,
    TimeSpan,
    AffectedSites,
    FileTypes
| order by RansomwareScore desc, TotalFileChanges desc
```

## Files leaving by way of Teams

Twenty actions, ten uploads or five documents within two hours, in chats that include someone from outside. One more sign, such as a free mail address, brings the person into the list.

Reads `CloudAppEvents`. ATT&CK T1567.

```kql
// Files leaving by way of Teams
CloudAppEvents
| where Timestamp > ago(24h)
| where Application == "Microsoft Teams"
| where ActionType in ("FileUploaded", "FileShared", "MessageSent", "ChatCreated")
| extend FileExtension = extract(@"\.([^.]+)$", 1, ObjectName)
| extend ExternalUser = iff(AdditionalFields.ParticipantInfo has "@",
                           extract(@"@(.+)$", 1, tostring(AdditionalFields.ParticipantInfo)), "")
| where ExternalUser !in ("", "company.com", "organization.org")  // Replace with your domains
| summarize
    Activities = count(),
    FileUploads = countif(ActionType == "FileUploaded"),
    FilesShared = countif(ActionType == "FileShared"),
    Messages = countif(ActionType == "MessageSent"),
    ExternalDomains = make_set(ExternalUser),
    FileTypes = make_set(FileExtension),
    SensitiveFiles = countif(FileExtension in ("docx", "xlsx", "pdf", "pptx", "zip")),
    Chats = dcount(AdditionalFields.ChatName)
    by AccountDisplayName, bin(Timestamp, 2h)
| where Activities >= 20 or FileUploads >= 10 or SensitiveFiles >= 5
| extend TeamsExfilRisk =
    (iff(FileUploads > 20, 4, 2) +
     iff(SensitiveFiles > 10, 3, 1) +
     iff(array_length(ExternalDomains) > 3, 2, 0) +
     iff(ExternalDomains has_any ("gmail.com", "outlook.com", "yahoo.com"), 1, 0) +
     iff(Chats > 5, 1, 0))
| where TeamsExfilRisk >= 4
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    TeamsExfilRisk,
    Activities,
    FileUploads,
    SensitiveFiles,
    ExternalDomains,
    FileTypes,
    Chats
| order by TeamsExfilRisk desc, FileUploads desc
```

## Guests in Teams

Five guests, three new teams or ten such actions by one person within four hours.

Reads `CloudAppEvents`. ATT&CK T1199.

```kql
// Guests in Teams
CloudAppEvents
| where Timestamp > ago(24h)
| where Application == "Microsoft Teams"
| where ActionType in ("MemberAdded", "GuestAdded", "TeamCreated", "ChannelCreated")
| extend GuestUser = iff(AdditionalFields.Members has "#EXT#",
                        extract(@"([^#]+)#EXT#", 1, tostring(AdditionalFields.Members)), "")
| extend ExternalDomain = extract(@"@(.+)_", 1, GuestUser)
| where isnotempty(GuestUser) or ActionType in ("TeamCreated", "ChannelCreated")
| summarize
    ExternalActivities = count(),
    GuestsAdded = countif(ActionType == "GuestAdded"),
    TeamsCreated = countif(ActionType == "TeamCreated"),
    ChannelsCreated = countif(ActionType == "ChannelCreated"),
    ExternalDomains = make_set(ExternalDomain),
    Teams = make_set(AdditionalFields.TeamName)
    by AccountDisplayName, bin(Timestamp, 4h)
| where GuestsAdded >= 5 or TeamsCreated >= 3 or ExternalActivities >= 10
| extend ExternalAccessRisk =
    (iff(GuestsAdded > 10, 4, 2) +
     iff(TeamsCreated > 5, 3, 1) +
     iff(array_length(ExternalDomains) > 5, 2, 0) +
     iff(ExternalDomains has_any ("gmail.com", "outlook.com"), 1, 0))
| where ExternalAccessRisk >= 3
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    ExternalAccessRisk,
    GuestsAdded,
    TeamsCreated,
    ChannelsCreated,
    ExternalDomains,
    Teams
| order by ExternalAccessRisk desc, GuestsAdded desc
```

## Forwarding and transport rules

An inbox rule or a transport rule that sends mail out. A transport rule applies to the whole organisation, so it scores higher.

Reads `CloudAppEvents`, `SigninLogs`. ATT&CK T1114.003.

**Worth changing.** The display name of an account is not its sign-in name, so the join finds nobody. Join `AccountObjectId` with `UserId`.

```kql
// Forwarding and transport rules
CloudAppEvents
| where Timestamp > ago(24h)
| where Application == "Microsoft Exchange Online"
| where ActionType in ("New-InboxRule", "Set-InboxRule", "New-TransportRule")
| extend RuleName = tostring(AdditionalFields.Parameters[0].Value)
| extend ForwardTo = tostring(AdditionalFields.Parameters[1].Value)
| extend RuleConditions = tostring(AdditionalFields.Parameters[2].Value)
| extend ExternalDomain = extract(@"@(.+)$", 1, ForwardTo)
| where ExternalDomain !in ("company.com", "organization.org")  // Replace with your domains
| join kind=leftouter (
    SigninLogs
    | where TimeGenerated > ago(24h)
    | where RiskLevelDuringSignIn in ("high", "medium")
    | summarize RiskyLogins = count() by UserPrincipalName
) on $left.AccountDisplayName == $right.UserPrincipalName
| extend ForwardingRisk =
    (iff(ExternalDomain in ("gmail.com", "outlook.com", "yahoo.com"), 3, 1) +
     iff(RuleName has_any (".", " ", "temp", "test") or strlen(RuleName) < 5, 2, 0) +
     iff(RuleConditions has_any ("all", "*", ""), 2, 0) +  // Rules that forward all emails
     iff(RiskyLogins > 0, 2, 0) +
     iff(ActionType == "New-TransportRule", 3, 1))  // Organization-wide rules are riskier
| where ForwardingRisk >= 3
| project
    Timestamp,
    AccountDisplayName,
    RuleName,
    ForwardTo,
    ExternalDomain,
    RuleConditions,
    ForwardingRisk,
    RiskyLogins,
    ActionType
| order by ForwardingRisk desc, Timestamp desc
```

## Access to someone else’s mailbox

Full access, or the right to send in another person’s name, given on a mailbox. The mailbox of an executive counts for more.

Reads `CloudAppEvents`. ATT&CK T1098.002, T1114.002.

```kql
// Access to someone else’s mailbox
CloudAppEvents
| where Timestamp > ago(24h)
| where Application == "Microsoft Exchange Online"
| where ActionType in ("Add-MailboxPermission", "Add-RecipientPermission", "Set-Mailbox")
| extend TargetMailbox = tostring(AdditionalFields.Parameters[0].Value)
| extend GrantedTo = tostring(AdditionalFields.Parameters[1].Value)
| extend PermissionType = tostring(AdditionalFields.Parameters[2].Value)
| where PermissionType has_any ("FullAccess", "SendAs", "SendOnBehalfOf", "ReadPermission")
| join kind=leftouter (
    CloudAppEvents
    | where Timestamp > ago(7d)
    | where Application == "Microsoft Exchange Online"
    | where ActionType == "MailItemsAccessed"
    | where AdditionalFields.MailboxOwnerUPN != AccountDisplayName  // Accessing someone else's mailbox
    | summarize SuspiciousAccess = count() by AccountDisplayName
) on $left.GrantedTo == $right.AccountDisplayName
| extend PermissionRisk =
    (iff(PermissionType == "FullAccess", 4, 2) +
     iff(PermissionType has_any ("SendAs", "SendOnBehalfOf"), 2, 0) +
     iff(SuspiciousAccess > 0, 3, 0) +
     iff(TargetMailbox has_any ("ceo", "cfo", "admin", "exec"), 2, 0) +
     iff(GrantedTo has_any ("temp", "contractor", "external"), 1, 0))
| where PermissionRisk >= 4
| project
    Timestamp,
    AccountDisplayName,
    TargetMailbox,
    GrantedTo,
    PermissionType,
    PermissionRisk,
    SuspiciousAccess
| order by PermissionRisk desc, Timestamp desc
```

## Today against the last month

Each person’s day compared with their last thirty: volume, new apps, new countries, addresses and work at night.

Reads `CloudAppEvents`. ATT&CK T1078.004.

```kql
// Today against the last month
let UserBaseline = CloudAppEvents
| where Timestamp > ago(30d)
| summarize
    AvgDailyActivities = count() / 30,
    CommonApps = make_set(Application),
    CommonIPs = dcount(IPAddress),
    CommonCountries = make_set(AdditionalFields.ClientCountry)
    by AccountDisplayName;
CloudAppEvents
| where Timestamp > ago(24h)
| summarize
    TodayActivities = count(),
    TodayApps = make_set(Application),
    TodayIPs = dcount(IPAddress),
    TodayCountries = make_set(AdditionalFields.ClientCountry),
    AfterHours = countif(datetime_part("hour", Timestamp) > 20 or datetime_part("hour", Timestamp) < 6),
    HighRiskActions = countif(ActionType has_any ("Delete", "Export", "Download", "Share"))
    by AccountDisplayName
| join kind=inner UserBaseline on AccountDisplayName
| extend
    VolumeAnomaly = iff(TodayActivities > (AvgDailyActivities * 5), 3, 0),
    AppAnomaly = array_length(set_difference(TodayApps, CommonApps)) * 2,
    LocationAnomaly = array_length(set_difference(TodayCountries, CommonCountries)) * 2,
    IPAnomaly = iff(TodayIPs > (CommonIPs * 3), 2, 0)
| extend CloudAnomalyScore =
    VolumeAnomaly + AppAnomaly + LocationAnomaly + IPAnomaly +
    (AfterHours / 5) + (HighRiskActions / 3)
| where CloudAnomalyScore >= 5
| project
    AccountDisplayName,
    CloudAnomalyScore,
    TodayActivities,
    VolumeAnomaly,
    AppAnomaly,
    LocationAnomaly,
    TodayApps,
    TodayCountries,
    HighRiskActions
| order by CloudAnomalyScore desc
```

## Around the DLP policy

Archives, very long names, names such as copy or temp, and outside recipients, many times within two hours. These are the ways people try when a DLP policy stands in the way.

Reads `CloudAppEvents`. ATT&CK T1562.001.

```kql
// Around the DLP policy
CloudAppEvents
| where Timestamp > ago(24h)
| where Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business", "Microsoft Exchange Online")
| where ActionType in ("FileShared", "FileDownloaded", "MessageSent", "FileUploaded")
| extend FileExtension = extract(@"\.([^.]+)$", 1, ObjectName)
| extend FileName = extract(@"([^/\\]+)$", 1, ObjectName)
| extend SuspiciousPattern = (
    // File name obfuscation patterns
    FileName matches regex @".*\d{10,}.*" or  // Long numeric strings
    FileName has_any ("temp", "tmp", "copy", "backup", "draft") or
    strlen(FileName) > 50 or
    // Extension manipulation
    FileExtension in ("txt", "rtf", "csv") and FileName has_any ("confidential", "sensitive", "private") or
    // Compression and encoding
    FileExtension in ("zip", "rar", "7z") and ActionType in ("FileShared", "FileDownloaded")
)
| extend ExternalRecipient = iff(AdditionalFields.TargetUserOrGroupName has "@" and
                                not (AdditionalFields.TargetUserOrGroupName has "company.com"),  // Replace with your domain
                                AdditionalFields.TargetUserOrGroupName, "")
| where SuspiciousPattern or isnotempty(ExternalRecipient)
| summarize
    DLPBypassAttempts = count(),
    SuspiciousFiles = countif(SuspiciousPattern),
    ExternalShares = countif(isnotempty(ExternalRecipient)),
    FileTypes = make_set(FileExtension),
    ExternalRecipients = make_set(ExternalRecipient),
    Apps = make_set(Application)
    by AccountDisplayName, bin(Timestamp, 2h)
| where DLPBypassAttempts >= 10 or ExternalShares >= 3
| extend DLPBypassRisk =
    (iff(SuspiciousFiles > 5, 3, 1) +
     iff(ExternalShares > 5, 3, 1) +
     iff(array_length(ExternalRecipients) > 3, 2, 0) +
     iff(FileTypes has_any ("zip", "rar", "7z"), 2, 0))
| where DLPBypassRisk >= 3
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    DLPBypassRisk,
    DLPBypassAttempts,
    SuspiciousFiles,
    ExternalShares,
    FileTypes,
    ExternalRecipients
| order by DLPBypassRisk desc, DLPBypassAttempts desc
```

## Power BI, Power Apps and Power Automate

Exported reports and connections to HTTP, SQL and other outside sources by one person within four hours, scored together.

Reads `CloudAppEvents`. ATT&CK T1020.

```kql
// Power BI, Power Apps and Power Automate
CloudAppEvents
| where Timestamp > ago(24h)
| where Application in ("Microsoft Power Apps", "Microsoft Power Automate", "Microsoft Power BI")
| where ActionType in ("ViewReport", "ExportReport", "CreateApp", "RunFlow", "AccessDataSource")
| extend ExternalConnector = AdditionalFields.ConnectorName
| extend DataSource = AdditionalFields.DataSourceName
| where ExternalConnector has_any ("HTTP", "SQL", "SharePoint", "OneDrive", "Outlook") or
      DataSource has_any ("External", "API", "Database")
| summarize
    PowerPlatformActivities = count(),
    ReportExports = countif(ActionType == "ExportReport"),
    ExternalConnections = countif(ExternalConnector has_any ("HTTP", "SQL")),
    DataSources = make_set(DataSource),
    Apps = make_set(AdditionalFields.AppName),
    Connectors = make_set(ExternalConnector)
    by AccountDisplayName, bin(Timestamp, 4h)
| where PowerPlatformActivities >= 20 or ReportExports >= 5 or ExternalConnections >= 3
| extend PowerPlatformRisk =
    (iff(ReportExports > 10, 4, 2) +
     iff(ExternalConnections > 5, 3, 1) +
     iff(array_length(DataSources) > 5, 2, 0) +
     iff(Connectors has_any ("HTTP", "SQL", "API"), 2, 0))
| where PowerPlatformRisk >= 4
| project
    TimeWindow = Timestamp,
    AccountDisplayName,
    PowerPlatformRisk,
    PowerPlatformActivities,
    ReportExports,
    ExternalConnections,
    DataSources,
    Apps,
    Connectors
| order by PowerPlatformRisk desc, ReportExports desc
```

## One line for each person

Downloads, shares, guests, rules and exports in one day, counted for each person across all the services. Ten bring the person into the list.

Reads `CloudAppEvents`.

```kql
// One line for each person
let SharePointRisks = CloudAppEvents
| where Timestamp > ago(24h) and Application in ("Microsoft SharePoint Online", "Microsoft OneDrive for Business")
| where ActionType in ("FileDownloaded", "FileShared", "AnonymousLinkCreated")
| summarize SharePointRiskEvents = count() by AccountDisplayName;
let TeamsRisks = CloudAppEvents
| where Timestamp > ago(24h) and Application == "Microsoft Teams"
| where ActionType in ("FileUploaded", "GuestAdded", "ExternalUserAdded")
| summarize TeamsRiskEvents = count() by AccountDisplayName;
let ExchangeRisks = CloudAppEvents
| where Timestamp > ago(24h) and Application == "Microsoft Exchange Online"
| where ActionType in ("New-InboxRule", "Add-MailboxPermission", "MailItemsAccessed")
| summarize ExchangeRiskEvents = count() by AccountDisplayName;
let PowerPlatformRisks = CloudAppEvents
| where Timestamp > ago(24h) and Application in ("Microsoft Power Apps", "Microsoft Power BI")
| where ActionType in ("ExportReport", "CreateApp", "AccessDataSource")
| summarize PowerPlatformRiskEvents = count() by AccountDisplayName;
CloudAppEvents
| where Timestamp > ago(24h)
| summarize TotalCloudActivities = count() by AccountDisplayName
| join kind=fullouter SharePointRisks on AccountDisplayName
| join kind=fullouter TeamsRisks on AccountDisplayName
| join kind=fullouter ExchangeRisks on AccountDisplayName
| join kind=fullouter PowerPlatformRisks on AccountDisplayName
| extend
    SharePointRisk = coalesce(SharePointRiskEvents, 0),
    TeamsRisk = coalesce(TeamsRiskEvents, 0),
    ExchangeRisk = coalesce(ExchangeRiskEvents, 0),
    PowerPlatformRisk = coalesce(PowerPlatformRiskEvents, 0)
| extend OverallCloudRisk = SharePointRisk + TeamsRisk + ExchangeRisk + PowerPlatformRisk
| where OverallCloudRisk >= 10
| project
    AccountDisplayName = coalesce(AccountDisplayName, AccountDisplayName1, AccountDisplayName2, AccountDisplayName3, AccountDisplayName4),
    OverallCloudRisk,
    TotalCloudActivities,
    SharePointRisk,
    TeamsRisk,
    ExchangeRisk,
    PowerPlatformRisk
| order by OverallCloudRisk desc
```

## Busy in SharePoint

Anyone with more than ten downloads or shares within ten minutes, in the last hour. Short and quick, and a good first query.

Reads `CloudAppEvents`.

```kql
// Busy in SharePoint
CloudAppEvents
| where Timestamp > ago(1h)  // Appropriate time window for detection rules
| where Application == "Microsoft SharePoint Online"  // Filter early on indexed fields
| where ActionType in ("FileDownloaded", "FileShared")  // Specific action types
| summarize count() by AccountDisplayName, bin(Timestamp, 10m)
| where count_ > 10  // Threshold-based filtering
```
