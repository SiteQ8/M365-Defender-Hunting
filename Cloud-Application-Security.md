# SharePoint, Teams, Exchange and Power Platform

Twelve queries on what people do in SharePoint, OneDrive, Teams, Exchange Online and Power Platform. All of them need Defender for Cloud Apps with Microsoft 365 connected to it: in the Defender portal, Settings, Cloud apps, App connectors, and there the box Microsoft 365 activities. One also reads the sign-in log in a Microsoft Sentinel workspace.

The details of an event, such as the site, the recipient or the parameters of a rule, are in `RawEventData`, with the names of the [audit log schema of Microsoft 365](https://learn.microsoft.com/office/office-365-management-api/office-365-management-activity-api-schema). To see which actions your tenant has, run `CloudAppEvents | summarize count() by Application, ActionType` over one day.

## A large download

Fifty downloads, or twenty documents, by one person within an hour.

Reads `CloudAppEvents`. ATT&CK T1020, T1567.002.

**Keep in mind.** Microsoft documents no field with the size of the file, so the query goes by the number of files.

```kql
// A large download
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("FileDownloaded", "FileSyncDownloadedFull")
| extend
    Extension = tolower(tostring(RawEventData.SourceFileExtension)),
    Site = tostring(RawEventData.SiteUrl)
| summarize
    DownloadCount = count(),
    UniqueFiles = dcount(tostring(RawEventData.ObjectId)),
    Documents = countif(Extension in ("docx", "xlsx", "pdf", "pptx", "txt", "csv")),
    Extensions = make_set(Extension, 20),
    Sites = make_set(Site, 20),
    IPs = make_set(IPAddress, 20),
    FirstDownload = min(Timestamp),
    LastDownload = max(Timestamp)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 1h)
| where DownloadCount >= 50 or Documents >= 20
| order by DownloadCount desc
```

## Sharing with outsiders

What one person shared with people outside within four hours: three links that open for anyone, more than ten documents, or more than twenty-five shares of any kind.

Reads `CloudAppEvents`. ATT&CK T1537.

```kql
// Sharing with outsiders
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("AnonymousLinkCreated", "SharingInvitationCreated")
    or (ActionType in ("SharingSet", "AddedToSecureLink") and tostring(RawEventData.TargetUserOrGroupType) in~ ("Guest", "Partner"))
| extend
    Recipient = tostring(RawEventData.TargetUserOrGroupName),
    Extension = tolower(tostring(RawEventData.SourceFileExtension)),
    Site = tostring(RawEventData.SiteUrl)
| extend RecipientDomain = tolower(coalesce(
    extract(@"(?i)_([^_@]+)#EXT#", 1, Recipient),       // a guest: name_partner.example#EXT#@company.onmicrosoft.com
    extract(@"@(.+)$", 1, Recipient)))
| summarize
    Shares = count(),
    AnonymousLinks = countif(ActionType == "AnonymousLinkCreated"),
    Documents = countif(Extension in ("docx", "xlsx", "pdf", "pptx", "csv")),
    Actions = make_set(ActionType),
    RecipientDomains = make_set_if(RecipientDomain, isnotempty(RecipientDomain), 20),
    Files = make_set(tostring(RawEventData.SourceFileName), 20),
    Sites = make_set(Site, 20)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 4h)
| where AnonymousLinks >= 3 or Documents > 10 or Shares > 25
| order by AnonymousLinks desc, Shares desc
```

## Ransomware in shared files

Within half an hour, five files with an ending such as .locked or a name such as how_to_decrypt, or twenty renames.

Reads `CloudAppEvents`. ATT&CK T1486.

```kql
// Ransomware in shared files
CloudAppEvents
| where Timestamp > ago(6h)
| where ActionType in ("FileUploaded", "FileModified", "FileRenamed", "FileMoved", "FileCopied", "FileDeleted", "FileRecycled")
| extend
    SourceName = tostring(RawEventData.SourceFileName),
    DestinationName = tostring(RawEventData.DestinationFileName)     // filled when a file is moved or copied
| extend FileName = iff(isnotempty(DestinationName), DestinationName, SourceName)
| extend Extension = tolower(extract(@"\.([^.]+)$", 1, FileName))
| extend SuspiciousFile =
    Extension in (
        "encrypted", "locked", "crypto", "crypt", "enc", "lock",
        "xxx", "zzz", "aaa", "micro", "teslacrypt", "locky",
        "cerber", "dharma", "maze", "ryuk", "revil"
    )
    or FileName has_any (
        "how_to_decrypt", "restore_files", "files_encrypted",
        "decrypt", "ransom", "unlock_files"
    )
| summarize
    FileChanges = count(),
    SuspiciousFiles = countif(SuspiciousFile),
    RenamedFiles = countif(ActionType == "FileRenamed"),
    DeletedFiles = countif(ActionType in ("FileDeleted", "FileRecycled")),
    Extensions = make_set_if(Extension, SuspiciousFile, 20),
    Sites = make_set(tostring(RawEventData.SiteUrl), 20)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 30m)
| where SuspiciousFiles >= 5 or RenamedFiles >= 20
| order by SuspiciousFiles desc, RenamedFiles desc
```

## Files leaving by way of Teams

Five files or more that one person gave to people outside within two hours by way of a chat in Teams.

Reads `CloudAppEvents`. ATT&CK T1567.

**Keep in mind.** Teams keeps the files of a chat in the OneDrive of the sender, in the folder `Microsoft Teams Chat Files`, and shares them from there. That sharing is what the query sees. Files put in a channel are in the site of the team, and the query on sharing with outsiders covers them.

```kql
// Files leaving by way of Teams
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("AnonymousLinkCreated", "SharingInvitationCreated")
    or (ActionType in ("SharingSet", "AddedToSecureLink") and tostring(RawEventData.TargetUserOrGroupType) in~ ("Guest", "Partner"))
| extend FilePath = tostring(RawEventData.ObjectId)
| where url_decode(FilePath) has "Microsoft Teams Chat Files"
| extend Recipient = tostring(RawEventData.TargetUserOrGroupName)
| summarize
    Files = dcount(FilePath),
    FileNames = make_set(tostring(RawEventData.SourceFileName), 20),
    Recipients = make_set_if(Recipient, isnotempty(Recipient), 20),
    FirstShare = min(Timestamp),
    LastShare = max(Timestamp)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 2h)
| where Files >= 5
| order by Files desc
```

## Guests in Teams

Five guests, three new teams or ten such actions by one person within four hours.

Reads `CloudAppEvents`. ATT&CK T1199.

```kql
// Guests in Teams
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("MemberAdded", "TeamCreated", "ChannelAdded")
| extend Members = tostring(RawEventData.Members)
| extend GuestDomains = extract_all(@"(?i)_([^_@""]+)#EXT#", Members)       // name_partner.example#EXT#@company.onmicrosoft.com
| extend Guests = coalesce(array_length(GuestDomains), 0)
| where Guests > 0 or ActionType in ("TeamCreated", "ChannelAdded")
| summarize
    Actions = count(),
    GuestsAdded = sum(Guests),
    TeamsCreated = countif(ActionType == "TeamCreated"),
    ChannelsAdded = countif(ActionType == "ChannelAdded"),
    GuestDomains = make_set(GuestDomains, 20),
    Teams = make_set(tostring(RawEventData.TeamName), 20)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 4h)
| where GuestsAdded >= 5 or TeamsCreated >= 3 or Actions >= 10
| order by GuestsAdded desc, Actions desc
```

## Forwarding and transport rules

An inbox rule, a setting of a mailbox or a transport rule that sends mail out. A transport rule applies to the whole organisation, so it scores higher.

Reads `CloudAppEvents`, `SigninLogs`. ATT&CK T1114.003.

**Keep in mind.** The sign-in log is joined only to say whether the person had a risky sign-in that day, and that needs Entra ID P2. Without a Sentinel workspace take the `join` out.

```kql
// Forwarding and transport rules
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("New-InboxRule", "Set-InboxRule", "Set-Mailbox", "New-TransportRule", "Set-TransportRule")
| mv-apply P = RawEventData.Parameters on (
    summarize Parameters = make_bag(bag_pack(tostring(P.Name), tostring(P.Value)))
)
| extend RuleName = tostring(Parameters.Name)
| extend SendsTo = strcat_delim(" ",
    tostring(Parameters.ForwardTo), tostring(Parameters.RedirectTo), tostring(Parameters.ForwardAsAttachmentTo),        // an inbox rule
    tostring(Parameters.ForwardingSmtpAddress),                                                                         // a mailbox
    tostring(Parameters.RedirectMessageTo), tostring(Parameters.BlindCopyTo), tostring(Parameters.CopyTo), tostring(Parameters.AddToRecipients))   // a transport rule
| extend Domain = tolower(extract(@"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", 1, SendsTo))
| where isnotempty(Domain) and Domain != "company.com"      // your domain
| join kind=leftouter (
    SigninLogs
    | where TimeGenerated > ago(24h)
    | where RiskLevelDuringSignIn in ("high", "medium")
    | summarize RiskySignIns = count() by UserId
) on $left.AccountObjectId == $right.UserId
| extend Risk =
    iff(Domain in ("gmail.com", "outlook.com", "hotmail.com", "yahoo.com"), 3, 1)
    + iff(ActionType in ("New-TransportRule", "Set-TransportRule"), 3, 1)
    + iff(ActionType has "InboxRule" and strlen(RuleName) < 3, 2, 0)
    + iff(RiskySignIns > 0, 2, 0)
| project
    Timestamp,
    AccountDisplayName,
    ActionType,
    RuleName,
    SendsTo,
    Domain,
    Risk,
    RiskySignIns,
    IPAddress,
    CountryCode
| order by Risk desc, Timestamp desc
```

## Access to someone else’s mailbox

Full access, or the right to send in another person’s name, given on a mailbox. The mailbox of an executive counts for more.

Reads `CloudAppEvents`. ATT&CK T1098.002, T1114.002.

**Keep in mind.** Microsoft’s own maintenance leaves such records too, under a system account.

```kql
// Access to someone else’s mailbox
let OpensOthers = CloudAppEvents
    | where Timestamp > ago(7d)
    | where ActionType == "MailItemsAccessed"
    | extend Reader = tolower(tostring(RawEventData.UserId)), Owner = tolower(tostring(RawEventData.MailboxOwnerUPN))
    | where isnotempty(Owner) and Owner != Reader
    | summarize OtherMailboxesOpened = dcount(Owner) by Reader;
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("Add-MailboxPermission", "Add-RecipientPermission", "Set-Mailbox")
| mv-apply P = RawEventData.Parameters on (
    summarize Parameters = make_bag(bag_pack(tostring(P.Name), tostring(P.Value)))
)
| extend
    TargetMailbox = tostring(Parameters.Identity),
    GivenTo = tolower(coalesce(tostring(Parameters.User), tostring(Parameters.Trustee), tostring(Parameters.GrantSendOnBehalfTo))),
    Right = iff(ActionType == "Set-Mailbox", "SendOnBehalf", tostring(Parameters.AccessRights))
| where isnotempty(GivenTo)
| where Right has_any ("FullAccess", "SendAs", "SendOnBehalf", "ReadPermission")
| join kind=leftouter OpensOthers on $left.GivenTo == $right.Reader
| extend Risk =
    iff(Right has "FullAccess", 4, 2)
    + iff(TargetMailbox has_any ("ceo", "cfo", "exec", "admin"), 2, 0)
    + iff(OtherMailboxesOpened > 0, 3, 0)
    + iff(GivenTo has_any ("temp", "contractor", "external"), 1, 0)
| project
    Timestamp,
    GivenBy = AccountDisplayName,
    TargetMailbox,
    GivenTo,
    Right,
    Risk,
    OtherMailboxesOpened,
    IPAddress
| order by Risk desc, Timestamp desc
```

## Today against the last month

Each person’s day compared with their twenty-nine days before: volume, new apps, new countries, addresses, deletions and exports, and work at night.

Reads `CloudAppEvents`. ATT&CK T1078.004.

```kql
// Today against the last month
let UserBaseline = CloudAppEvents
    | where Timestamp between (ago(30d) .. ago(1d))
    | where isnotempty(AccountObjectId)
    | summarize
        ActionsPerDay = count() / 29.0,
        UsualApps = make_set(Application),
        UsualCountries = make_set(CountryCode),
        UsualIPs = dcount(IPAddress)
        by AccountObjectId;
CloudAppEvents
| where Timestamp > ago(1d)
| where isnotempty(AccountObjectId)
| extend Hour = datetime_part("hour", Timestamp + 3h)
| summarize
    TodayActions = count(),
    TodayApps = make_set(Application),
    TodayCountries = make_set(CountryCode),
    TodayIPs = dcount(IPAddress),
    AfterHours = countif(Hour < 6 or Hour >= 20),
    RiskyActions = countif(ActionType matches regex @"(?i)delete|export|download|shar")
    by AccountObjectId, AccountDisplayName
| join kind=inner UserBaseline on AccountObjectId
| extend
    NewApps = set_difference(TodayApps, UsualApps),
    NewCountries = set_difference(TodayCountries, UsualCountries)
| extend Score =
    iff(TodayActions > ActionsPerDay * 5, 3, 0)
    + array_length(NewApps) * 2
    + array_length(NewCountries) * 2
    + iff(TodayIPs > UsualIPs * 3, 2, 0)
    + iff(RiskyActions > 50, 2, 0)
    + iff(AfterHours > 20, 2, 0)
| where Score >= 5
| project
    AccountDisplayName,
    Score,
    TodayActions,
    ActionsPerDay = round(ActionsPerDay, 1),
    NewApps,
    NewCountries,
    TodayIPs,
    RiskyActions,
    AfterHours
| order by Score desc
```

## Around the DLP policy

Archives, very long names, names such as copy or temp, and outside recipients, many times within two hours. These are the ways people try when a DLP policy stands in the way.

Reads `CloudAppEvents`. ATT&CK T1560, T1567.

```kql
// Around the DLP policy
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("FileDownloaded", "FileUploaded", "AnonymousLinkCreated", "SharingInvitationCreated", "SharingSet", "AddedToSecureLink")
| extend
    FileName = tostring(RawEventData.SourceFileName),
    Extension = tolower(tostring(RawEventData.SourceFileExtension)),
    Recipient = tostring(RawEventData.TargetUserOrGroupName)
| extend OutsideShare =
    ActionType in ("AnonymousLinkCreated", "SharingInvitationCreated")
    or tostring(RawEventData.TargetUserOrGroupType) in~ ("Guest", "Partner")
| extend OddFile =
    Extension in ("zip", "rar", "7z")
    or strlen(FileName) > 50
    or FileName matches regex @"\d{10,}"
    or FileName has_any ("temp", "tmp", "copy", "backup", "draft")
    or (Extension in ("txt", "rtf", "csv") and FileName has_any ("confidential", "sensitive", "private"))
| where OddFile or OutsideShare
| summarize
    Actions = count(),
    OddFiles = countif(OddFile),
    OutsideShares = countif(OutsideShare),
    Files = make_set_if(FileName, OddFile, 20),
    Recipients = make_set_if(Recipient, OutsideShare and isnotempty(Recipient), 20)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 2h)
| where Actions >= 10 or (OddFiles > 0 and OutsideShares >= 3)
| order by OutsideShares desc, OddFiles desc
```

## Power BI, Power Apps and Power Automate

Exported reports, and flows made or changed that use a connector to the outside such as HTTP or SQL, by one person within four hours, scored together.

Reads `CloudAppEvents`. ATT&CK T1020.

**Keep in mind.** The audit log says when a flow is made, changed or shared, and which connectors it has. It does not say when a flow runs or what it carried.

```kql
// Power BI, Power Apps and Power Automate
CloudAppEvents
| where Timestamp > ago(24h)
| extend Connectors = tostring(RawEventData.FlowConnectorNames)
| extend
    IsExport = ActionType in ("ExportReport", "ExportArtifact", "ExportTile", "ExportDataflow", "DownloadReport"),
    IsOutsideFlow = Connectors has_any ("HTTP", "SQL", "FTP", "SFTP", "Gmail", "Dropbox", "Google")
| where IsExport or IsOutsideFlow
| summarize
    Exports = countif(IsExport),
    OutsideFlows = countif(IsOutsideFlow),
    Reports = make_set_if(tostring(RawEventData.ReportName), IsExport, 20),
    Connectors = make_set_if(Connectors, IsOutsideFlow, 20)
    by AccountObjectId, AccountDisplayName, TimeWindow = bin(Timestamp, 4h)
| extend Score = Exports + OutsideFlows * 2
| where Score >= 5
| order by Score desc
```

## One line for each person

Downloads, shares with outsiders, guests, mailbox rules and exports in one day, counted for each person across all the services. Ten bring the person into the list.

Reads `CloudAppEvents`.

```kql
// One line for each person
CloudAppEvents
| where Timestamp > ago(24h)
| where isnotempty(AccountObjectId)
| summarize
    AllActions = count(),
    Downloads = countif(ActionType in ("FileDownloaded", "FileSyncDownloadedFull")),
    OutsideShares = countif(ActionType in ("AnonymousLinkCreated", "SharingInvitationCreated")
        or (ActionType in ("SharingSet", "AddedToSecureLink") and tostring(RawEventData.TargetUserOrGroupType) in~ ("Guest", "Partner"))),
    GuestsAdded = countif(ActionType == "MemberAdded" and tostring(RawEventData.Members) has "#EXT#"),
    MailboxRules = countif(ActionType in ("New-InboxRule", "Set-InboxRule", "Add-MailboxPermission")),
    Exports = countif(ActionType in ("ExportReport", "ExportArtifact", "ExportTile", "ExportDataflow", "DownloadReport"))
    by AccountObjectId, AccountDisplayName
| extend Total = Downloads + OutsideShares + GuestsAdded + MailboxRules + Exports
| where Total >= 10
| project-away AccountObjectId
| order by Total desc
```

## Busy in SharePoint

Anyone with more than ten downloads or shares within ten minutes, in the last hour. Short and quick, and a good first query.

Reads `CloudAppEvents`.

```kql
// Busy in SharePoint
CloudAppEvents
| where Timestamp > ago(1h)
| where ActionType in ("FileDownloaded", "SharingSet", "SharingInvitationCreated", "AnonymousLinkCreated")
| summarize Actions = count() by AccountDisplayName, ActionType, bin(Timestamp, 10m)
| where Actions > 10
| order by Actions desc
```
