# Mail

Twelve queries on what arrives in the mailboxes and what leaves them. They need Defender for Office 365 Plan 2. The one on forwarding rules needs Defender for Cloud Apps instead, and the sign-in log in a Microsoft Sentinel workspace.

Write your own domains in place of `company.com`. Only the envelope of a message is in these tables: who sent it, to whom, the subject, the links and the names of the attachments. The text of the message is in none of them.

## Someone writes as an executive

A delivered message from outside with CEO, CFO or another title in the name of the sender, or an urgent payment in the subject. Each sign adds to a score, and three points bring it into the list.

Reads `EmailEvents`, `EmailUrlInfo`. ATT&CK T1684.001, T1566.002.

```kql
// Someone writes as an executive
EmailEvents
| where Timestamp > ago(24h)
| where DeliveryAction == "Delivered" and EmailDirection == "Inbound"
| where SenderDisplayName has_any ("CEO", "CFO", "CTO", "President", "Director", "General Manager")
    or Subject has_any ("urgent", "payment", "wire transfer")
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where UrlDomain in~ ("bit.ly", "tinyurl.com", "t.co")
    | summarize ShortLinks = dcount(Url) by NetworkMessageId
) on NetworkMessageId
| extend ShortLinks = coalesce(ShortLinks, 0)
| extend SuspicionScore =
    case(SenderDisplayName has_any ("CEO", "CFO"), 3,
         SenderDisplayName has_any ("CTO", "President", "Director", "General Manager"), 2,
         0)
    + iff(Subject has "urgent", 2, 0)
    + iff(Subject has_any ("payment", "wire transfer"), 2, 0)
    + iff(ShortLinks > 0, 2, 0)
| where SuspicionScore >= 3
| project
    Timestamp,
    RecipientEmailAddress,
    SenderFromAddress,
    SenderDisplayName,
    Subject,
    DeliveryLocation,
    ThreatTypes,
    SuspicionScore,
    UrlCount,
    ShortLinks
| order by SuspicionScore desc, Timestamp desc
```

## Payment fraud against a bank

Subjects such as SWIFT message, KYC update or CBK circular, over seven days, from an address outside that is not that of SWIFT or the central bank, with two signs or more.

Reads `EmailEvents`. ATT&CK T1684.001, T1657.

```kql
// Payment fraud against a bank
EmailEvents
| where Timestamp > ago(7d)
| where EmailDirection == "Inbound"
| where Subject has_any (
    "SWIFT Message", "Wire Transfer Confirmation", "Account Verification",
    "KYC Update", "AML Alert", "Correspondent Bank", "Settlement",
    "Trade Finance", "Letter of Credit", "Remittance", "CBK Circular"
) or SenderDisplayName has_any (
    "Central Bank", "Correspondent Bank", "SWIFT", "Clearing House",
    "Regulatory Authority", "Compliance Department", "Treasury"
)
| where not (SenderFromDomain matches regex @"(?i)(^|\.)(swift\.com|cbk\.gov\.kw)$")   // add your correspondent banks
| extend AddressInName = extract(@"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", 1, SenderDisplayName)
| extend Signs = set_difference(pack_array(
    iff(SenderFromDomain in~ ("gmail.com", "outlook.com", "hotmail.com", "yahoo.com"), "FreeMailAddress", ""),
    iff(SenderDisplayName has_any ("Central Bank", "SWIFT", "Clearing House", "Regulatory Authority"), "NameOfAnAuthority", ""),
    iff(isnotempty(AddressInName) and AddressInName !~ SenderFromDomain, "OtherAddressInTheName", ""),
    iff(Subject has_any ("urgent", "immediate", "immediately"), "Hurry", ""),
    iff(Subject has_any ("confidential", "restricted", "internal"), "Secrecy", "")
), dynamic([""]))
| where array_length(Signs) >= 2
| summarize
    Signs = make_set(Signs),
    MessageCount = dcount(NetworkMessageId),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by RecipientEmailAddress, SenderFromAddress, SenderDisplayName, Subject
| order by MessageCount desc
```

## Dangerous attachments

A delivered program, script or Office file with macros that shows two signs or more, such as the word invoice in its name.

Reads `EmailAttachmentInfo`, `EmailEvents`. ATT&CK T1566.001, T1027.

```kql
// Dangerous attachments
EmailAttachmentInfo
| where Timestamp > ago(24h)
| extend Extension = tolower(extract(@"\.([A-Za-z0-9]+)$", 1, FileName))
| where Extension in (
    "exe", "scr", "pif", "com", "bat", "cmd", "vbs", "js", "jar",
    "docm", "xlsm", "pptm", "dotm", "xltm", "potm"
)
| extend Signs = set_difference(pack_array(
    iff(Extension in ("exe", "scr", "pif", "com"), "Program", ""),
    iff(Extension in ("bat", "cmd", "vbs", "js", "jar"), "Script", ""),
    iff(Extension in ("docm", "xlsm", "pptm", "dotm", "xltm", "potm"), "Macros", ""),
    iff(FileName matches regex @"(?i)invoice|receipt|statement|document", "NamedLikeADocument", ""),
    iff(FileName matches regex @"(?i)update|urgent|important|security", "Hurry", ""),
    iff(FileName matches regex @"(?i)\.(pdf|docx?|xlsx?|jpg|png|txt)\.[a-z0-9]+$", "TwoEndings", ""),
    iff(strlen(FileName) > 50, "LongName", "")
), dynamic([""]))
| where array_length(Signs) >= 2
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(24h)
    | where DeliveryAction == "Delivered"
    | project NetworkMessageId, RecipientEmailAddress, Subject, DeliveryLocation
) on NetworkMessageId, RecipientEmailAddress
| project
    Timestamp,
    SenderFromAddress,
    RecipientEmailAddress,
    Subject,
    FileName,
    FileSize,
    SHA256,
    Signs,
    SignCount = array_length(Signs),
    DeliveryLocation,
    NetworkMessageId
| order by SignCount desc, Timestamp desc
```

## Archives

A delivered zip, rar, 7z, tar or gz file, scored by its name, its sender and the subject. Three points bring it into the list.

Reads `EmailAttachmentInfo`, `EmailEvents`. ATT&CK T1027.

```kql
// Archives
EmailAttachmentInfo
| where Timestamp > ago(24h)
| extend Extension = tolower(extract(@"\.([A-Za-z0-9]+)$", 1, FileName))
| where Extension in ("zip", "rar", "7z", "tar", "gz")
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(24h)
    | where DeliveryAction == "Delivered"
    | project NetworkMessageId, RecipientEmailAddress, SenderFromDomain, Subject, DeliveryLocation
) on NetworkMessageId, RecipientEmailAddress
| extend ArchiveRisk =
    iff(FileName matches regex @"(?i)invoice|document|file|attachment", 2, 0)
    + iff(SenderFromDomain in~ ("gmail.com", "outlook.com", "yahoo.com", "hotmail.com"), 1, 0)
    + iff(Subject has_any ("urgent", "important", "payment", "statement"), 1, 0)
    + iff(strlen(FileName) < 10 or strlen(FileName) > 40, 1, 0)
| where ArchiveRisk >= 3
| project
    Timestamp,
    SenderFromAddress,
    RecipientEmailAddress,
    Subject,
    FileName,
    FileSize,
    SHA256,
    ArchiveRisk,
    DeliveryLocation,
    NetworkMessageId
| order by ArchiveRisk desc, Timestamp desc
```

## Links that look wrong

A delivered message whose links use a much abused ending such as .top, a shortener, an IP address, a very long name or a name that plays on Microsoft: two signs or more, or more than five such links.

Reads `EmailUrlInfo`, `EmailEvents`. ATT&CK T1566.002.

**Keep in mind.** The endings are among those with the most phishing domains in the [count of the Cybercrime Information Center](https://www.cybercrimeinfocenter.org/phishing-activity-quarter-over-quarter-tlds-november-january-2026) for November 2025 to January 2026. The list changes, so look at it again every few months.

```kql
// Links that look wrong
let AbusedEndings = @"(?i)\.(top|xyz|icu|sbs|cfd|vip|cc|xin|rest|help|cyou)$";
let RealMicrosoft = @"(?i)(^|\.)(microsoft|office|office365|microsoftonline|outlook|live|sharepoint)\.com$";
EmailUrlInfo
| where Timestamp > ago(24h)
| extend Signs = set_difference(pack_array(
    iff(UrlDomain matches regex AbusedEndings, "AbusedEnding", ""),
    iff(UrlDomain in~ ("bit.ly", "tinyurl.com", "t.co", "goo.gl"), "Shortener", ""),
    iff(UrlDomain matches regex @"^\d{1,3}(\.\d{1,3}){3}$", "IPAddress", ""),
    iff(strlen(UrlDomain) > 30, "LongName", ""),
    iff(UrlDomain matches regex @"(?i)micros[o0]ft|rnicrosoft|office365|outlook|onedrive" and not (UrlDomain matches regex RealMicrosoft), "PlaysOnMicrosoft", "")
), dynamic([""]))
| where array_length(Signs) > 0
| summarize
    Signs = make_set(Signs),
    LinkCount = dcount(Url),
    Links = make_set(Url, 20)
    by NetworkMessageId
| where array_length(Signs) >= 2 or LinkCount > 5
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(24h)
    | where DeliveryAction == "Delivered"
    | project NetworkMessageId, Timestamp, SenderFromAddress, RecipientEmailAddress, Subject
) on NetworkMessageId
| project
    Timestamp,
    SenderFromAddress,
    RecipientEmailAddress,
    Subject,
    Signs,
    SignCount = array_length(Signs),
    LinkCount,
    Links,
    NetworkMessageId
| order by SignCount desc, LinkCount desc
```

## Fake sign-in pages

A delivered message about signing in whose link borrows a name from Microsoft, Google or Apple, joins words such as login with a hyphen, or is a bare IP address.

Reads `EmailUrlInfo`, `EmailEvents`. ATT&CK T1566.002.

```kql
// Fake sign-in pages
let RealDomains = @"(?i)(^|\.)((microsoft|office|office365|microsoftonline|outlook|live|sharepoint|google|gmail|apple|icloud)\.com|google\.com\.[a-z]{2})$";
EmailUrlInfo
| where Timestamp > ago(24h)
| where not (UrlDomain matches regex RealDomains)
| extend Signs = set_difference(pack_array(
    iff(UrlDomain matches regex @"(?i)(^|[.-])(microsoft|office365|outlook|onedrive|sharepoint)", "MicrosoftName", ""),
    iff(UrlDomain matches regex @"(?i)(^|[.-])(google|gmail)", "GoogleName", ""),
    iff(UrlDomain matches regex @"(?i)(^|[.-])(apple|icloud)", "AppleName", ""),
    iff(UrlDomain contains "-" and UrlDomain matches regex @"(?i)secure|login|signin|auth|verify", "HyphenatedLogin", ""),
    iff(UrlDomain matches regex @"^\d{1,3}(\.\d{1,3}){3}$", "BareIPAddress", "")
), dynamic([""]))
| where array_length(Signs) > 0
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(24h)
    | where DeliveryAction == "Delivered"
    | project NetworkMessageId, SentAt = Timestamp, SenderFromAddress, RecipientEmailAddress, Subject
) on NetworkMessageId
| where Url has_any ("login", "signin", "auth", "verify", "confirm", "secure", "account", "suspended", "expired")
    or Subject has_any ("verify", "confirm", "suspended", "expired", "security alert", "account locked", "sign in", "authentication")
| summarize
    Signs = make_set(Signs),
    Links = make_set(Url, 20)
    by SentAt, NetworkMessageId, SenderFromAddress, RecipientEmailAddress, Subject
| extend SignCount = array_length(Signs)
| order by SignCount desc, SentAt desc
```

## Phishing from one of your own accounts

A message sent from inside with outside links or a risky attachment and a subject that hurries the reader, which is what a stolen mailbox sends.

Reads `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo`. ATT&CK T1534, T1078.004.

```kql
// Phishing from one of your own accounts
let OwnDomains = @"(?i)(^|\.)(company\.com|microsoft\.com|office\.com|office365\.com|sharepoint\.com)$";   // your domains, and those that your mail links to every day
EmailEvents
| where Timestamp > ago(24h)
| where EmailDirection in ("Intra-org", "Outbound")
| where Subject has_any ("urgent", "important", "immediately", "action required", "approve", "today", "security")
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where not (UrlDomain matches regex OwnDomains)
    | summarize OutsideLinks = dcount(Url), LinkDomains = make_set(UrlDomain, 10) by NetworkMessageId
) on NetworkMessageId
| join kind=leftouter (
    EmailAttachmentInfo
    | where Timestamp > ago(24h)
    | where tolower(extract(@"\.([A-Za-z0-9]+)$", 1, FileName)) in ("exe", "zip", "docm", "xlsm", "js", "vbs")
    | summarize RiskyAttachments = dcount(FileName), FileNames = make_set(FileName, 10) by NetworkMessageId
) on NetworkMessageId
| where OutsideLinks > 0 or RiskyAttachments > 0
| summarize
    Recipients = dcount(RecipientEmailAddress),
    FirstSent = min(Timestamp),
    OutsideLinks = max(OutsideLinks),
    LinkDomains = make_set(LinkDomains),
    RiskyAttachments = max(RiskyAttachments),
    FileNames = make_set(FileNames)
    by SenderFromAddress, Subject
| order by RiskyAttachments desc, Recipients desc
```

## A new forwarding rule

An inbox rule that sends mail to Gmail, Outlook, Yahoo or Hotmail, or has a very short or odd name, next to the number of addresses its owner signed in from that day.

Reads `CloudAppEvents`, `SigninLogs`. ATT&CK T1114.003.

**Keep in mind.** These are the rules made in Outlook on the web or with PowerShell. A rule made in the Outlook program on a computer is logged as `UpdateInboxRules`, with other fields, and is not in this list.

```kql
// A new forwarding rule
CloudAppEvents
| where Timestamp > ago(24h)
| where ActionType in ("New-InboxRule", "Set-InboxRule")
| mv-apply P = RawEventData.Parameters on (
    summarize Parameters = make_bag(bag_pack(tostring(P.Name), tostring(P.Value)))
)
| extend RuleName = tostring(Parameters.Name)
| extend SendsTo = strcat(tostring(Parameters.ForwardTo), " ", tostring(Parameters.RedirectTo), " ", tostring(Parameters.ForwardAsAttachmentTo))
| where SendsTo matches regex @"(?i)@(gmail|outlook|yahoo|hotmail)\.com"
    or strlen(RuleName) < 3
    or RuleName matches regex @"^\W+$"          // only dots, spaces or other signs
    or RuleName in~ ("temp", "test", "rule")
| join kind=leftouter (
    SigninLogs
    | where TimeGenerated > ago(24h)
    | where ResultType == "0"
    | summarize
        SignIns = count(),
        UniqueIPs = dcount(IPAddress),
        Countries = make_set(Location, 10)
        by UserId
) on $left.AccountObjectId == $right.UserId
| project
    Timestamp,
    AccountDisplayName,
    ActionType,
    RuleName,
    SendsTo,
    IPAddress,
    CountryCode,
    SignIns,
    UniqueIPs,
    Countries
| order by Timestamp desc
```

## Mail bombing

A mailbox that received more than a hundred messages in one hour, or more than fifty that came from one sender with one subject or were mostly blocked. Such a flood often hides a single real message, for example a notice from a bank.

Reads `EmailEvents`. ATT&CK T1667.

```kql
// Mail bombing
EmailEvents
| where Timestamp > ago(1h)
| summarize
    EmailCount = count(),
    UniqueSenders = dcount(SenderFromAddress),
    UniqueSubjects = dcount(Subject),
    DeliveredCount = countif(DeliveryAction == "Delivered"),
    BlockedCount = countif(DeliveryAction == "Blocked")
    by RecipientEmailAddress
| extend Pattern = case(
    UniqueSenders == 1 and UniqueSubjects == 1, "OneSenderOneSubject",
    UniqueSenders > EmailCount * 0.8, "ManySenders",
    UniqueSubjects < EmailCount * 0.1, "FewSubjects",
    "Mixed"
)
| where EmailCount > 100
    or (EmailCount > 50 and (Pattern == "OneSenderOneSubject" or BlockedCount > EmailCount * 0.5))
| order by EmailCount desc
```

## Bulk mail services

Mail sent by way of Mailchimp, SendGrid, Amazon SES and others with a subject such as verify or payment, to more than ten people in an hour or with a link on a much abused ending.

Reads `EmailEvents`, `EmailUrlInfo`. ATT&CK T1566.002.

**Keep in mind.** The service shows in the envelope address, `SenderMailFromDomain`, and not in the address that the reader sees. A customer who has put a domain of their own there passes this query by.

```kql
// Bulk mail services
let AbusedEndings = @"(?i)\.(top|xyz|icu|sbs|cfd|vip|cc|xin|rest|help|cyou)$";
EmailEvents
| where Timestamp > ago(24h)
| where EmailDirection == "Inbound"
| extend Service = case(
    SenderMailFromDomain matches regex @"(?i)(^|\.)(mailchimpapp|mcsv|mcdlv|rsgsv)\.net$", "Mailchimp",
    SenderMailFromDomain matches regex @"(?i)(^|\.)sendgrid\.net$", "SendGrid",
    SenderMailFromDomain matches regex @"(?i)(^|\.)amazonses\.com$", "Amazon SES",
    SenderMailFromDomain matches regex @"(?i)(^|\.)constantcontact\.com$", "Constant Contact",
    SenderMailFromDomain matches regex @"(?i)(^|\.)mailjet\.com$", "Mailjet",
    "")
| where isnotempty(Service)
| where Subject has_any (
    "urgent", "verify", "confirm", "suspended", "expired",
    "security", "payment", "invoice", "winner"
)
| join kind=leftouter (
    EmailUrlInfo
    | where Timestamp > ago(24h)
    | where UrlDomain matches regex AbusedEndings
    | summarize AbusedLinks = dcount(Url) by NetworkMessageId
) on NetworkMessageId
| summarize
    Recipients = dcount(RecipientEmailAddress),
    UniqueSubjects = dcount(Subject),
    Subjects = make_set(Subject, 5),
    AbusedLinks = sum(AbusedLinks)
    by Service, SenderFromAddress, TimeWindow = bin(Timestamp, 1h)
| where Recipients > 10 or AbusedLinks > 0
| order by Recipients desc, AbusedLinks desc
```

## One campaign, several people

The same attachment from the same outside sender with the same subject, over seven days, to three people or more, or with two signs or more.

Reads `EmailEvents`, `EmailAttachmentInfo`. ATT&CK T1566.001.

```kql
// One campaign, several people
EmailEvents
| where Timestamp > ago(7d)
| where DeliveryAction == "Delivered" and EmailDirection == "Inbound"
| join kind=inner (
    EmailAttachmentInfo
    | where Timestamp > ago(7d)
    | extend Extension = tolower(extract(@"\.([A-Za-z0-9]+)$", 1, FileName))
    | where Extension in ("docm", "xlsm", "pdf", "zip")
    | project NetworkMessageId, RecipientEmailAddress, FileName, FileSize, Extension
) on NetworkMessageId, RecipientEmailAddress
| extend AddressInName = extract(@"@([A-Za-z0-9.-]+\.[A-Za-z]{2,})", 1, SenderDisplayName)
| extend Signs = set_difference(pack_array(
    iff(isnotempty(AddressInName) and AddressInName !~ SenderFromDomain, "OtherAddressInTheName", ""),
    iff(Subject startswith "re:" and tostring(IsFirstContact) in~ ("1", "true"), "AnswerFromAStranger", ""),
    iff(FileName matches regex @"(?i)invoice|statement|document|report" and Extension != "pdf", "DocumentThatIsNotAPdf", ""),
    iff(FileName matches regex @"(?i)urgent|confidential|important", "Hurry", ""),
    iff(SenderFromAddress has_any ("noreply", "no-reply", "donotreply"), "NoReplyAddress", "")
), dynamic([""]))
| summarize
    Recipients = dcount(RecipientEmailAddress),
    Signs = make_set(Signs),
    FirstSeen = min(Timestamp),
    LastSeen = max(Timestamp)
    by SenderFromAddress, Subject, FileName, FileSize
| extend SignCount = array_length(Signs)
| where Recipients >= 3 or SignCount >= 2
| extend CampaignScore = SignCount * 2 + Recipients
| order by CampaignScore desc
```

## What your mail policy stops

For each of the last seven days, the share of messages delivered, sent to junk, blocked and quarantined, and the number of spam, phishing and malware found.

Reads `EmailEvents`.

```kql
// What your mail policy stops
EmailEvents
| where Timestamp > ago(7d)
| summarize
    TotalEmails = count(),
    DeliveredEmails = countif(DeliveryAction == "Delivered"),
    JunkedEmails = countif(DeliveryAction == "Junked"),
    BlockedEmails = countif(DeliveryAction == "Blocked"),
    QuarantinedEmails = countif(DeliveryLocation == "Quarantine"),   // these are also counted as blocked
    SpamEmails = countif(ThreatTypes has "Spam"),
    PhishingEmails = countif(ThreatTypes has "Phish"),
    MalwareEmails = countif(ThreatTypes has "Malware")
    by Day = bin(Timestamp + 3h, 1d)                                 // the day in Kuwait
| project
    Date = format_datetime(Day, 'yyyy-MM-dd'),
    TotalEmails,
    DeliveryRate = round(DeliveredEmails * 100.0 / TotalEmails, 2),
    JunkRate = round(JunkedEmails * 100.0 / TotalEmails, 2),
    BlockRate = round(BlockedEmails * 100.0 / TotalEmails, 2),
    QuarantineRate = round(QuarantinedEmails * 100.0 / TotalEmails, 2),
    SpamEmails,
    PhishingEmails,
    MalwareEmails
| order by Date desc
```
