# Sign-ins and roles

Eleven queries on the sign-in log and the audit log of Microsoft Entra. Both reach you by way of a Microsoft Sentinel workspace with the Microsoft Entra ID data connector, so these run in Sentinel, or in the Defender portal once the workspace is connected to it.

- Sending the sign-in log to Sentinel needs a Microsoft Entra ID P1 or P2 licence. The audit log goes with any licence.
- The risk of a sign-in is filled only with P2. Without it the column says `hidden`, and the parts of a query that look at risk find nothing.
- `SigninLogs` holds the sign-ins of a person at a screen. Those that a program makes for that person in the background are in `AADNonInteractiveUserSignInLogs`.
- The logs write a country as two letters: `KW`, `SA`, `CN`. They keep the time in UTC, and the queries add three hours for Kuwait.

## Two countries in a short time

One person signs in from two countries faster than a plane could take them.

Reads `SigninLogs`. ATT&CK T1078.004.

**Keep in mind.** The place comes from the address, and a VPN or a phone on roaming moves it. Two places less than 500 km apart are left out for this reason.

```kql
// Two countries in a short time
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == "0"      // sign-ins that worked
| where isnotempty(Location)
| extend
    City = tostring(LocationDetails.city),
    Latitude = todouble(LocationDetails.geoCoordinates.latitude),
    Longitude = todouble(LocationDetails.geoCoordinates.longitude)
| sort by UserId asc, TimeGenerated asc
| extend
    SameUser = UserId == prev(UserId),
    PreviousTime = prev(TimeGenerated),
    PreviousCountry = prev(Location),
    PreviousCity = prev(City),
    PreviousIP = prev(IPAddress),
    PreviousLatitude = prev(Latitude),
    PreviousLongitude = prev(Longitude)
| where SameUser and Location != PreviousCountry
| extend Kilometres = round(geo_distance_2points(PreviousLongitude, PreviousLatitude, Longitude, Latitude) / 1000)
| extend MinutesBetween = datetime_diff('minute', TimeGenerated, PreviousTime)
| extend MinutesByPlane = round(Kilometres / 900.0 * 60)      // 900 km an hour
| where Kilometres > 500 and MinutesBetween < MinutesByPlane
| project
    TimeGenerated,
    UserPrincipalName,
    PreviousCountry,
    PreviousCity,
    PreviousIP,
    Country = Location,
    City,
    IPAddress,
    Kilometres,
    MinutesBetween,
    MinutesByPlane,
    AppDisplayName,
    UserAgent
| order by TimeGenerated desc
```

## Unusual habits

Seven days of each person’s sign-ins, scored by addresses, countries, failures, hours and the risk that Entra gave them.

Reads `SigninLogs`. ATT&CK T1110, T1078.

```kql
// Unusual habits
SigninLogs
| where TimeGenerated > ago(7d)
| extend Hour = datetime_part("hour", TimeGenerated + 3h)
| extend Weekend = dayofweek(TimeGenerated + 3h) in (5d, 6d)      // Friday and Saturday
| summarize
    TotalLogins = count(),
    FailedLogins = countif(ResultType != "0"),
    UniqueIPs = dcount(IPAddress),
    UniqueCountries = dcountif(Location, isnotempty(Location)),
    AfterHoursLogins = countif(Hour < 6 or Hour >= 20),
    WeekendLogins = countif(Weekend),
    RiskySignIns = countif(RiskLevelDuringSignIn in ("high", "medium")),
    Countries = make_set_if(Location, isnotempty(Location), 20),
    Apps = make_set(AppDisplayName, 20)
    by UserPrincipalName
| extend
    FailureRate = round(FailedLogins * 100.0 / TotalLogins, 2),
    AfterHoursRate = round(AfterHoursLogins * 100.0 / TotalLogins, 2),
    WeekendRate = round(WeekendLogins * 100.0 / TotalLogins, 2)
| extend Score =
    case(UniqueIPs > 10, 3, UniqueIPs > 5, 2, 0)
    + case(UniqueCountries > 3, 2, UniqueCountries > 1, 1, 0)
    + case(FailureRate > 20, 3, FailureRate > 10, 1, 0)
    + iff(AfterHoursRate > 50, 2, 0)
    + iff(WeekendRate > 30, 1, 0)
    + iff(RiskySignIns > 0, 2, 0)
    + iff(TotalLogins > 200, 1, 0)
| where Score >= 4
| project
    UserPrincipalName,
    Score,
    TotalLogins,
    FailedLogins,
    FailureRate,
    UniqueIPs,
    UniqueCountries,
    AfterHoursRate,
    WeekendRate,
    RiskySignIns,
    Countries,
    Apps
| order by Score desc, TotalLogins desc
```

## A new administrator

A person, a group or an app that is given Global Administrator or one of ten other roles, with the countries and the risk of their sign-ins in the last week.

Reads `AuditLogs`, `SigninLogs`. ATT&CK T1098.003, T1078.004.

```kql
// A new administrator
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName in~ ("Add member to role", "Add eligible member to role")
| mv-apply Target = TargetResources on (
    where tostring(Target.type) in~ ("User", "Group", "ServicePrincipal")
    | project
        TargetId = tostring(Target.id),
        TargetName = iff(isnotempty(Target.userPrincipalName), tostring(Target.userPrincipalName), tostring(Target.displayName)),
        Properties = Target.modifiedProperties
)
| mv-apply Property = Properties on (
    where tostring(Property.displayName) =~ "Role.DisplayName"
    | project AdminRole = trim('"', tostring(Property.newValue))
)
| where AdminRole in~ (
    "Global Administrator", "Privileged Role Administrator", "User Administrator",
    "Security Administrator", "Application Administrator", "Cloud Application Administrator",
    "Privileged Authentication Administrator", "Exchange Administrator",
    "SharePoint Administrator", "Teams Administrator", "Compliance Administrator"
)
| extend GivenBy = iff(isnotempty(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.app.displayName))
| join kind=leftouter (
    SigninLogs
    | where TimeGenerated > ago(7d)
    | where ResultType == "0"
    | summarize
        SignIns = count(),
        Countries = make_set(Location, 10),
        RiskySignIns = countif(RiskLevelDuringSignIn in ("high", "medium"))
        by UserId
) on $left.TargetId == $right.UserId
| project
    TimeGenerated,
    TargetName,
    AdminRole,
    OperationName,
    GivenBy,
    SignIns,
    Countries,
    RiskySignIns,
    Result
| order by TimeGenerated desc
```

## Rights given to an app

An app that receives one of six wide rights, such as `Directory.ReadWrite.All` or `Mail.ReadWrite`, with the addresses it signed in from in the last week.

Reads `AuditLogs`, `AADServicePrincipalSignInLogs`. ATT&CK T1098.003, T1078.004.

**Keep in mind.** The sign-ins of apps are a separate box in the Microsoft Entra ID data connector. If it is not ticked, the second table is missing and the query stops with an error: take the `join` out.

```kql
// Rights given to an app
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName in~ ("Add app role assignment to service principal", "Add delegated permission grant")
| mv-apply Property = TargetResources[0].modifiedProperties on (
    summarize Details = make_bag(bag_pack(tostring(Property.displayName), trim('"', tostring(Property.newValue))))
)
| extend
    Api = tostring(TargetResources[0].displayName),
    AppName = tostring(Details["ServicePrincipal.DisplayName"]),
    ServicePrincipalId = tostring(Details["ServicePrincipal.ObjectID"]),
    Rights = strcat(tostring(Details["AppRole.Value"]), " ", tostring(Details["DelegatedPermissionGrant.Scope"])),
    ForEveryone = tostring(Details["DelegatedPermissionGrant.ConsentType"]) =~ "AllPrincipals"
| where Rights has_any (
    "Directory.ReadWrite.All", "User.ReadWrite.All", "Mail.ReadWrite",
    "Files.ReadWrite.All", "Sites.FullControl.All", "RoleManagement.ReadWrite.Directory"
)
| extend GivenBy = iff(isnotempty(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.user.userPrincipalName),
    tostring(InitiatedBy.app.displayName))
| join kind=leftouter (
    AADServicePrincipalSignInLogs
    | where TimeGenerated > ago(7d)
    | summarize
        SignIns = count(),
        IPs = make_set(IPAddress, 20),
        Countries = make_set(Location, 10)
        by ServicePrincipalId
) on ServicePrincipalId
| project
    TimeGenerated,
    OperationName,
    AppName,
    Api,
    Rights,
    ForEveryone,
    GivenBy,
    SignIns,
    IPs,
    Countries,
    Result
| order by TimeGenerated desc
```

## Trying out names

Ten failed sign-ins, or five different names, from one address within ten minutes.

Reads `SigninLogs`. ATT&CK T1589.002, T1110.

**Keep in mind.** Someone who is already inside and reads the list of users leaves nothing in this table. Look for that in `MicrosoftGraphActivityLogs`.

```kql
// Trying out names
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType in ("50126", "50034", "50053")      // wrong password, no such account, locked account
| summarize
    FailedSignIns = count(),
    NoSuchAccount = countif(ResultType == "50034"),
    UniqueNames = dcount(UserPrincipalName),
    Names = make_set(UserPrincipalName, 20),
    Apps = make_set(AppDisplayName, 10),
    Country = take_any(Location)
    by IPAddress, TimeWindow = bin(TimeGenerated, 10m)
| where FailedSignIns >= 10 or UniqueNames >= 5
| order by NoSuchAccount desc, FailedSignIns desc
```

## One password, many accounts

An address that fails at least ten times on at least five accounts within half an hour.

Reads `SigninLogs`. ATT&CK T1110.003.

```kql
// One password, many accounts
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType in ("50126", "50034", "50053", "50055", "50057")
| extend FailureReason = case(
    ResultType == "50126", "WrongPassword",
    ResultType == "50034", "NoSuchAccount",
    ResultType == "50053", "Locked",
    ResultType == "50055", "ExpiredPassword",
    "DisabledAccount"
)
| summarize
    FailedAttempts = count(),
    UniqueUsers = dcount(UserPrincipalName),
    Users = make_set(UserPrincipalName, 50),
    Reasons = make_set(FailureReason),
    Apps = make_set(AppDisplayName, 10),
    UserAgents = make_set(UserAgent, 10),
    FirstSeen = min(TimeGenerated),
    LastSeen = max(TimeGenerated)
    by IPAddress, Country = Location, TimeWindow = bin(TimeGenerated, 30m)
| where UniqueUsers >= 5 and FailedAttempts >= 10
| extend AttemptsForEachUser = round(FailedAttempts * 1.0 / UniqueUsers, 1)      // close to 1 is the mark of one password tried on everybody
| order by UniqueUsers desc, FailedAttempts desc
```

## A sign-in without the second factor

Someone who confirmed with a second factor in the week before and this time was not asked, or an old protocol that cannot ask.

Reads `SigninLogs`. ATT&CK T1556.006, T1078.004.

**Keep in mind.** `AuthenticationRequirement` says what this one sign-in was asked for. If your policy asks for the second factor in some apps only, the others show here every day, so look at the app first.

```kql
// A sign-in without the second factor
let OldProtocols = dynamic([
    "Authenticated SMTP", "Autodiscover", "Exchange ActiveSync", "Exchange Online PowerShell",
    "Exchange Web Services", "IMAP4", "MAPI Over HTTP", "Offline Address Book", "Other clients",
    "Outlook Anywhere (RPC over HTTP)", "POP3", "Reporting Web Services"
]);
let UsedSecondFactor = SigninLogs
    | where TimeGenerated between (ago(8d) .. ago(1d))
    | where ResultType == "0" and AuthenticationRequirement == "multiFactorAuthentication"
    | summarize EarlierWithSecondFactor = count() by UserId;
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == "0" and AuthenticationRequirement == "singleFactorAuthentication"
| join kind=leftouter UsedSecondFactor on UserId
| extend Reason = case(
    ClientAppUsed in~ (OldProtocols), "OldProtocol",
    EarlierWithSecondFactor > 0, "NotAskedThisTime",
    "")
| where isnotempty(Reason)
| extend Risk =
    iff(Reason == "OldProtocol", 3, 2)
    + iff(Location != "KW", 2, 0)                                   // your own country
    + iff(RiskLevelDuringSignIn in ("high", "medium"), 2, 0)
| project
    TimeGenerated,
    UserPrincipalName,
    Reason,
    Risk,
    EarlierWithSecondFactor,
    ClientAppUsed,
    AppDisplayName,
    IPAddress,
    Country = Location,
    RiskLevelDuringSignIn,
    ConditionalAccessStatus
| order by Risk desc, TimeGenerated desc
```

## A policy that did not apply

A Conditional Access policy that applied to this person at least five times in the week before and not this time, or a risky sign-in that a policy let by.

Reads `SigninLogs`. ATT&CK T1078.004.

**Keep in mind.** A policy that covers some apps does not apply to the rest, and that is no fault. The second part needs Entra ID P2, which fills the risk.

```kql
// A policy that did not apply
let UsuallyApplies = SigninLogs
    | where TimeGenerated between (ago(8d) .. ago(1d))
    | where ResultType == "0"
    | mv-expand Policy = ConditionalAccessPolicies
    | where tostring(Policy.result) == "success"
    | summarize TimesApplied = count() by UserId, PolicyName = tostring(Policy.displayName);
SigninLogs
| where TimeGenerated > ago(24h)
| where ResultType == "0"
| mv-expand Policy = ConditionalAccessPolicies
| where tostring(Policy.result) == "notApplied"
| extend PolicyName = tostring(Policy.displayName)
| join kind=leftouter UsuallyApplies on UserId, PolicyName
| extend Scenario = case(
    RiskLevelDuringSignIn in ("high", "medium"), "RiskySignIn",
    TimesApplied >= 5, "UsuallyApplies",
    "")
| where isnotempty(Scenario)
| summarize
    SignIns = dcount(CorrelationId),
    Scenarios = make_set(Scenario),
    Policies = make_set(PolicyName, 20),
    Apps = make_set(AppDisplayName, 20),
    IPs = make_set(IPAddress, 20),
    Countries = make_set(Location, 10)
    by UserPrincipalName, TimeWindow = bin(TimeGenerated, 1h)
| order by array_length(Countries) desc, SignIns desc
```

## Consent to an app

Consent given to an app that asks for wide rights, with how many people use it. An app that hardly anyone uses and that asks for the widest rights comes first.

Reads `AuditLogs`, `SigninLogs`. ATT&CK T1528, T1550.001.

```kql
// Consent to an app
AuditLogs
| where TimeGenerated > ago(24h)
| where OperationName =~ "Consent to application"
| mv-apply Property = TargetResources[0].modifiedProperties on (
    summarize Details = make_bag(bag_pack(tostring(Property.displayName), tostring(Property.newValue)))
)
| extend
    AppName = tostring(TargetResources[0].displayName),
    Rights = tostring(Details["ConsentAction.Permissions"]),
    ForEveryone = tostring(Details["ConsentContext.IsAdminConsent"]) has "True",
    GivenBy = tostring(InitiatedBy.user.userPrincipalName)
| where Rights has_any (
    "Directory.ReadWrite.All", "Directory.Read.All", "User.ReadWrite.All",
    "Mail.Read", "Mail.ReadWrite", "Mail.Send",
    "Files.Read.All", "Files.ReadWrite.All", "Sites.FullControl.All"
)
| join kind=leftouter (
    SigninLogs
    | where TimeGenerated > ago(7d)
    | where isnotempty(AppDisplayName)
    | summarize SignIns = count(), UniqueUsers = dcount(UserId) by AppDisplayName
) on $left.AppName == $right.AppDisplayName
| extend UniqueUsers = coalesce(UniqueUsers, 0)
| extend Risk =
    iff(Rights has "Directory.ReadWrite.All", 5, 0)
    + iff(Rights has "Directory.Read.All", 3, 0)
    + iff(Rights has_any ("Mail.Read", "Mail.ReadWrite", "Mail.Send"), 3, 0)
    + iff(Rights has_any ("Files.Read.All", "Files.ReadWrite.All", "Sites.FullControl.All"), 3, 0)
    + iff(ForEveryone, 3, 0)
    + iff(UniqueUsers < 5, 2, 0)
| project
    TimeGenerated,
    AppName,
    GivenBy,
    ForEveryone,
    Rights,
    Risk,
    SignIns,
    UniqueUsers,
    Result
| order by Risk desc, TimeGenerated desc
```

## Today against the last month

Each person’s day compared with their thirty days before: volume, new countries, new apps, addresses, failures, risk and work at night, added up in one number.

Reads `SigninLogs`.

**Keep in mind.** The workspace has to keep the sign-in log for thirty-one days or more. A person who has just joined has no days before, and is not in the list.

```kql
// Today against the last month
let UserBaseline = SigninLogs
    | where TimeGenerated between (ago(31d) .. ago(1d))
    | where ResultType == "0"
    | summarize
        LoginsPerDay = count() / 30.0,
        UsualCountries = make_set(Location),
        UsualApps = make_set(AppDisplayName),
        UsualIPs = dcount(IPAddress)
        by UserPrincipalName;
SigninLogs
| where TimeGenerated > ago(1d)
| extend Hour = datetime_part("hour", TimeGenerated + 3h)
| summarize
    TodayLogins = countif(ResultType == "0"),
    TodayFailures = countif(ResultType != "0"),
    TodayCountries = make_set_if(Location, ResultType == "0"),
    TodayApps = make_set_if(AppDisplayName, ResultType == "0"),
    TodayIPs = dcountif(IPAddress, ResultType == "0"),
    RiskySignIns = countif(RiskLevelDuringSignIn in ("high", "medium")),
    AfterHours = countif(Hour < 6 or Hour >= 20)
    by UserPrincipalName
| join kind=inner UserBaseline on UserPrincipalName
| extend
    NewCountries = set_difference(TodayCountries, UsualCountries),
    NewApps = set_difference(TodayApps, UsualApps)
| extend Score =
    iff(TodayLogins > LoginsPerDay * 3, 3, 0)
    + array_length(NewCountries) * 2
    + array_length(NewApps)
    + iff(TodayIPs > UsualIPs * 2, 2, 0)
    + iff(TodayFailures > 5, 2, 0)
    + RiskySignIns
    + AfterHours / 2
| where Score >= 5
| project
    UserPrincipalName,
    Score,
    TodayLogins,
    LoginsPerDay = round(LoginsPerDay, 1),
    NewCountries,
    NewApps,
    TodayIPs,
    TodayFailures,
    RiskySignIns,
    AfterHours
| order by Score desc
```

## Sign-ins every five minutes

A chart of the successful sign-ins of your own domain in the last hour. A quick way to see that the log is arriving.

Reads `SigninLogs`.

```kql
// Sign-ins every five minutes
SigninLogs
| where TimeGenerated > ago(1h)
| where UserPrincipalName endswith "@company.com"      // your domain
| where ResultType == "0"
| summarize SignIns = count() by bin(TimeGenerated, 5m)
| render timechart
```
