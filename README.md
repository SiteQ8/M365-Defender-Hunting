<!-- logo -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="about/logo-dark.svg">
    <img src="about/logo.svg" height="84" alt="M365-Defender-Hunting">
  </picture>
</p>
<!-- /logo -->

# M365-Defender-Hunting

Fifty-six queries that look for an attack in the logs of Microsoft Defender XDR and Microsoft Sentinel: on ATMs and SWIFT servers, in mail, in sign-ins, in shared files, and from groups that work against the Arabian Gulf. They are written in KQL and sorted by the place where an attack leaves its trace.

They are for an analyst who already has the product and wants somewhere to begin a hunt.

## Run one

1. Open Hunting, then Advanced hunting, in the [Microsoft Defender portal](https://security.microsoft.com). In Microsoft Sentinel open Logs. After 31 March 2027 Sentinel too is only in the Defender portal.
2. Pick a query from the lists below and copy it.
3. Put your own names in: your domains for `company.com`, your naming pattern for `ATM` or `TELLER`, your approved programs for the invented ones.
4. Run it over one day before you run it over thirty.

The queries only read. Nothing in your tenant changes.

## What they read

| Tables | Filled by |
|---|---|
| `DeviceProcessEvents`, `DeviceNetworkEvents`, `DeviceFileEvents`, `DeviceRegistryEvents`, `DeviceLogonEvents`, `DeviceEvents` | Defender for Endpoint Plan 2 |
| `EmailEvents`, `EmailUrlInfo`, `EmailAttachmentInfo` | Defender for Office 365 Plan 2 |
| `CloudAppEvents` | Defender for Cloud Apps, with Microsoft 365 connected and the box Microsoft 365 activities ticked |
| `SigninLogs`, `AuditLogs`, `AADServicePrincipalSignInLogs` | Microsoft Entra ID, by way of its connector to a Microsoft Sentinel workspace. The sign-in logs need Entra ID P1 or P2, and their columns on risk are filled only with P2 |

If a table is not there, the product that fills it is not licensed or not connected, and the query stops with an error. The Security Reader role is enough to run a query, and for the Entra logs also Microsoft Sentinel Reader on the workspace. Advanced hunting goes back thirty days, or up to ninety with Microsoft 365 E5, and Sentinel as far as your workspace keeps its data.

## The queries

### [Banking machines](Banking-Specific-Queries.md)

Needs Defender for Endpoint.

| Query | What it finds |
|---|---|
| [ATM malware](Banking-Specific-Queries.md#atm-malware) | A program on an ATM that has a name from the FBI warning about jackpotting of February 2026, or whose command line names XFS or the software of an ATM maker. |
| [ATM network traffic](Banking-Specific-Queries.md#atm-network-traffic) | An ATM that connects to public addresses on ports other than 80, 443 and 53, more than ten times or to more than five of them. |
| [Card data files](Banking-Specific-Queries.md#card-data-files) | A file created, changed or deleted whose name or folder points to card data: track1, cvv, pan, pinblock, `\POS\`, `\CardData\`. |
| [Payment terminals](Banking-Specific-Queries.md#payment-terminals) | A terminal that changes its Wi-Fi or registry, sets up a task, runs encoded PowerShell, downloads or packs files, and has more than twenty connections to public addresses on unusual ports. |
| [Core banking files and registry](Banking-Specific-Queries.md#core-banking-files-and-registry) | A change in the folders or registry keys of T24, Flexcube, Finacle, Avaloq and other core banking software, by a program that is not on your list. |
| [SWIFT servers](Banking-Specific-Queries.md#swift-servers) | A command on a SWIFT or Alliance server that names a message type such as MT103 or pacs.008, or runs from the SWIFT folders, with the number of connections the server made to public addresses that day. |
| [Busy teller machines](Banking-Specific-Queries.md#busy-teller-machines) | A teller or branch machine with more than a hundred matching commands in a day, more than twenty of them within half an hour, or more than twenty accounts signed in. It sees sign-ins and programs, not transactions: those are in the core banking log, which Defender does not read. |
| [After hours](Banking-Specific-Queries.md#after-hours) | A sign-in to a banking machine, at its keyboard or from afar, before 6, after 20 or at the weekend. The hours are those of Kuwait and the weekend is Friday and Saturday. |

### [Mail](Email-Security-Queries.md)

Needs Defender for Office 365. The query on forwarding rules needs Defender for Cloud Apps and the sign-in log instead.

| Query | What it finds |
|---|---|
| [Someone writes as an executive](Email-Security-Queries.md#someone-writes-as-an-executive) | A delivered message from outside with CEO, CFO or another title in the name of the sender, or an urgent payment in the subject. Each sign adds to a score, and three points bring it into the list. |
| [Payment fraud against a bank](Email-Security-Queries.md#payment-fraud-against-a-bank) | Subjects such as SWIFT message, KYC update or CBK circular, over seven days, from an address outside that is not that of SWIFT or the central bank, with two signs or more. |
| [Dangerous attachments](Email-Security-Queries.md#dangerous-attachments) | A delivered program, script or Office file with macros that shows two signs or more, such as the word invoice in its name. |
| [Archives](Email-Security-Queries.md#archives) | A delivered zip, rar, 7z, tar or gz file, scored by its name, its sender and the subject. Three points bring it into the list. |
| [Links that look wrong](Email-Security-Queries.md#links-that-look-wrong) | A delivered message whose links use a much abused ending such as .top, a shortener, an IP address, a very long name or a name that plays on Microsoft: two signs or more, or more than five such links. |
| [Fake sign-in pages](Email-Security-Queries.md#fake-sign-in-pages) | A delivered message about signing in whose link borrows a name from Microsoft, Google or Apple, joins words such as login with a hyphen, or is a bare IP address. |
| [Phishing from one of your own accounts](Email-Security-Queries.md#phishing-from-one-of-your-own-accounts) | A message sent from inside with outside links or a risky attachment and a subject that hurries the reader, which is what a stolen mailbox sends. |
| [A new forwarding rule](Email-Security-Queries.md#a-new-forwarding-rule) | An inbox rule that sends mail to Gmail, Outlook, Yahoo or Hotmail, or has a very short or odd name, next to the number of addresses its owner signed in from that day. |
| [Mail bombing](Email-Security-Queries.md#mail-bombing) | A mailbox that received more than a hundred messages in one hour, or more than fifty that came from one sender with one subject or were mostly blocked. Such a flood often hides a single real message, for example a notice from a bank. |
| [Bulk mail services](Email-Security-Queries.md#bulk-mail-services) | Mail sent by way of Mailchimp, SendGrid, Amazon SES and others with a subject such as verify or payment, to more than ten people in an hour or with a link on a much abused ending. |
| [One campaign, several people](Email-Security-Queries.md#one-campaign-several-people) | The same attachment from the same outside sender with the same subject, over seven days, to three people or more, or with two signs or more. |
| [What your mail policy stops](Email-Security-Queries.md#what-your-mail-policy-stops) | For each of the last seven days, the share of messages delivered, sent to junk, blocked and quarantined, and the number of spam, phishing and malware found. |

### [Sign-ins and roles](Identity-Security-Queries.md)

Reads the sign-in and audit logs of Microsoft Entra, which come by way of a Sentinel workspace.

| Query | What it finds |
|---|---|
| [Two countries in a short time](Identity-Security-Queries.md#two-countries-in-a-short-time) | One person signs in from two countries faster than a plane could take them. |
| [Unusual habits](Identity-Security-Queries.md#unusual-habits) | Seven days of each person’s sign-ins, scored by addresses, countries, failures, hours and the risk that Entra gave them. |
| [A new administrator](Identity-Security-Queries.md#a-new-administrator) | A person, a group or an app that is given Global Administrator or one of ten other roles, with the countries and the risk of their sign-ins in the last week. |
| [Rights given to an app](Identity-Security-Queries.md#rights-given-to-an-app) | An app that receives one of six wide rights, such as `Directory.ReadWrite.All` or `Mail.ReadWrite`, with the addresses it signed in from in the last week. |
| [Trying out names](Identity-Security-Queries.md#trying-out-names) | Ten failed sign-ins, or five different names, from one address within ten minutes. |
| [One password, many accounts](Identity-Security-Queries.md#one-password-many-accounts) | An address that fails at least ten times on at least five accounts within half an hour. |
| [A sign-in without the second factor](Identity-Security-Queries.md#a-sign-in-without-the-second-factor) | Someone who confirmed with a second factor in the week before and this time was not asked, or an old protocol that cannot ask. |
| [A policy that did not apply](Identity-Security-Queries.md#a-policy-that-did-not-apply) | A Conditional Access policy that applied to this person at least five times in the week before and not this time, or a risky sign-in that a policy let by. |
| [Consent to an app](Identity-Security-Queries.md#consent-to-an-app) | Consent given to an app that asks for wide rights, with how many people use it. An app that hardly anyone uses and that asks for the widest rights comes first. |
| [Today against the last month](Identity-Security-Queries.md#today-against-the-last-month) | Each person’s day compared with their thirty days before: volume, new countries, new apps, addresses, failures, risk and work at night, added up in one number. |
| [Sign-ins every five minutes](Identity-Security-Queries.md#sign-ins-every-five-minutes) | A chart of the successful sign-ins of your own domain in the last hour. A quick way to see that the log is arriving. |

### [Files, Teams and Exchange](Cloud-Application-Security.md)

Needs Defender for Cloud Apps, and in one query the sign-in log.

| Query | What it finds |
|---|---|
| [A large download](Cloud-Application-Security.md#a-large-download) | Fifty downloads, or twenty documents, by one person within an hour. |
| [Sharing with outsiders](Cloud-Application-Security.md#sharing-with-outsiders) | What one person shared with people outside within four hours: three links that open for anyone, more than ten documents, or more than twenty-five shares of any kind. |
| [Ransomware in shared files](Cloud-Application-Security.md#ransomware-in-shared-files) | Within half an hour, five files with an ending such as .locked or a name such as how_to_decrypt, or twenty renames. |
| [Files leaving by way of Teams](Cloud-Application-Security.md#files-leaving-by-way-of-teams) | Five files or more that one person gave to people outside within two hours by way of a chat in Teams. |
| [Guests in Teams](Cloud-Application-Security.md#guests-in-teams) | Five guests, three new teams or ten such actions by one person within four hours. |
| [Forwarding and transport rules](Cloud-Application-Security.md#forwarding-and-transport-rules) | An inbox rule, a setting of a mailbox or a transport rule that sends mail out. A transport rule applies to the whole organisation, so it scores higher. |
| [Access to someone else’s mailbox](Cloud-Application-Security.md#access-to-someone-elses-mailbox) | Full access, or the right to send in another person’s name, given on a mailbox. The mailbox of an executive counts for more. |
| [Today against the last month](Cloud-Application-Security.md#today-against-the-last-month) | Each person’s day compared with their twenty-nine days before: volume, new apps, new countries, addresses, deletions and exports, and work at night. |
| [Around the DLP policy](Cloud-Application-Security.md#around-the-dlp-policy) | Archives, very long names, names such as copy or temp, and outside recipients, many times within two hours. These are the ways people try when a DLP policy stands in the way. |
| [Power BI, Power Apps and Power Automate](Cloud-Application-Security.md#power-bi-power-apps-and-power-automate) | Exported reports, and flows made or changed that use a connector to the outside such as HTTP or SQL, by one person within four hours, scored together. |
| [One line for each person](Cloud-Application-Security.md#one-line-for-each-person) | Downloads, shares with outsiders, guests, mailbox rules and exports in one day, counted for each person across all the services. Ten bring the person into the list. |
| [Busy in SharePoint](Cloud-Application-Security.md#busy-in-sharepoint) | Anyone with more than ten downloads or shares within ten minutes, in the last hour. Short and quick, and a good first query. |

### [Threats to the region](MENA-Regional-Threats.md)

Needs Defender for Endpoint and Defender for Office 365.

| Query | What it finds |
|---|---|
| [MuddyWater](MENA-Regional-Threats.md#muddywater) | Hidden or encoded PowerShell, scripts with ordinary names under AppData, the names of the group’s tools, or a connection to an address from the CISA advisory on the group. |
| [APT33](MENA-Regional-Threats.md#apt33) | The names of the group’s tools, DNS used as a tunnel, `certutil` that decodes a file, a run key, an Office program that starts a shell, or a connection to a domain from the report of 2017 on the group. |
| [Mail to government bodies](MENA-Regional-Threats.md#mail-to-government-bodies) | Mail from outside to government addresses in eight countries with a subject such as account verification or budget approval, or a risky attachment. |
| [Energy and industrial machines](MENA-Regional-Threats.md#energy-and-industrial-machines) | A machine named after SCADA, a PLC or a refinery, or running WinCC, FactoryTalk or Citect, that connects to a public address on an unusual port, looks around the network or copies and packs files. |
| [Mail to banks](MENA-Regional-Threats.md#mail-to-banks) | Mail to a bank from an address outside such as swift@ or treasury@, about a transfer, a KYC update or a circular, with the number of its links on much abused endings. |
| [Agent Tesla](MENA-Regional-Threats.md#agent-tesla) | Programs with throwaway names that run from Temp or AppData, files such as passwords.txt under Roaming, and a run key that starts one of them, with the number of connections that programs in those folders made to mail and FTP ports. |
| [Lokibot](MENA-Regional-Threats.md#lokibot) | A command that closes the browser, or reads its profile, the Wi-Fi keys, the stored Windows passwords or a wallet, with the number of files such as cookies.txt on the same machine. |
| [Telecom machines](MENA-Regional-Threats.md#telecom-machines) | A sign-in over the network to a telecom machine or account, where more than five commands name SS7, Diameter, subscribers or billing. |
| [Lures from the news](MENA-Regional-Threats.md#lures-from-the-news) | Mail from outside with a subject about a country, a summit or oil prices, or a sender who claims to be an embassy or a news agency, with the number of short or file sharing links. Those with the most links come first. |
| [Your own list of addresses](MENA-Regional-Threats.md#your-own-list-of-addresses) | Any connection to an address on a list that you keep at the top of the query. |
| [A list kept in MISP](MENA-Regional-Threats.md#a-list-kept-in-misp) | The same, with the list read from a text file that you export from a MISP server. |

### On their own

| File | What it finds |
|---|---|
| [anomalous-snippingtoolexe-network-activity---snipping-tool-ntlm-leak.kql](anomalous-snippingtoolexe-network-activity---snipping-tool-ntlm-leak.kql) | The Windows Snipping Tool connecting to a public address that does not belong to Microsoft, as in CVE-2026-33829, which gave the password hash of a person to the server at the other end. |
| [kuwait-civil-id-exposure-detection.kql](kuwait-civil-id-exposure-detection.kql) | Twelve digits in the shape of a Kuwaiti Civil ID, in a command line, a device event or the subject of a message. |
| [potential-atm-jackpotting-activity.kql](potential-atm-jackpotting-activity.kql) | The first query of the banking list, ready to paste. |

## Turn one into a rule

Defender can run a query by itself and raise an alert. For that Microsoft asks that it return `Timestamp` and `ReportId` from the same event, `DeviceId` too when it reads the tables of machines, and a column that names the machine, the account or the mailbox. The Snipping Tool query returns them. The others do not yet: add the columns to the `project` line, and where a query ends in `summarize` write this at its start:

```kql
| summarize (Timestamp, ReportId) = arg_max(Timestamp, ReportId), count() by DeviceId
```

Making a rule needs the Security Administrator role, or the permission Security settings (manage) in Defender. A rule that reads the Entra logs also needs Microsoft Sentinel Contributor on the workspace. An analytics rule in Sentinel does not ask for `ReportId`.

## From PowerShell

[PowerShell-Automation.md](PowerShell-Automation.md) has two short scripts for Microsoft Graph.

| Script | What it does | Permission |
|---|---|---|
| `Test-HuntingQueries.ps1` | Runs every query of a file and writes down how long each took, how many rows came back and what failed | `ThreatHunting.Read.All` |
| `Manage-DefenderQueries.ps1` | Lists your detection rules, saves them to a file and switches them on or off | `CustomDetection.Read.All`, and `CustomDetection.ReadWrite.All` to switch |

## Before you trust an answer

- A query that finds nothing does not prove that nothing happened. Try it on something you know is there, for example a file you shared yourself.
- Malware seldom writes its own name in a command line. When a query lists both names and behaviour, the behaviour is worth more.
- Scores and thresholds are a starting point. Run a query for a week, see what is normal in your place, then move the numbers.
- Every table and column was compared with Microsoft's documentation in December 2026, and every query was read with Microsoft's KQL parser. They were not run on a live tenant for this, so your first run is the real test.

To send a query or a correction, see [CONTRIBUTING.md](CONTRIBUTING.md).

<!-- about -->
## The author and the book

<a href="https://cyberingulf.3li.info/"><img src="about/books-en.webp" width="360" align="right" alt="The two books standing side by side, the English textbook in front and the Arabic reference behind it"></a>

M365-Defender-Hunting is by [Ali AlEnezi](https://3li.info), a senior security architect in Kuwait who leads security architecture at one of the largest financial institutions in the country and chairs cybersecurity risk committees in the financial sector in Kuwait and the Arabian Gulf.

Its information is used to update his textbook, [Cybersecurity in the Gulf](https://cyberingulf.3li.info/). These queries show what Exercise 19.1 asks for, a technique with its data source and its detection logic, and they change when Microsoft changes a table or a new technique appears. It adds:

- What ATMs, payment terminals and SWIFT servers show in the logs, although the payments themselves do not appear there (chapter 17, Financial Services Security)
- Written hunts, each with its hypothesis, its data source and a known technique (chapter 19, Security Operations, Threat Intelligence and Incident Response)
- Mistakes that bring an empty answer from a query that looks right, such as comparing minutes with hours or an address with a range (chapter 19, Security Operations, Threat Intelligence and Incident Response)

<br clear="both">

<div dir="rtl">

## عن الأداة والكتاب

<a href="https://gulfcyber.3li.info/"><img src="about/books-ar.webp" width="360" align="left" alt="الكتابان واقفان جنبا إلى جنب، المرجع العربي في الأمام والكتاب الإنجليزي خلفه"></a>

ستة وخمسون استعلاما بلغة KQL يبحث بها المحلل عن أثر الهجوم في سجلات Microsoft Defender وMicrosoft Sentinel، من أجهزة الصراف والبريد إلى تسجيل الدخول والملفات المشتركة.

الأداة من إعداد [علي العنزي](https://3li.info)، وهو مهندس وقيادي في أمن المعلومات يقود هندسة الأمن في إحدى كبرى المؤسسات المالية في الكويت، ويرأس لجانا لمخاطر الأمن السيبراني في القطاع المالي في الكويت والخليج العربي.

تستخدم معلومات الأداة في تحديث كتابه [«المرجع الخليجي الشامل في الأمن السيبراني»](https://gulfcyber.3li.info/).

يطلب تمرين الصيد في فصل المراقبة فرضية والبيانات التي تختبرها، وهذه الاستعلامات حلول مكتوبة له تتغير كلما غيرت مايكروسوفت جدولا أو ظهر أسلوب هجوم جديد.

- ما يظهر في سجلات أجهزة الصراف ونقاط البيع وخوادم SWIFT، مع أن المعاملات نفسها لا تظهر فيها (الفصل 8، أمن الأنظمة ونقاط النهاية)
- استعلامات صيد مكتوبة، لكل منها فرضية ومصدر بيانات وأسلوب هجوم معروف (الفصل 14، مراقبة الأمن والعمليات الأمنية)
- أخطاء تعيد الاستعلام فارغا وهو يبدو سليما، كأن تقارن دقائق بساعات أو عنوانا بنطاق (الفصل 14، مراقبة الأمن والعمليات الأمنية)

<br clear="both">

</div>
<!-- /about -->

## License

MIT, see [LICENSE](LICENSE).
