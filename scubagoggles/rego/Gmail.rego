package gmail

import future.keywords
import data.utils
import data.utils.GetFriendlyEnabledValue

GmailEnabled(orgunit) := utils.AppEnabled(input.policies, "gmail", orgunit)

Format(Array) := format_int(count(Array), 10)

Description(String1, String2, String3) := trim(concat("", [String1, concat("", [String2, String3]), "."]), " ")

ReportDetailsArray(Status, _, _) :=  Detail if {
    Status == true
    Detail := "Requirement met."
}

ReportDetailsArray(Status, Array1, Array2) := Detail if {
	Status == false
    Fraction := concat(" of ", [Format(Array1), Format(Array2)])
	String := concat(", ", Array1)
    Detail := Description(Fraction, " agency domain(s) found in violation: ", String)
}
#Default Non-existant Domain SPF Status Message
default NXDomain := "Domain does not exist."

NeedleInHaystack(Pattern, Haystack) := true if {
    matches := regex.find_all_string_submatch_n(Pattern, Haystack, -1)
    count(matches) > 0
}

SpfStatusDetailsBuilder(dnsresponse) := NXDomain if {
    some log_item in dnsresponse.log
    NeedleInHaystack(`(?i)NXDomain`, log_item.query_result)
} else := "Exceptions other than non-existant domain (NXDOMAIN) returned." if {
    some log_item in dnsresponse.log
    NeedleInHaystack(`exception`, log_item.query_result)
} else := "Domain has no SPF record." if {
    some log_item in dnsresponse.log
    NeedleInHaystack(`(?i)no\s+SPF\s+records`, log_item.query_result)
} else := "Domain exists but no answers returned." if {
    count(dnsresponse.rdata) == 0
} else := "More than one record found." if {
    count(dnsresponse.rdata) > 1
} else := "SPF record found, but it does not hardfail (\"-all\") or redirect to one that does."

SpfStatusQueryNameBuilder(dnsresponse) := DomainName if {
    some item in dnsresponse
    is_string(item)
    DomainName := item
} else := LogItem if {
   some log_item in dnsresponse.log
   LogItem := log_item.query_name
}

QueryResultBuilder(DNSResponse) := SpfStatusDetailsBuilder(DNSResponse)

QueryNameBuilder(DNSResponse) := SpfStatusQueryNameBuilder(DNSResponse)

BaseDomains := {Domain | some Domain in input.domains}
AliasDomains := {Alias | some Alias in input.alias_domains}
AllDomains := BaseDomains | AliasDomains

LogEvents := utils.GetEvents("gmail_logs")

# Link used for SPF, DKIM, and DMARC related logs
DNSLink := "<a href=\"#dns-logs\">View DNS logs</a> for more details."

###############
# GWS.GMAIL.1 #
###############

#
# Baseline GWS.GMAIL.1.1
#--

GmailId1_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.1.1")

NonComplianceMessage1_1(value) := sprintf("Mail delegation is %s", [value])

NonCompliantOUs1_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1(GetFriendlyEnabledValue(mailDelegation))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    mailDelegation := settings.gmail_mail_delegation.enableMailDelegation
    mailDelegation
}

tests contains {
    "PolicyId": GmailId1_1,
    "Prerequisites": [
        "policy/gmail_mail_delegation.enableMailDelegation",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs1_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs1_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs1_1) == 0
}
#--

###############
# GWS.GMAIL.2 #
###############

#
# Baseline GWS.GMAIL.2.1
#--

GmailId2_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.2.1")

# Not applicable at OU or Group level
DomainsWithDkim contains DkimRecord.domain if {
    some DkimRecord in input.dkim_records
    some Rdata in DkimRecord.rdata
    ValidDkimRecord(Rdata)
}

# Split a DKIM TXT record into [tag, value] pairs. RFC 6376 section 3.2
# allows optional whitespace around the tag name, "=", and value, so trim
# it off. Parts without an "=" are not tags and are dropped.
DkimTags(Rdata) := [Pair |
    some Part in split(Rdata, ";")
    Parts := split(Part, "=")
    count(Parts) > 1
    Tag := trim_space(Parts[0])
    Tag != ""
    Value := trim_space(concat("=", array.slice(Parts, 1, count(Parts))))
    Pair := [Tag, Value]
]

# The set of values for the given tag; empty if the tag is absent.
DkimTagValues(Tags, Name) := {Pair[1] |
    some Pair in Tags
    Pair[0] == Name
}

# A DKIM record satisfies the policy only if it publishes a usable key (RFC 6376
# section 3.6.1): "p" must be non-empty (an empty value revokes the key) and the
# "t" flags must not include "y" (testing mode). The "v" tag is optional, but
# when present it must be "DKIM1", which rejects other record types such as
# DMARC records returned by a wildcard DNS entry.
ValidDkimRecord(Rdata) := true if {
    Tags := DkimTags(Rdata)
    count(DkimTagValues(Tags, "v") - {"DKIM1"}) == 0
    count(DkimTagValues(Tags, "p") - {""}) > 0
    Flags := {trim_space(Flag) |
        some Value in DkimTagValues(Tags, "t")
        some Flag in split(Value, ":")
    }
    not "y" in Flags
} else := false

tests contains {
    "PolicyId": GmailId2_1,
    "Prerequisites": ["directory/v1/domains/list", "get_dkim_records"],
    "Criticality": "Should",
    "ReportDetails": concat(" ", [ReportDetailsArray(Status, DomainsWithoutDkim, BaseDomains), DNSLink]),
    "ActualValue": input.dkim_records,
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    DomainsWithoutDkim := BaseDomains - DomainsWithDkim
    Status := count(DomainsWithoutDkim) == 0
}
#--

###############
# GWS.GMAIL.3 #
###############

#
# Baseline GWS.GMAIL.3.1
#--
GmailId3_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.3.1")

SpfDetails(dnsResponse) := sprintf("<li>\n  %s: %s\n</li>\n",
                                   [QueryNameBuilder(dnsResponse),
                                    QueryResultBuilder(dnsResponse)])

# Loop through domains and save the details for domains without proper SPF records
DomainsWithoutSpf contains details if {
    some DNSResponse in input.spf_records
    count(DNSResponse.rdata) == 0
    details := SpfDetails(DNSResponse)
}

DomainsWithoutSpf contains details if {
    some DNSResponse in input.spf_records
    count(DNSResponse.rdata) > 1
    details := SpfDetails(DNSResponse)
}

DomainsWithoutSpf contains details if {
    some DNSResponse in input.spf_records
    count(DNSResponse.rdata) == 1
    spfRecord := DNSResponse.rdata[0]
    not endswith(spfRecord, "-all")
    not contains(spfRecord, "redirect")
    details := SpfDetails(DNSResponse)
}

# SPF Status Message
SpfStatusMessage := Message if {
    count(DomainsWithoutSpf) == 0
    Message := "Requirement met. "
} else := concat("", [
    format_int(count(DomainsWithoutSpf), 10),
    " failing domain(s): ",
    "<ul id=\"spf-domains\">",
    concat("", DomainsWithoutSpf),
    "</ul>"
])

tests contains {
    "PolicyId": GmailId3_1,
    "Prerequisites": ["directory/v1/domains/list", "get_spf_records"],
    "Criticality": "Shall",
    "ReportDetails": concat(" ", [SpfStatusMessage, DNSLink]),
    "ActualValue": DomainsWithoutSpf,
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(DomainsWithoutSpf) == 0
}
#--

###############
# GWS.GMAIL.4 #
###############

#
# Baseline GWS.GMAIL.4.1
#--

GmailId4_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.4.1")

# Not applicable at OU or Group level
DomainsWithDmarc contains DmarcRecord.domain if {
    some DmarcRecord in input.dmarc_records
    ValidAnswers := [Answer | some Answer in DmarcRecord.rdata; startswith(Answer, "v=DMARC1;")]
    count(ValidAnswers) == 1
}

DomainsWithMultipleDmarc contains DmarcRecord.domain if {
    some DmarcRecord in input.dmarc_records
    ValidAnswers := [Answer | some Answer in DmarcRecord.rdata; startswith(Answer, "v=DMARC1;")]
    count(ValidAnswers) > 1
}

MultiDmarcWarning := " " if { count(DomainsWithMultipleDmarc) == 0 }
MultiDmarcWarning := Warning if {
    count(DomainsWithMultipleDmarc) > 0
    Warning := concat("", [
        " ",
        format_int(count(DomainsWithMultipleDmarc), 10),
        " domain(s) have multiple DMARC records and will fail the policy check: ",
        concat(", ", DomainsWithMultipleDmarc),
        ". DMARC records should only have one record according to RFC 7489. "
    ])
}

tests contains {
    "PolicyId": GmailId4_1,
    "Prerequisites": [
        "directory/v1/domains/list",
        "directory/reference/rest/v1/domainAliases/list",
        "get_dmarc_records"
    ],
    "Criticality": "Shall",
    "ReportDetails": concat("", [
        ReportDetailsArray(Status, DomainsWithoutDmarc, AllDomains),
        MultiDmarcWarning,
        DNSLink]),
    "ActualValue": input.dmarc_records,
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    DomainsWithoutDmarc := AllDomains - DomainsWithDmarc
    Status := count(DomainsWithoutDmarc) == 0
}
#--

#
# Baseline GWS.GMAIL.4.2
#--

GmailId4_2 := utils.PolicyIdWithSuffix("GWS.GMAIL.4.2")

# Some quirks about DMARC policies:
# - If the DMARC record is published at the author domain (i.e., the domain that sent the email) then
#   we need to look at the "p" tag.
# - If the DMARC record is published at a parent domain (i.e., if "a.b.example.com" is the author
#   domain, the parent domains are b.example.com, example.com, and com), the we need to first
#   the "sp" tag. If there is no "sp", in that case we fall back to the "p" tag, if present.
#
# We can determine if we got the DMARC record from the author domain by looking at the "log" entries.
# If the author domain published it, the final query name from the log will be equal to "_dmarc" +
# the domain name.

StandarizeDmarcRecord(RecordContents) := Standardized if {
    # Per the RFC spec, the equals sign and semicolon deliminators can be surounded by 0 or more
    # space or horizontal tab characters on either side (see
    # https://www.rfc-editor.org/info/rfc9989/#section-4.8). Strip out those characters to
    # ensure consistent parsing.
    StandardizedEquals := regex.replace(RecordContents, `[ \t]*=[ \t]*`, "=")
    StandardizedSemicolon := regex.replace(StandardizedEquals, `[ \t]*;[ \t]*`, ";")
    # The final semicolon is optional but our logic below counts on it being there, so append a
    # semicolon. This will result in double semicolons in some cases, but that will not mess up the
    # Rego check.
    Standardized := concat("", [StandardizedSemicolon, ";"])
}

AuthorDomainCompliant(DmarcRecord) := true if {
    FinalQname := DmarcRecord.log[count(DmarcRecord.log)-1].query_name
    FinalQname == concat("", ["_dmarc.", DmarcRecord.domain])
    some Rdata in DmarcRecord.rdata
    contains(StandarizeDmarcRecord(Rdata), ";p=reject;")
} else := false

ParentDomainCompliant(DmarcRecord) := true if {
    FinalQname := DmarcRecord.log[count(DmarcRecord.log)-1].query_name
    FinalQname != concat("", ["_dmarc.", DmarcRecord.domain])
    some Rdata in DmarcRecord.rdata
    contains(StandarizeDmarcRecord(Rdata), ";sp=reject;")
} else := true if {
    FinalQname := DmarcRecord.log[count(DmarcRecord.log)-1].query_name
    FinalQname != concat("", ["_dmarc.", DmarcRecord.domain])
    some Rdata in DmarcRecord.rdata
    not contains(StandarizeDmarcRecord(Rdata), ";sp=")
    contains(StandarizeDmarcRecord(Rdata), ";p=reject;")
} else := false

DomainsWithPreject contains DmarcRecord.domain if {
    some DmarcRecord in input.dmarc_records
    Conditions := {
        AuthorDomainCompliant(DmarcRecord),
        ParentDomainCompliant(DmarcRecord)
    }
    # Pass if either of the above conditions are true
    true in Conditions
    DmarcRecord.domain in DomainsWithDmarc
}

tests contains {
    "PolicyId": GmailId4_2,
    "Prerequisites": ["directory/v1/domains/list", "get_dmarc_records"],
    "Criticality": "Shall",
    "ReportDetails": concat("", [
        ReportDetailsArray(Status, DomainsWithoutPreject, AllDomains),
        MultiDmarcWarning,
        DNSLink
    ]),
    "ActualValue": input.dmarc_records,
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    DomainsWithoutPreject := AllDomains - DomainsWithPreject
    Status := count(DomainsWithoutPreject) == 0
}
#--

#
# Baseline GWS.GMAIL.4.3
#--

GmailId4_3 := utils.PolicyIdWithSuffix("GWS.GMAIL.4.3")

# Not applicable at OU or Group level
DomainsWithDHSContact contains DmarcRecord.domain if {
    some DmarcRecord in input.dmarc_records
    some Rdata in DmarcRecord.rdata
    contains(Rdata, "mailto:reports@dmarc.cyber.dhs.gov")
    DmarcRecord.domain in DomainsWithDmarc
}

tests contains {
    "PolicyId": GmailId4_3,
    "Prerequisites": ["directory/v1/domains/list", "get_dmarc_records"],
    "Criticality": "Shall",
    "ReportDetails": concat("", [
        ReportDetailsArray(Status, DomainsWithoutDHSContact, AllDomains),
        MultiDmarcWarning,
        DNSLink
    ]),
    "ActualValue": input.dmarc_records,
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    DomainsWithoutDHSContact := AllDomains - DomainsWithDHSContact
    Status := count(DomainsWithoutDHSContact) == 0
}
#--

#
# Baseline GWS.GMAIL.4.4
#--

GmailId4_4 := utils.PolicyIdWithSuffix("GWS.GMAIL.4.4")

# Not applicable at OU or Group level
DomainsWithAgencyContact contains DmarcRecord.domain if {
    some DmarcRecord in input.dmarc_records
    some Rdata in DmarcRecord.rdata
    DmarcRecord.domain in DomainsWithDmarc

    # splits the DMARC record into semicolon-separated tags
    parts := [trim(part, " ") |
        some part in split(Rdata, ";")
        trim(part, " ") != ""
    ]

    # collects any DMARC record tag with "rua="
    ruaParts := [part |
        some part in parts
        startswith(lower(part), "rua=")
    ]

    # collects any DMARC record tag with "ruf="
    rufParts := [part |
        some part in parts
        startswith(lower(part), "ruf=")
    ]

    # requires exactly 1 rua and 1 ruf field per DMARC record
    count(ruaParts) == 1
    count(rufParts) == 1

    # takes each "rua=" tag and splits them on each comma
    # then only keeps a record that starts with "mailto:"
    ruaAddrs := [addr |
        some part in ruaParts
        values := split(split(part, "=")[1], ",")
        some addr in values
        startswith(lower(trim(addr, " ")), "mailto:")
    ]

    # takes each "ruf=" tag and splits them on each comma
    # then only keeps a record that starts with "mailto:"
    rufAddrs := [addr |
        some part in rufParts
        values := split(split(part, "=")[1], ",")
        some addr in values
        startswith(lower(trim(addr, " ")), "mailto:")
    ]

    # requires >= 2 rua tags that are correctly formed
    # requires >= 1 ruf tag that is correctly formed
    count(ruaAddrs) >= 2
    count(rufAddrs) >= 1
}

tests contains {
    "PolicyId": GmailId4_4,
    "Prerequisites": ["directory/v1/domains/list", "get_dmarc_records"],
    "Criticality": "Should",
    "ReportDetails": concat("", [
        ReportDetailsArray(Status, DomainsWithoutAgencyContact, AllDomains),
        MultiDmarcWarning,
        DNSLink
    ]),
    "ActualValue": input.dmarc_records,
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    DomainsWithoutAgencyContact := AllDomains - DomainsWithAgencyContact
    Status := count(DomainsWithoutAgencyContact) == 0
}
#--

###############
# GWS.GMAIL.5 #
###############

#
# Baseline GWS.GMAIL.5.1
#--

GmailId5_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.5.1")

# The following prefix applies to the next 2 baselines and is used to keep
# string length from getting too long.
ProtectionEncryptAttPrefix := "Protection against encrypted attachments"
NonComplianceMessage5_1(value) := sprintf("%s from untrusted senders is set to: %s",
                                          [ProtectionEncryptAttPrefix, value])

NonCompliantOUs5_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_1(GetFriendlyEnabledValue(noEncrypt))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    noEncrypt := settings.gmail_email_attachment_safety.enableEncryptedAttachmentProtection
    noEncrypt != true
}

tests contains {
    "PolicyId": GmailId5_1,
    "Prerequisites": [
        "policy/gmail_email_attachment_safety.enableEncryptedAttachmentProtection",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs5_1) == 0
}
#--

#
# Baseline GWS.GMAIL.5.2
#--

GmailId5_2 := utils.PolicyIdWithSuffix("GWS.GMAIL.5.2")

NonComplianceMessage5_2(value) := sprintf("%s with scripts from untrusted senders is set to: %s",
                                          [ProtectionEncryptAttPrefix, value])

NonCompliantOUs5_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_2(GetFriendlyEnabledValue(noEncrypt))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    noEncrypt := settings.gmail_email_attachment_safety.enableAttachmentWithScriptsProtection
    noEncrypt != true
}

tests contains {
    "PolicyId": GmailId5_2,
    "Prerequisites": [
        "policy/gmail_email_attachment_safety.enableAttachmentWithScriptsProtection",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs5_2) == 0
}
#--

#
# Baseline GWS.GMAIL.5.3
#--

GmailId5_3 := utils.PolicyIdWithSuffix("GWS.GMAIL.5.3")

NonComplianceMessage5_3(value) := sprintf("Protection against anomalous attachment types in emails is set to: %s",
                                          [value])

NonCompliantOUs5_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_3(GetFriendlyEnabledValue(protectAtt))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    protectAtt := settings.gmail_email_attachment_safety.enableAnomalousAttachmentProtection
    protectAtt != true
}

tests contains {
    "PolicyId": GmailId5_3,
    "Prerequisites": [
        "policy/gmail_email_attachment_safety.enableAnomalousAttachmentProtection",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_3, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_3},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs5_3) == 0
}
#--

#
# Baseline GWS.GMAIL.5.4
#--

GmailId5_4 := utils.PolicyIdWithSuffix("GWS.GMAIL.5.4")

NonComplianceMessage5_4(value) := sprintf("Automatically enables all future added settings is set to: %s",
                                          [value])

NonCompliantOUs5_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_4(GetFriendlyEnabledValue(futureAtt))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    futureAtt := settings.gmail_email_attachment_safety.applyFutureRecommendedSettingsAutomatically
    futureAtt != true
}

tests contains {
    "PolicyId": GmailId5_4,
    "Prerequisites": [
        "policy/gmail_email_attachment_safety.applyFutureRecommendedSettingsAutomatically",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_4, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_4},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs5_4) == 0
}
#--

#
# Baseline GWS.GMAIL.5.5
#--

GmailId5_5 := utils.PolicyIdWithSuffix("GWS.GMAIL.5.5")

NonComplianceMessage5_5(types) := sprintf("%s attachment emails not removed from inbox",
                                          [concat(", ", sort(types))])

AttachConfigs := [
	{"type": "anomalous type",
	 "setting": "anomalousAttachmentProtectionConsequence"},
	{"type": "encrypted",
	 "setting": "encryptedAttachmentProtectionConsequence"},
	{"type": "scripts",
	 "setting": "attachmentWithScriptsProtectionConsequence"}
]

NonCompliantOUs5_5 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_5(types)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    types := [config.type |
        some config in AttachConfigs
        consequence = settings.gmail_email_attachment_safety[config.setting]
        not consequence in ["SPAM_FOLDER", "QUARANTINE"]
    ]
    count(types) > 0
}

tests contains {
    "PolicyId": GmailId5_5,
     "Prerequisites": [
        "policy/gmail_email_attachment_safety.anomalousAttachmentProtectionConsequence",
		"policy/gmail_email_attachment_safety.encryptedAttachmentProtectionConsequence",
		"policy/gmail_email_attachment_safety.attachmentWithScriptsProtectionConsequence",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_5, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_5},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs5_5) == 0
}
#--


###############
# GWS.GMAIL.6 #
###############

#
# Baseline GWS.GMAIL.6.1
#--

GmailId6_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.6.1")

NonComplianceMessage6_1(value) := sprintf("Identify links behind shortened URLs is: %s",
                                          [value])

NonCompliantOUs6_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage6_1(GetFriendlyEnabledValue(shortLinks))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    shortLinks := settings.gmail_links_and_external_images.enableShortenerScanning
    shortLinks != true
}

tests contains {
    "PolicyId": GmailId6_1,
    "Prerequisites": [
        "policy/gmail_links_and_external_images.enableShortenerScanning",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs6_1) == 0
}
#--

#
# Baseline GWS.GMAIL.6.2
#--

GmailId6_2 := utils.PolicyIdWithSuffix("GWS.GMAIL.6.2")

NonComplianceMessage6_2(value) := sprintf("Scan linked images is: %s",
                                          [value])

NonCompliantOUs6_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage6_2(GetFriendlyEnabledValue(scanImages))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    scanImages := settings.gmail_links_and_external_images.enableExternalImageScanning
    scanImages != true
}

tests contains {
    "PolicyId": GmailId6_2,
    "Prerequisites": [
        "policy/gmail_links_and_external_images.enableExternalImageScanning",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs6_2) == 0
}
#--

#
# Baseline GWS.GMAIL.6.3
#--

GmailId6_3 := utils.PolicyIdWithSuffix("GWS.GMAIL.6.3")

NonComplianceMessage6_3(value) := sprintf("Show warning prompt for click on links to untrusted domains is: %s",
                                          [value])

NonCompliantOUs6_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage6_3(GetFriendlyEnabledValue(warnEnabled))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    warnEnabled := settings.gmail_links_and_external_images.enableAggressiveWarningsOnUntrustedLinks
    warnEnabled != true
}

tests contains {
    "PolicyId": GmailId6_3,
    "Prerequisites": [
        "policy/gmail_links_and_external_images.enableAggressiveWarningsOnUntrustedLinks",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_3, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_3},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs6_3) == 0
}
#--

#
# Baseline GWS.GMAIL.6.4
#--

GmailId6_4 := utils.PolicyIdWithSuffix("GWS.GMAIL.6.4")

NonComplianceMessage6_4(value) := sprintf("Apply future recommended settings automatically is: %s",
                                          [value])

NonCompliantOUs6_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage6_4(GetFriendlyEnabledValue(applyFuture))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    applyFuture := settings.gmail_links_and_external_images.applyFutureSettingsAutomatically
    applyFuture != true
}

tests contains {
    "PolicyId": GmailId6_4,
    "Prerequisites": [
        "policy/gmail_links_and_external_images.applyFutureSettingsAutomatically",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_4, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_4},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs6_4) == 0
}
#--


###############
# GWS.GMAIL.7 #
###############

#
# Baseline GWS.GMAIL.7.1
#--

GmailId7_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.1")

NonComplianceMessage7_1(value) := sprintf("Protect against domain spoofing using similar domain names is set to: %s",
                                          [value])

NonCompliantOUs7_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_1(GetFriendlyEnabledValue(spoofProtect))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    spoofProtect := settings.gmail_spoofing_and_authentication.detectDomainNameSpoofing
    spoofProtect != true
}

tests contains {
    "PolicyId": GmailId7_1,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.detectDomainNameSpoofing",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_1) == 0
}
#--

#
# Baseline GWS.GMAIL.7.2
#--

GmailId7_2 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.2")

NonComplianceMessage7_2(value) := sprintf("Protect against spoofing of employee names is set to: %s",
                                          [value])

NonCompliantOUs7_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_2(GetFriendlyEnabledValue(spoofProtect))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    spoofProtect := settings.gmail_spoofing_and_authentication.detectEmployeeNameSpoofing
    spoofProtect != true
}

tests contains {
    "PolicyId": GmailId7_2,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.detectEmployeeNameSpoofing",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_2) == 0
}
#--

#
# Baseline GWS.GMAIL.7.3
#--

GmailId7_3 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.3")

NonComplianceMessage7_3(value) := sprintf("Protect against inbound emails spoofing your domain is set to: %s",
                                          [value])

NonCompliantOUs7_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_3(GetFriendlyEnabledValue(spoofProtect))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    spoofProtect := settings.gmail_spoofing_and_authentication.detectDomainSpoofingFromUnauthenticatedSenders
    spoofProtect != true
}

tests contains {
    "PolicyId": GmailId7_3,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.detectDomainSpoofingFromUnauthenticatedSenders",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_3, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_3},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_3) == 0
}
#--

#
# Baseline GWS.GMAIL.7.4
#--

GmailId7_4 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.4")

NonComplianceMessage7_4(value) := sprintf("Protect against any unauthenticated emails is set to: %s",
                                          [value])

NonCompliantOUs7_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_4(GetFriendlyEnabledValue(unauthEmail))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    unauthEmail := settings.gmail_spoofing_and_authentication.detectUnauthenticatedEmails
    unauthEmail != true
}

tests contains {
    "PolicyId": GmailId7_4,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.detectUnauthenticatedEmails",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_4, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_4},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_4) == 0
}
#--

#
# Baseline GWS.GMAIL.7.5
#--

GmailId7_5 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.5")

NonComplianceMessage7_5(value) := sprintf("Protect your Groups from inbound emails spoofing your domain is set to: %s",
                                          [value])

NonComplianceMessage7_5Visibility(value) := sprintf("Protect your Groups from inbound emails spoofing your domain applies to: %s",
                                                    [value])

FriendlyGroupsVisibility7_5(value) := "all groups" if {
    value == "ALL_GROUPS"
} else := "only private groups" if {
    value == "PRIVATE_GROUPS_ONLY"
} else := value

NonCompliantOUs7_5 contains {
    "Name": OU,
    "Value": concat("; ", problems)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    spoofSettings := settings.gmail_spoofing_and_authentication
    problems := array.concat(
        [NonComplianceMessage7_5(GetFriendlyEnabledValue(spoofSettings.detectGroupsSpoofing)) |
            spoofSettings.detectGroupsSpoofing != true],
        [NonComplianceMessage7_5Visibility(
            FriendlyGroupsVisibility7_5(spoofSettings.groupsSpoofingVisibilityType)) |
            spoofSettings.groupsSpoofingVisibilityType != "ALL_GROUPS"]
    )
    count(problems) > 0
}

tests contains {
    "PolicyId": GmailId7_5,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.detectGroupsSpoofing",
        "policy/gmail_spoofing_and_authentication.groupsSpoofingVisibilityType",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_5, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_5},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_5) == 0
}
#--

#
# Baseline GWS.GMAIL.7.6
#--

GmailId7_6 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.6")

NonComplianceMessage7_6(types) := sprintf("%s spoof emails not removed from inbox",
                                          [concat(", ", sort(types))])

SpoofConfigs := [
	{"type": "domain", "setting": "domainSpoofingConsequence"},
	{"type": "domain name", "setting": "domainNameSpoofingConsequence"},
	{"type": "employee name", "setting": "employeeNameSpoofingConsequence"},
	{"type": "groups", "setting": "groupsSpoofingConsequence"},
	{"type": "unauthenticated", "setting": "unauthenticatedEmailConsequence"}
]

NonCompliantOUs7_6 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_6(types)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    types := [config.type |
        some config in SpoofConfigs
        consequence = settings.gmail_spoofing_and_authentication[config.setting]
        not consequence in ["SPAM_FOLDER", "QUARANTINE"]
    ]
    count(types) > 0
}

tests contains {
    "PolicyId": GmailId7_6,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.domainSpoofingConsequence",
		"policy/gmail_spoofing_and_authentication.domainNameSpoofingConsequence",
		"policy/gmail_spoofing_and_authentication.employeeNameSpoofingConsequence",
		"policy/gmail_spoofing_and_authentication.groupsSpoofingConsequence",
		"policy/gmail_spoofing_and_authentication.unauthenticatedEmailConsequence",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_6, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_6},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_6) == 0
}
#--

#
# Baseline GWS.GMAIL.7.7
#--

GmailId7_7 := utils.PolicyIdWithSuffix("GWS.GMAIL.7.7")

NonComplianceMessage7_7(value) := sprintf("Automatically enable all future added settings is set to: %s",
                                          [value])

NonCompliantOUs7_7 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_7(GetFriendlyEnabledValue(applyFuture))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    applyFuture := settings.gmail_spoofing_and_authentication.applyFutureSettingsAutomatically
    applyFuture != true
}

tests contains {
    "PolicyId": GmailId7_7,
    "Prerequisites": [
        "policy/gmail_spoofing_and_authentication.applyFutureSettingsAutomatically",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_7, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_7},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs7_7) == 0
}
#--


###############
# GWS.GMAIL.8 #
###############

#
# Baseline GWS.GMAIL.8.1
#--

GmailId8_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.8.1")

NonComplianceMessage8_1(value) := sprintf("User email uploads is %s", [value])

NonCompliantOUs8_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage8_1(GetFriendlyEnabledValue(emailUploads))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    emailUploads := settings.gmail_user_email_uploads.enableMailAndContactsImport
    emailUploads
}

tests contains {
    "PolicyId": GmailId8_1,
    "Prerequisites": [
        "policy/gmail_user_email_uploads.enableMailAndContactsImport",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs8_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs8_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs8_1) == 0
}
#--

###############
# GWS.GMAIL.9 #
###############

#
# Baseline GWS.GMAIL.9.1
#--

GmailId9_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.9.1")

GetFriendlyValue9_1(ImapEnabled, PopEnabled) := Description if {
    ImapEnabled == true
    PopEnabled == true
    Description := "IMAP and POP access are enabled"
} else := Description if {
    ImapEnabled == true
    PopEnabled == false
    Description := "IMAP access is enabled"
} else := Description if {
    ImapEnabled == false
    PopEnabled == true
    Description := "POP access is enabled"
} else := "Both IMAP and POP access are disabled"

ImapEnabled contains OU if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    section := "gmail_imap_access"
    setting := "enableImapAccess"
    imapSet := utils.ApiSettingExists(section, setting, OU)
    imapSet == true
    imapEnable := utils.GetApiSettingValue(section, setting, OU)
    imapEnable == true
}

PopEnabled contains OU if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    section := "gmail_pop_access"
    setting := "enablePopAccess"
    popSet := utils.ApiSettingExists(section, setting, OU)
    popSet == true
    popEnable := utils.GetApiSettingValue(section, setting, OU)
    popEnable == true
}

ImapExclusions contains OU if {
    some OU in ImapEnabled
    utils.ExceptionConfigured(OU, "imap_exclusions")
}

ImapExclusionsFormatted contains Message if {
    some OU in ImapExclusions
    Justification := utils.ExceptionJustification(OU, "imap_exclusions")
    Message := sprintf("<li>%s. %s</li>", [OU, utils.FormatJustification(Justification)])
}

NonCompliantOUs9_1 contains {
    "Name": OU,
    "Value": GetFriendlyValue9_1(imapEnable, popEnable)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    imapEnable := OU in (ImapEnabled - ImapExclusions)
    popEnable := OU in PopEnabled
    true in {imapEnable, popEnable}
}

ImapExceptionMessage := "" if {
    count(ImapExclusions) == 0
} else := Message if {
    Message := concat("", [
        "<br>Note: IMAP is enabled in the following locations but ScubaGoggles was configured to ",
        "allow exceptions for them:<ul>",
        concat("", ImapExclusionsFormatted),
        "</ul>"
    ])
}

tests contains {
    "PolicyId": GmailId9_1,
    "Prerequisites": [
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": concat("", [utils.ReportDetails(NonCompliantOUs9_1, []), ImapExceptionMessage]),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs9_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs9_1) == 0
}
#--

################
# GWS.GMAIL.10 #
################

#
# Baseline GWS.GMAIL.10.1
#--

GmailId10_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.10.1")

NonComplianceMessage10_1(value) := sprintf("Google Workspace Sync is %s",
                                          [value])

NonCompliantOUs10_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage10_1(GetFriendlyEnabledValue(syncEnable))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    syncEnable := settings.gmail_workspace_sync_for_outlook.enableGoogleWorkspaceSyncForMicrosoftOutlook
    syncEnable
}

tests contains {
    "PolicyId": GmailId10_1,
    "Prerequisites": [
        "policy/gmail_workspace_sync_for_outlook.enableGoogleWorkspaceSyncForMicrosoftOutlook",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs10_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs10_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs10_1) == 0
}
#--

################
# GWS.GMAIL.11 #
################

#
# Baseline GWS.GMAIL.11.1
#--

GmailId11_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.11.1")

NonComplianceMessage11_1(value) := sprintf("Automatic email forwarding is set to: %s",
                                           [value])

NonCompliantOUs11_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage11_1(GetFriendlyEnabledValue(autoforward))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    autoforward := settings.gmail_auto_forwarding.enableAutoForwarding
    autoforward != false
}

tests contains {
    "PolicyId": GmailId11_1,
    "Prerequisites": [
        "policy/gmail_auto_forwarding.enableAutoForwarding",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs11_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs11_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs11_1) == 0
}
#--

################
# GWS.GMAIL.12 #
################

#
# Baseline GWS.GMAIL.12.1
#--

GmailId12_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.12.1")

NonComplianceMessage12_1(value) := sprintf("Per-user Outbound Gateways are %s",
                                           [value])

NonCompliantOUs12_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage12_1(GetFriendlyEnabledValue(outGatewayEnable))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    outGatewayEnable := settings.gmail_per_user_outbound_gateway.allowUsersToUseExternalSmtpServers
    outGatewayEnable
}

tests contains {
    "PolicyId": GmailId12_1,
    "Prerequisites": [
        "policy/gmail_per_user_outbound_gateway.allowUsersToUseExternalSmtpServers",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs12_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs12_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs12_1) == 0
}
#--

################
# GWS.GMAIL.13 #
################

#
# Baseline GWS.GMAIL.13.1
#--

GmailId13_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.13.1")

GetFriendlyValue13_1(Value) := "enabled" if {
    Value == "false"
} else := "disabled" if {
    Value == "true"
} else := Value

NonCompliantOUs13_1 contains {
    "Name": OU,
    "Value": concat(" ", [
        "Warn for external participants is set to",
        GetFriendlyValue13_1(LastEvent.NewValue)
    ])
}
if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, "OutOfDomainWarningProto disable_untrusted_recipient_warning", OU)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue != "false"
    LastEvent.NewValue != "DELETE_APPLICATION_SETTING"
}

tests contains {
    "PolicyId": GmailId13_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Shall",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    DefaultSafe := true
    SettingName := "OutOfDomainWarningProto disable_untrusted_recipient_warning"
    Events := utils.FilterEventsOU(LogEvents, SettingName, utils.TopLevelOU)
    count(Events) == 0
}

tests contains {
    "PolicyId": GmailId13_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs13_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs13_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    SettingName := "OutOfDomainWarningProto disable_untrusted_recipient_warning"
    Events := utils.FilterEventsOU(LogEvents, SettingName, utils.TopLevelOU)
    count(Events) > 0
    Status := count(NonCompliantOUs13_1) == 0
}
#--

################
# GWS.GMAIL.14 #
################

#
# Baseline GWS.GMAIL.14.1
#--

GmailId14_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.14.1")

NonComplianceMessage14_1(Value, OU) := sprintf("Email allowlists are %s in %s.",
                                               [Value, OU])

# As with the other tests, this always returns a result, even if gmail is
# disabled - see how this is implemented by converting the enable status to 1/0
# (whereas a false value would fail the tests conditional).

tests contains {
    "PolicyId": GmailId14_1,
    "Prerequisites": [
        "policy/gmail_email_spam_filter_ip_allowlist.allowedIpAddresses",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Should",
    "ReportDetails": NonComplianceMessage14_1(GetFriendlyEnabledValue(allowListCount > 0),
                                              utils.TopLevelOU),
    "ActualValue": {utils.TopLevelOU: allowList},
    "RequirementMet": allowListCount == 0,
    "NoSuchEvent": false
}
if {
    enabled := to_number(GmailEnabled(utils.TopLevelOU))
    settings := input.policies[utils.TopLevelOU]
    allowList := settings.gmail_email_spam_filter_ip_allowlist.allowedIpAddresses
    allowListCount := enabled * count(allowList)
}
#--

################
# GWS.GMAIL.15 #
################

#
# Baseline GWS.GMAIL.15.1
#--

GmailId15_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.15.1")

NonComplianceMessage15_1(value) := sprintf("Enhanced pre-delivery message scanning is %s",
                                           [value])

NonCompliantOUs15_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage15_1(GetFriendlyEnabledValue(preScanning))
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    preDelivery := settings.gmail_enhanced_pre_delivery_message_scanning
    preScanning := preDelivery.enableImprovedSuspiciousContentDetection
    preScanning != true
}

tests contains {
    "PolicyId": GmailId15_1,
    "Prerequisites": [
        "policy/gmail_enhanced_pre_delivery_message_scanning.enableImprovedSuspiciousContentDetection",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs15_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs15_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs15_1) == 0
}
#--


################
# GWS.GMAIL.16 #
################

#
# Baseline GWS.GMAIL.16.1
#--

GmailId16_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.16.1")

NonCompliantOUs16_1 contains {
    "Name": OU,
    "Value": concat(" ", [
        "Security sandbox is",
        GetFriendlyEnabledValue(LastEvent.NewValue)
    ])
}
if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, "AttachmentDeepScanningSettingsProto deep_scanning_enabled", OU)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "false"
    LastEvent.NewValue != "DELETE_APPLICATION_SETTING"
}

tests contains {
    "PolicyId": GmailId16_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    DefaultSafe := false
    SettingName := "AttachmentDeepScanningSettingsProto deep_scanning_enabled"
    Events := utils.FilterEventsOU(LogEvents, SettingName, utils.TopLevelOU)
    count(Events) == 0
}

tests contains {
    "PolicyId": GmailId16_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs16_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs16_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    SettingName := "AttachmentDeepScanningSettingsProto deep_scanning_enabled"
    Events := utils.FilterEventsOU(LogEvents, SettingName, utils.TopLevelOU)
    count(Events) > 0
    Status := count(NonCompliantOUs16_1) == 0
}
#--


################
# GWS.GMAIL.17 #
################

#
# Baseline GWS.GMAIL.17.1
#--

GmailId17_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.17.1")

NonComplianceMessage17_1 := "Comprehensive mail storage is disabled"

NonCompliantOUs17_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage17_1
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    mailStorage := settings.gmail_comprehensive_mail_storage.enabled
    mailStorage != true
}

tests contains {
    "PolicyId": GmailId17_1,
    "Prerequisites": [
        "policy/gmail_comprehensive_mail_storage.enabled",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs17_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs17_1},
    "RequirementMet": Status
}
if {
    Status := count(NonCompliantOUs17_1) == 0
}

#--

################
# GWS.GMAIL.18 #
################

#
# Baseline GWS.GMAIL.18.1
#--

GmailId18_1 := utils.PolicyIdWithSuffix("GWS.GMAIL.18.1")

Message18_1 := "Spam filters are bypassed for one or more domains: %s"

NonComplianceMessage18_1(value) := sprintf(Message18_1, [value])

# ScubaGoggles does the work to find domains in email lists.  The baseline
# is non-compliant if the override lists section contains a "domains found"
# string.

NonCompliantOUs18_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage18_1(domainsFound)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    domainsFound := settings.gmail_spam_override_lists.senderDomainsFound
}

tests contains {
    "PolicyId": GmailId18_1,
    "Prerequisites": [
        "policy/gmail_spam_override_lists",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs18_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs18_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs18_1) == 0
}

#
# Baseline GWS.GMAIL.18.2
#--

GmailId18_2 := utils.PolicyIdWithSuffix("GWS.GMAIL.18.2")

Message18_2 := "Warnings and spam filters are bypassed for one or more domains: %s"

NonComplianceMessage18_2(value) := sprintf(Message18_2, [value])

# ScubaGoggles does the work to find domains in email lists.  The baseline
# is non-compliant if the override lists section contains a "domains found"
# string.

NonCompliantOUs18_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage18_2(domainsFound)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    domainsFound := settings.gmail_spam_override_lists.warningDomainsFound
}

tests contains {
    "PolicyId": GmailId18_2,
    "Prerequisites": [
        "policy/gmail_spam_override_lists",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs18_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs18_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs18_2) == 0
}

#--

#
# Baseline GWS.GMAIL.18.3
#--

GmailId18_3 := utils.PolicyIdWithSuffix("GWS.GMAIL.18.3")

Message18_3 := concat("",
                      ["Spam filter bypass and warnings hiding is enabled ",
                      "for all messages from all senders in the following: %s"])

NonComplianceMessage18_3(value) := sprintf(Message18_3, [value])

NonCompliantOUs18_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage18_3(message)
}
if {
    some OU, settings in input.policies
    GmailEnabled(OU)
    spamOverrideLists := settings.gmail_spam_override_lists.spamOverride
    descriptions := [d | some override in spamOverrideLists
                         override.hideWarningBannerForAll
                         d := sprintf("'%s'", [override.description])]
    count(descriptions) > 0
    message := concat(", ", descriptions)
}

tests contains {
    "PolicyId": GmailId18_3,
    "Prerequisites": [
        "policy/gmail_spam_override_lists",
        "policy/gmail_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs18_3, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs18_3},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs18_3) == 0
}

#--
