package si

import future.keywords
import data.utils

LogEvents := utils.GetEvents("si_logs")

#
# Baseline GWS.SI.1.1
#--

SIId1_1 := utils.PolicyIdWithSuffix("GWS.SI.1.1")

NonComplianceMessage1_1 := "Gemini access regardless of license is enabled."

GeminiEnabled(orgunit) := utils.AppEnabled(input.policies, "gemini_app", orgunit)

NonCompliantOUs1_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1
} if {
    some OU, settings in input.policies
    GeminiEnabled(OU)
    settings.gemini_app_unlicensed_user_access.enabled == true
}

tests contains {
    "PolicyId": SIId1_1,
    "Prerequisites": [
        "policy/gemini_app_unlicensed_user_access.enabled",
        "policy/gemini_app_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs1_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs1_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs1_1) == 0
}
#--

#
# Baseline GWS.SI.2.1
#--

SIId2_1 := utils.PolicyIdWithSuffix("GWS.SI.2.1")

NonComplianceMessage2_1 := "Gemini Beta features are enabled."

NonCompliantOUs2_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage2_1
} if {
    some OU, settings in input.policies
    settings.gemini_for_workspace_beta_features.enabled == true
}

tests contains {
    "PolicyId": SIId2_1,
    "Prerequisites": [
        "policy/gemini_for_workspace_beta_features.enabled"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs2_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs2_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs2_1) == 0
}
#--

##########
# GWS.SI.3 #
##########

#
# Baseline GWS.SI.3.1
#--

SIId3_1 := utils.PolicyIdWithSuffix("GWS.SI.3.1")

NonComplianceMessage3_1 := "Gemini conversation history is disabled."

NonCompliantOUs3_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage3_1
} if {
    some OU, settings in input.policies
    GeminiEnabled(OU)
    settings.gemini_app_conversation_history.conversationHistoryState != "ENABLED"
}

tests contains {
    "PolicyId": SIId3_1,
    "Prerequisites": [
        "policy/gemini_app_conversation_history.conversationHistoryState",
        "policy/gemini_app_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs3_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs3_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs3_1) == 0
}
#--

#
# Baseline GWS.SI.3.2
#--

SIId3_2 := utils.PolicyIdWithSuffix("GWS.SI.3.2")

# Retention of at least 18 months is required.
CompliantRetentionValues := {"EIGHTEEN_MONTHS", "THIRTY_SIX_MONTHS"}

GetFriendlyValue3_2(Value) := "3 months" if {
    Value == "THREE_MONTHS"
} else := "18 months" if {
    Value == "EIGHTEEN_MONTHS"
} else := "36 months" if {
    Value == "THIRTY_SIX_MONTHS"
} else := "Unspecified" if {
    Value == "CONVERSATION_RETENTION_UNSPECIFIED"
} else := Value

NonComplianceMessage3_2(value) := sprintf("Conversation retention is set to: %s",
                                          [value])

NonCompliantOUs3_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage3_2(GetFriendlyValue3_2(Retention))
} if {
    some OU, settings in input.policies
    GeminiEnabled(OU)
    Retention := settings.gemini_app_conversation_history.conversationRetention
    not Retention in CompliantRetentionValues
}

tests contains {
    "PolicyId": SIId3_2,
    "Prerequisites": [
        "policy/gemini_app_conversation_history.conversationRetention",
        "policy/gemini_app_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs3_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs3_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs3_2) == 0
}
#--

##########
# GWS.SI.4 #
##########

#
# Baseline GWS.SI.4.1
#--

SIId4_1 := utils.PolicyIdWithSuffix("GWS.SI.4.1")

GetFriendlyValue4_1(Value) := "Allow sharing via link" if {
    Value == "ALLOW_SHARING_VIA_LINK"
} else := "Allow sharing via Drive" if {
    Value == "ALLOW_SHARING_VIA_DRIVE"
} else := "Disabled" if {
    Value == "DISABLED"
} else := "Unspecified" if {
    Value == "CONVERSATION_SHARING_OPTION_UNSPECIFIED"
} else := Value

NonComplianceMessage4_1(value) := sprintf("Conversation sharing is set to: %s",
                                          [value])

NonCompliantOUs4_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage4_1(GetFriendlyValue4_1(Sharing))
} if {
    some OU, settings in input.policies
    GeminiEnabled(OU)
    Sharing := settings.gemini_app_conversation_sharing.conversationSharingOption
    Sharing != "DISABLED"
}

tests contains {
    "PolicyId": SIId4_1,
    "Prerequisites": [
        "policy/gemini_app_conversation_sharing.conversationSharingOption",
        "policy/gemini_app_service_status.serviceState"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs4_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs4_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs4_1) == 0
}
#--

##########
# GWS.SI.5 #
##########

#
# Baseline GWS.SI.5.1
#--

SIId5_1 := utils.PolicyIdWithSuffix("GWS.SI.5.1")

NonComplianceSetting5_1 := "VidsLikeness enabled"

NonComplianceMessage5_1 := "Personal avatars in Google Vids are enabled."

# Personal avatars are ON by default, so deleting the top-level OU
# setting reverts it to the non-compliant default.
PersonalAvatarEnabled(Event, _) if {
    Event.NewValue == "true"
}

PersonalAvatarEnabled(Event, OU) if {
    Event.NewValue == "DELETE_APPLICATION_SETTING"
    OU == utils.TopLevelOU
}

NonCompliantOUs5_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_1
} if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting5_1, OU)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    PersonalAvatarEnabled(LastEvent, OU)
}

NonCompliantGroups5_1 contains {
    "Name": Group,
    "Value": NonComplianceMessage5_1
} if {
    some Group in utils.GroupsWithEvents
    Events := utils.FilterEventsGroup(LogEvents, NonComplianceSetting5_1, Group)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "true"
}

tests contains {
    "PolicyId": SIId5_1,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    DefaultSafe := false
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting5_1, utils.TopLevelOU)
    count(Events) == 0
}

tests contains {
    "PolicyId": SIId5_1,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_1, NonCompliantGroups5_1),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_1, "NonCompliantGroups": NonCompliantGroups5_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting5_1, utils.TopLevelOU)
    count(Events) > 0
    Conditions := {count(NonCompliantOUs5_1) == 0, count(NonCompliantGroups5_1) == 0}
    Status := (false in Conditions) == false
}
#--

##########
# GWS.SI.6 #
##########

#
# Baseline GWS.SI.6.1
#--

SIId6_1 := utils.PolicyIdWithSuffix("GWS.SI.6.1")

NonComplianceSetting6_1 := "MeetGenAiSmartNotesDocAccessProto manage_smart_notes_doc_access"

NonComplianceMessage6_1 := "Google AI notes sharing setting is set to: Allow hosts to change who notes are shared to."

NonCompliantOUs6_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage6_1
} if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting6_1, OU)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "true"
}

NonCompliantGroups6_1 contains {
    "Name": Group,
    "Value": NonComplianceMessage6_1
} if {
    some Group in utils.GroupsWithEvents
    Events := utils.FilterEventsGroup(LogEvents, NonComplianceSetting6_1, Group)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "true"
}

tests contains {
    "PolicyId": SIId6_1,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting6_1, utils.TopLevelOU)
    count(Events) == 0
    DefaultSafe := true
}

tests contains {
    "PolicyId": SIId6_1,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_1, NonCompliantGroups6_1),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_1, "NonCompliantGroups": NonCompliantGroups6_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting6_1, utils.TopLevelOU)
    count(Events) > 0
    Conditions := {count(NonCompliantOUs6_1) == 0, count(NonCompliantGroups6_1) == 0}
    Status := (false in Conditions) == false
}

#--

#
# Baseline GWS.SI.6.2
#--

SIId6_2 := utils.PolicyIdWithSuffix("GWS.SI.6.2")

NonComplianceSetting6_2 := "MeetGenAiSmartNotesDocAccessProto default_smart_notes_doc_access"

NonComplianceMessage6_2 := "Default sharing setting for Google AI notes is set to: All invited guests."

NonCompliantOUs6_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage6_2
} if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting6_2, OU)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "EVERYONE"
}

NonCompliantGroups6_2 contains {
    "Name": Group,
    "Value": NonComplianceMessage6_2
} if {
    some Group in utils.GroupsWithEvents
    Events := utils.FilterEventsGroup(LogEvents, NonComplianceSetting6_2, Group)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "EVERYONE"
}

tests contains {
    "PolicyId": SIId6_2,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting6_2, utils.TopLevelOU)
    count(Events) == 0
    DefaultSafe := true
}

tests contains {
    "PolicyId": SIId6_2,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_2, NonCompliantGroups6_2),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_2, "NonCompliantGroups": NonCompliantGroups6_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting6_2, utils.TopLevelOU)
    count(Events) > 0
    Conditions := {count(NonCompliantOUs6_2) == 0, count(NonCompliantGroups6_2) == 0}
    Status := (false in Conditions) == false
}
#--

#
# Baseline GWS.SI.6.3
#--

SIId6_3 := utils.PolicyIdWithSuffix("GWS.SI.6.3")

tests contains {
    "PolicyId": SIId6_3,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": false
}

#--

##########
# GWS.SI.7 #
##########

#
# Baseline GWS.SI.7.1
#--

SIId7_1 := utils.PolicyIdWithSuffix("GWS.SI.7.1")

NonComplianceSetting7_1 := "GeminiNonRegionalizedFunctionalityStateSettingsProto state"

NonComplianceMessage7_1 := concat(" ", [
    "Features that may process data across multiple regions are enabled for",
    "Gemini app and Gemini in Google Workspace apps"
])

NonCompliantOUs7_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_1
} if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting7_1, OU)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "ENABLED"
}

NonCompliantGroups7_1 contains {
    "Name": Group,
    "Value": NonComplianceMessage7_1
} if {
    some Group in utils.GroupsWithEvents
    Events := utils.FilterEventsGroup(LogEvents, NonComplianceSetting7_1, Group)
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue == "ENABLED"
}

# As with GWS.ASSUREDCONTROLS.2.1, without an event for the top-level OU
# there is no data to show that multi-region processing has been disabled.
tests contains {
    "PolicyId": SIId7_1,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event for the top-level OU in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting7_1, utils.TopLevelOU)
    count(Events) == 0
    DefaultSafe := false
}

tests contains {
    "PolicyId": SIId7_1,
    "Prerequisites": [
        "reports/v1/activities/list"
    ],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_1, NonCompliantGroups7_1),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_1, "NonCompliantGroups": NonCompliantGroups7_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Events := utils.FilterEventsOU(LogEvents, NonComplianceSetting7_1, utils.TopLevelOU)
    count(Events) > 0
    Conditions := {count(NonCompliantOUs7_1) == 0, count(NonCompliantGroups7_1) == 0}
    Status := (false in Conditions) == false
}
#--

##########
# GWS.SI.8 #
##########

# Gemini Notebook sharing settings are not returned by the Policy API and do not
# appear in the admin audit logs as of November 2026, so both policies are
# manual checks until Google exposes them.

#
# Baseline GWS.SI.8.1
#--

SIId8_1 := utils.PolicyIdWithSuffix("GWS.SI.8.1")

tests contains {
    "PolicyId": SIId8_1,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": false
}
#--

#
# Baseline GWS.SI.8.2
#--

SIId8_2 := utils.PolicyIdWithSuffix("GWS.SI.8.2")

tests contains {
    "PolicyId": SIId8_2,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": false
}
#--
