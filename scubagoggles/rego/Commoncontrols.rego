package commoncontrols

import future.keywords
import data.utils

# Note that we need to implement custom FilterEvents and SettingChangeEvents
# rules here, instead of importing the standard ones from utils.

FilterEvents(EventName) := Events if {
    # Many of the events for common controls are structured differently.
    # Instead of having SETTING_NAME as one of the parameters, the event
    # name is set to what would normally be the setting name.
    Events := SettingChangeEvents with data.EventName as EventName
}

FilterEventsOU(EventName, OrgUnit) := FilteredEvents if {
    # Filter the events by both EventName and OrgUnit
    Events := FilterEvents(EventName)
    FilteredEvents := {
        Event | some Event in Events;
        Event.OrgUnit == OrgUnit;
        Event.Group == ""
    }
}

FilterEventsGroup(EventName, Group) := FilteredEvents if {
    # Filter the events by both EventName and Group
    Events := FilterEvents(EventName)
    FilteredEvents := {Event | some Event in Events; Event.Group == Group}
}

SettingChangeEvents contains {
    "Timestamp": time.parse_rfc3339_ns(Item.id.time),
    "TimestampStr": Item.id.time,
    "NewValue": NewValue,
    "OrgUnit": OrgUnit,
    "Group": Group
}
if {
    some Item in input.commoncontrols_logs.items # For each item...
    some Event in Item.events
    Event.name == data.EventName # Note the data.EventName. This means this
    # rule will only work if called like this:
    # SettingChangeEvents with data.EventName as ExampleEventName

    "NEW_VALUE" in {Parameter.name | some Parameter in Event.parameters}
    NewValue := [Parameter.value | some Parameter in Event.parameters; Parameter.name == "NEW_VALUE"][0]
    OrgUnit := utils.GetEventOu(Event)
    Group := utils.GetEventGroup(Event)
}

SettingChangeEvents contains {
    "Timestamp": time.parse_rfc3339_ns(Item.id.time),
    "TimestampStr": Item.id.time,
    "NewValue": NewValue,
    "OrgUnit": OrgUnit,
    "Group": Group
}
if {
    some Item in input.commoncontrols_logs.items # For each item...
    some Event in Item.events
    Event.name == data.EventName

    not "NEW_VALUE" in {Parameter.name | some Parameter in Event.parameters}
    # If NEW_VALUE isn't a parameter, then the parameter name will be
    # data.EventName minus the leading CHANGE_ and the trailing S, e.g.,
    # CHANGE_ALLOWED_TWO_STEP_VERIFICATION_METHODS -> ALLOWED_TWO_STEP_VERIFICATION_METHOD
    EventName := trim_suffix(trim_prefix(data.EventName, "CHANGE_"), "S")
    NewValue := [Parameter.value | some Parameter in Event.parameters; Parameter.name == EventName][0]
    OrgUnit := utils.GetEventOu(Event)
    Group := utils.GetEventGroup(Event)
}

ToggleServiceEvents contains {
    "Timestamp": time.parse_rfc3339_ns(Item.id.time),
    "TimestampStr": Item.id.time,
    "ServiceName": ServiceName,
    "NewValue": NewValue,
    "OrgUnit": OrgUnit,
    "Group": Group
}
if {
    some Item in input.commoncontrols_logs.items
    some Event in Item.events
    Event.name == "TOGGLE_SERVICE_ENABLED"

    "SERVICE_NAME" in {Parameter.name | some Parameter in Event.parameters}
    "NEW_VALUE" in {Parameter.name | some Parameter in Event.parameters}

    ServiceName := [Parameter.value | some Parameter in Event.parameters; Parameter.name == "SERVICE_NAME"][0]
    NewValue := [Parameter.value | some Parameter in Event.parameters; Parameter.name == "NEW_VALUE"][0]
    OrgUnit := utils.GetEventOu(Event)
    Group := utils.GetEventGroup(Event)
}

LogEvents := utils.GetEvents("commoncontrols_logs")

########################
# GWS.COMMONCONTROLS.1 #
########################

#
# Baseline GWS.COMMONCONTROLS.1.1
#--

CommonControlsId1_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.1.1")

GetFriendlyMethods(Value) := "Any" if {
    Value == "ALL"
} else := "Any except verification codes via text, phone call" if {
    Value == "NO_TELEPHONY"
} else := "Only security key and allow security codes without remote access" if {
    Value == "PASSKEY_PLUS_IP_BOUND_SECURITY_CODE"
} else := "Only security key and allow security codes with remote access" if {
    Value == "PASSKEY_PLUS_SECURITY_CODE"
} else := Value

TwoSV := "2-step verification (2SV)"
NonComplianceMessage1_1a := sprintf("Users cannot enable %s.", [TwoSV])

NonComplianceMessage1_1b(value) := sprintf("Allowed %s method is set to \"%s\".",
                                           [TwoSV, value])

NonComplianceMessage1_1c := sprintf("%s is not enforced.", [TwoSV])

RFC3339 := "2006-01-02T15:04:05Z07:00"

Is2SVEnforcementEnabled(enforce2SV) := true if {

    # 2SV enforcement is enabled if the given time is NOT the "unix epoch" time,
    # which is the zero value.  If enabled, the date also must be before the
    # current time (see Is2SVEnforced below).

    enforceValue := time.parse_ns(RFC3339, enforce2SV)
    enforceValue != 0
} else := false

Today := time.now_ns()

Is2SVEnforced(enforce2SV) := true if {

    # 2SV is enforced if the given time (as an ISO8601/RFC3339 date/time string)
    # of enforcement is before the current time (today, right now).

    Is2SVEnforcementEnabled(enforce2SV)
    enforceValue := time.parse_ns(RFC3339, enforce2SV)
    enforceValue <= Today
} else := false

# There are 3 items to check for this baseline.  First, users must be allowed to
# enroll in 2SV.  If they have been enrolled, then the passkey (aka security
# key) is the only allowed 2SV method.  If the method is also OK, 2SV
# enforcement must be enabled, and this is determined by ensuring the date
# of enforcement is in the past (before today).

NonCompliantOUs1_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1a
}
if {
    some OU, settings in input.policies
    enable2SV := settings.security_two_step_verification_enrollment.allowEnrollment
    not enable2SV
}

NonCompliantOUs1_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1c
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := settings.security_two_step_verification_enforcement.enforcedFrom
    not Is2SVEnforced(enforce2SV)
}

NonCompliantOUs1_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1b(GetFriendlyMethods(enforceMethod))
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := utils.GetApiSettingValue("security_two_step_verification_enforcement",
                                           "enforcedFrom",
                                           OU)
    Is2SVEnforced(enforce2SV)
    enforceMethod := settings.security_two_step_verification_enforcement_factor.allowedSignInFactorSet
    enforceMethod != "PASSKEY_ONLY"
}

tests contains {
    "PolicyId": CommonControlsId1_1,
    "Prerequisites": [
        "policy/security_two_step_verification_enrollment.allowEnrollment",
        "policy/security_two_step_verification_enforcement_factor.allowedSignInFactorSet",
        "policy/security_two_step_verification_enforcement.enforcedFrom"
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
# Baseline GWS.COMMONCONTROLS.1.2
#--

CommonControlsId1_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.1.2")

NonComplianceMessage1_2a := NonComplianceMessage1_1a

NonComplianceMessage1_2b := NonComplianceMessage1_1c

NonCompliantOUs1_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_2a
}
if {
    some OU, settings in input.policies
    enable2SV := settings.security_two_step_verification_enrollment.allowEnrollment
    not enable2SV
}

NonCompliantOUs1_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_2b
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := settings.security_two_step_verification_enforcement.enforcedFrom
    not Is2SVEnforced(enforce2SV)
}

tests contains {
    "PolicyId": CommonControlsId1_2,
    "Prerequisites": [
        "policy/security_two_step_verification_enrollment.allowEnrollment",
        "policy/security_two_step_verification_enforcement.enforcedFrom"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs1_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs1_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs1_2) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.1.3
#--

CommonControlsId1_3 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.1.3")

NonComplianceMessage1_3a := NonComplianceMessage1_1a

NonComplianceMessage1_3b := "Verification codes via text and phone call allowed."

NonComplianceMessage1_3c := NonComplianceMessage1_1c

NonCompliantOUs1_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_3a
}
if {
    some OU, settings in input.policies
    enable2SV := settings.security_two_step_verification_enrollment.allowEnrollment
    not enable2SV
}

NonCompliantOUs1_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_3c
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := settings.security_two_step_verification_enforcement.enforcedFrom
    not Is2SVEnforced(enforce2SV)
}

NonCompliantOUs1_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_3b
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := utils.GetApiSettingValue("security_two_step_verification_enforcement",
                                           "enforcedFrom",
                                           OU)
    Is2SVEnforced(enforce2SV)

    # ALL is the only option that allows telephony.

    enforceMethod := settings.security_two_step_verification_enforcement_factor.allowedSignInFactorSet
    enforceMethod == "ALL"
}

tests contains {
    "PolicyId": CommonControlsId1_3,
    "Prerequisites": [
        "policy/security_two_step_verification_enrollment.allowEnrollment",
        "policy/security_two_step_verification_enforcement_factor.allowedSignInFactorSet",
        "policy/security_two_step_verification_enforcement.enforcedFrom"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs1_3, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs1_3},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs1_3) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.1.4
#--

CommonControlsId1_4 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.1.4")

Prefix1_4 := "New user enrollment period"
ExpectedPeriod1_4 := utils.DurationToSeconds("7d")
NonComplianceMessage1_4(value) := sprintf("%s is NONE", [Prefix1_4]) if {
    value == 0
} else := sprintf("%s %s (longer than %s)",
                  [Prefix1_4,
                  utils.GetFriendlyDuration(value),
                  utils.GetFriendlyDuration(ExpectedPeriod1_4)])

NonCompliantOUs1_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1a
}
if {
    some OU, settings in input.policies
    enable2SV := settings.security_two_step_verification_enrollment.allowEnrollment
    not enable2SV
}

NonCompliantOUs1_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1c
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := settings.security_two_step_verification_enforcement.enforcedFrom
    not Is2SVEnforced(enforce2SV)
}

NonCompliantOUs1_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_4(enrollSeconds)
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := utils.GetApiSettingValue("security_two_step_verification_enforcement",
                                           "enforcedFrom",
                                           OU)
    Is2SVEnforced(enforce2SV)

    enrollPeriod := settings.security_two_step_verification_grace_period.enrollmentGracePeriod
    enrollSeconds := utils.DurationToSeconds(enrollPeriod)
    true in {
        enrollSeconds == 0,
        enrollSeconds > ExpectedPeriod1_4
    }
}

tests contains {
    "PolicyId": CommonControlsId1_4,
    "Prerequisites": ["policy/security_two_step_verification_grace_period.enrollmentGracePeriod"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs1_4, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs1_4},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs1_4) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.1.5
#--

CommonControlsId1_5 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.1.5")

NonComplianceMessage1_5 := "User is allowed to trust device."

NonCompliantOUs1_5 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1a
}
if {
    some OU, settings in input.policies
    enable2SV := settings.security_two_step_verification_enrollment.allowEnrollment
    not enable2SV
}

NonCompliantOUs1_5 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_1c
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := settings.security_two_step_verification_enforcement.enforcedFrom
    not Is2SVEnforced(enforce2SV)
}

NonCompliantOUs1_5 contains {
    "Name": OU,
    "Value": NonComplianceMessage1_5
}
if {
    some OU, settings in input.policies
    enable2SV := utils.GetApiSettingValue("security_two_step_verification_enrollment",
                                          "allowEnrollment",
                                          OU)
    enable2SV
    enforce2SV := utils.GetApiSettingValue("security_two_step_verification_enforcement",
                                           "enforcedFrom",
                                           OU)
    Is2SVEnforced(enforce2SV)

    trustDevice := settings.security_two_step_verification_device_trust.allowTrustingDevice
    trustDevice
}

tests contains {
    "PolicyId": CommonControlsId1_5,
    "Prerequisites": ["policy/security_two_step_verification_device_trust.allowTrustingDevice"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs1_5, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs1_5},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs1_5) == 0
}
#--

########################
# GWS.COMMONCONTROLS.2 #
########################

#
# Baseline GWS.COMMONCONTROLS.2.1
#--

CommonControlsId2_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.2.1")

# This setting isn't controlled at the OU level, and in this case,
# the logs don't even list an OU for the events. So in this case,
# we just need to ensure the last event is compliant, we don't need
# to check each OU.
tests contains {
    "PolicyId": CommonControlsId2_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    "ReportDetails": concat("", [
        "No relevant event in the current logs. While we are unable ",
        "to determine the state from the logs, the default setting ",
        "is non-compliant; manual check recommended."
    ]), # Custom message instead of utils.NoSuchEventDetails function,
    # as this setting isn't controlled at the OU level
    "ActualValue": "No relevant event in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    DefaultSafe := false
    Events := FilterEvents("TOGGLE_CAA_ENABLEMENT")
    count(Events) == 0
}

tests contains {
    "PolicyId": CommonControlsId2_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetailsBoolean(Status),
    "ActualValue": {"TOGGLE_CAA_ENABLEMENT": LastEvent.NewValue},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Events := FilterEvents("TOGGLE_CAA_ENABLEMENT")
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    Status := LastEvent.NewValue == "ENABLED"
}
#--

########################
# GWS.COMMONCONTROLS.3 #
########################

#
# Baseline GWS.COMMONCONTROLS.3.1
#--

CommonControlsId3_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.3.1")

LogMessage3_1 := "SsoPolicyProto challenge_selection_behavior"

Check3_1_OK if {
    events := utils.FilterEventsOU(LogEvents, LogMessage3_1, utils.TopLevelOU)
    count(events) > 0
}

NonComplianceMessage3_1 := "Post Single Sign-on (SSO) verification is disabled."

# NOTE: this setting cannot be controlled at the group-level,
# so only a check at the OU-level is implemented here.
NonCompliantOUs3_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage3_1
}
if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, LogMessage3_1, OU)
    # Ignore OUs without any events. We're already asserting that the
    # top-level OU has at least one event; for all other OUs we assume
    # they inherit from a parent OU if they have no events.
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue != "PERFORM_CHALLENGE_SELECTION"
    LastEvent.NewValue != "DELETE_APPLICATION_SETTING"
}

tests contains {
    "PolicyId": CommonControlsId3_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event for the top-level OU in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    DefaultSafe := false
    not Check3_1_OK
}

tests contains {
    "PolicyId": CommonControlsId3_1,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    # Empty list on the next line as this setting can't be set at the group level
    "ReportDetails": utils.ReportDetails(NonCompliantOUs3_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs3_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Check3_1_OK
    Status := count(NonCompliantOUs3_1) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.3.2
#--

CommonControlsId3_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.3.2")

LogMessage3_2 := "SsoPolicyProto sso_profile_challenge_selection_behavior"

Check3_2_OK if {
    events := utils.FilterEventsOU(LogEvents, LogMessage3_2, utils.TopLevelOU)
    count(events) > 0
}

NonComplianceMessage3_2 := "Post Single Sign-on (SSO) verification is disabled."

# NOTE: this setting cannot be controlled at the group-level,
# so only a check at the OU-level is implemented here.
NonCompliantOUs3_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage3_2
}

if {
    some OU in utils.OUsWithEvents
    Events := utils.FilterEventsOU(LogEvents, LogMessage3_2, OU)
    # Ignore OUs without any events. We're already asserting that the
    # top-level OU has at least one event; for all other OUs we assume
    # they inherit from a parent OU if they have no events.
    count(Events) > 0
    LastEvent := utils.GetLastEvent(Events)
    LastEvent.NewValue != "SSO_PROFILES_PERFORM_CHALLENGE_SELECTION"
    LastEvent.NewValue != "DELETE_APPLICATION_SETTING"
}

tests contains {
    "PolicyId": CommonControlsId3_2,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    "ReportDetails": utils.NoSuchEventDetails(DefaultSafe, utils.TopLevelOU),
    "ActualValue": "No relevant event for the top-level OU in the current logs",
    "RequirementMet": DefaultSafe,
    "NoSuchEvent": true
}
if {
    # Unlike the SSO profile for the organization (3.1), the default for
    # other SSO profiles is to apply additional login challenges and 2SV.
    DefaultSafe := true
    not Check3_2_OK
}

tests contains {
    "PolicyId": CommonControlsId3_2,
    "Prerequisites": ["reports/v1/activities/list"],
    "Criticality": "Should",
    # Empty list on the next line as this setting can't be set at the group level
    "ReportDetails": utils.ReportDetails(NonCompliantOUs3_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs3_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}

if {
    Check3_2_OK
    Status := count(NonCompliantOUs3_2) == 0
}

#--

########################
# GWS.COMMONCONTROLS.4 #
########################

#
# Baseline GWS.COMMONCONTROLS.4.1
#--

CommonControlsId4_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.4.1")

NonComplianceMessage4_1(Value) := sprintf("Web session duration: %s",
                                          [Value])

GetFriendlyValue4_1(Value) := "Session never expires" if {
    Value == 63072000
} else := utils.GetFriendlyDuration(Value)

NonCompliantOUs4_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage4_1(GetFriendlyValue4_1(durationSeconds))
}
if {
    # This is the requirement limit for session duration:
    webSessionMax := utils.DurationToSeconds("12h")
    some OU, settings in input.policies
    duration := settings.security_session_controls.webSessionDuration
    durationSeconds := utils.DurationToSeconds(duration)
    durationSeconds > webSessionMax
}

tests contains {
    "PolicyId": CommonControlsId4_1,
    "Prerequisites": ["policy/security_session_controls.webSessionDuration"],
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

########################
# GWS.COMMONCONTROLS.5 #
########################

# NOTE: these settings cannot be controlled at the group-level,
# so only checks at the OU-level are implemented here.

#
# Baseline GWS.COMMONCONTROLS.5.1
#--

CommonControlsId5_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.5.1")

PasswordStrength := "STRONG"

NonCompliantOUs5_1 contains {
    "Name": OU,
    "Value": sprintf("Password strength is %s, not %s",
                     [CurrentStrength, PasswordStrength])
}
if {
    some OU, settings in input.policies
    CurrentStrength := upper(settings.security_password.allowedStrength)
    CurrentStrength != PasswordStrength
}

tests contains {
    "PolicyId": CommonControlsId5_1,
    "Prerequisites": ["policy/security_password.allowedStrength"],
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
# Baseline GWS.COMMONCONTROLS.5.2
#--

CommonControlsId5_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.5.2")

MinimumPasswordLength := 12

FormatMessage5_2 := "Minimum password length: %d, less than %d"
NonComplianceMessage5_2(Value) := sprintf(FormatMessage5_2,
                                          [Value, MinimumPasswordLength])

NonCompliantOUs5_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_2(CurrentLength)
}
if {
    some OU, settings in input.policies
    CurrentLength := settings.security_password.minimumLength
    CurrentLength < MinimumPasswordLength
}

tests contains {
    "PolicyId": CommonControlsId5_2,
    "Prerequisites": ["policy/security_password.minimumLength"],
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
# Baseline GWS.COMMONCONTROLS.5.3
#--

CommonControlsId5_3 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.5.3")

SuggestedPasswordLength := 16

FormatMessage5_3 := "Minimum password length: %d, recommended is at least %d"
NonComplianceMessage5_3(Value) := sprintf(FormatMessage5_3,
                                          [Value, SuggestedPasswordLength])

NonCompliantOUs5_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_3(CurrentLength)
}
if {
    some OU, settings in input.policies
    CurrentLength := settings.security_password.minimumLength
    CurrentLength < SuggestedPasswordLength
}

tests contains {
    "PolicyId": CommonControlsId5_3,
    "Prerequisites": ["policy/security_password.minimumLength"],
    "Criticality": "Should",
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
# Baseline GWS.COMMONCONTROLS.5.4
#--

CommonControlsId5_4 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.5.4")

NonComplianceMessage5_4 := "Enforce password policy at next sign-in is OFF"

NonCompliantOUs5_4 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_4
}
if {
    some OU, settings in input.policies
    settings.security_password.enforceRequirementsAtLogin != true
}

tests contains {
    "PolicyId": CommonControlsId5_4,
    "Prerequisites": ["policy/security_password.enforceRequirementsAtLogin"],
    "Criticality": "Shall",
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
# Baseline GWS.COMMONCONTROLS.5.5
#--

CommonControlsId5_5 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.5.5")

NonComplianceMessage5_5 := "Allow password reuse is ON"

NonCompliantOUs5_5 contains {
    "Name": OU,
    "Value": NonComplianceMessage5_5
}
if {
    some OU, settings in input.policies
    settings.security_password.allowReuse == true
}

tests contains {
    "PolicyId": CommonControlsId5_5,
    "Prerequisites": ["policy/security_password.allowReuse"],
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

#
# Baseline GWS.COMMONCONTROLS.5.6
#--

CommonControlsId5_6 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.5.6")

NonCompliantOUs5_6 contains {
    "Name": OU,
    "Value": sprintf("Password reset frequency is %s",
                     [utils.GetFriendlyDuration(expirationValue)])
}
if {
    some OU, settings in input.policies
    passwordExpiration := settings.security_password.expirationDuration
    expirationValue := utils.DurationToSeconds(passwordExpiration)
    expirationValue != 0
}

tests contains {
    "PolicyId": CommonControlsId5_6,
    "Prerequisites": ["policy/security_password.expirationDuration"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs5_6, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs5_6},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs5_6) == 0
}
#--

########################
# GWS.COMMONCONTROLS.6 #
########################

#
# Baseline GWS.COMMONCONTROLS.6.1
#--

CommonControlsId6_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.6.1")

# Reference: https://github.com/cisagov/ScubaGoggles/issues/589
# CC 6.1 requires that all administrative (i.e. highly privileged) accounts
# authenticate via Google Workspace and not via an external SSO/IdP.
# This implementation is API/state-based (not log-based): for each privileged
# user, evaluate:
#   - OU-targeted assignment: nearest explicit assignment in OU lineage
#   - Group-targeted assignments: all assignments targeting any group the user
#     belongs to
# Precedence: group-targeted assignments override OU compliance (i.e., if any
# applicable group assignment enables external SSO, the user is non-compliant).
# If no assignment exists in either scope, default to SSO_OFF.

DisplayNameByPath(OuPath) := Name if {
    OuPath == "/"
    Name := utils.TopLevelOU
} else := Name if {
    Name := trim_prefix(OuPath, "/")
}

PathDepth(Path) := 0 if {
    Path == "/"
} else := Depth if {
    Path != "/"
    Depth := count(split(trim_prefix(Path, "/"), "/"))
}

IsAncestorPath(AncestorPath, OuPath) if {
    AncestorPath == "/"
} else if {
    OuPath == AncestorPath
} else if {
    startswith(OuPath, concat("", [AncestorPath, "/"]))
}

OrgUnitPathById(ExpectedOrgUnitId) := OrgUnitPath if {
    some ou in input.organizational_units.organizationUnits
    CurrentOrgUnitId := trim_prefix(ou.orgUnitId, "id:")
    ExpectedOrgUnitId == CurrentOrgUnitId
    OrgUnitPath := ou.orgUnitPath
}

OuLineageCandidatePaths(OuPath) := CandidatePaths if {
    OuPath == "/"
    CandidatePaths := {"/"}
} else := CandidatePaths if {
    OuPath != "/"
    Segments := split(trim_prefix(OuPath, "/"), "/")
    ByPath := {
        Path
        | some Index, _ in Segments
          Prefix := array.slice(Segments, 0, Index + 1)
          Path := concat("", ["/", concat("/", Prefix)])
    }
    CandidatePaths := union({ByPath, {"/"}})
}

AssignmentForPath contains {
    "Path": AssignmentPath,
    "Mode": upper(object.get(Assignment, "ssoMode", "SSO_MODE_UNSPECIFIED"))
}
if {
    some Assignment in input.inbound_sso_assignments
    TargetOrgUnit := object.get(Assignment, "targetOrgUnit", "")
    TargetOrgUnit != ""
    OrgUnitId := trim_prefix(TargetOrgUnit, "orgUnits/")
    AssignmentPath := OrgUnitPathById(OrgUnitId)
}

AssignmentForGroup contains {
    "GroupKey": lower(TargetGroupKey),
    "Mode": upper(object.get(Assignment, "ssoMode", "SSO_MODE_UNSPECIFIED"))
}
if {
    some Assignment in input.inbound_sso_assignments
    TargetGroup := object.get(Assignment, "targetGroup", "")
    TargetGroup != ""
    TargetGroupKey := trim_prefix(TargetGroup, "groups/")
    TargetGroupKey != ""
}

NearestSsoModeInOuLineage(OuPath) := Mode if {
    CandidatePaths := OuLineageCandidatePaths(OuPath)
    ApplicableAssignments := {Assignment |
        some Assignment in AssignmentForPath
        Assignment.Path in CandidatePaths
        IsAncestorPath(Assignment.Path, OuPath)
    }
    MaxDepth := max({PathDepth(Assignment.Path) | some Assignment in ApplicableAssignments})
    some Assignment in ApplicableAssignments
    PathDepth(Assignment.Path) == MaxDepth
    Mode := Assignment.Mode
} else := "SSO_OFF"

GroupSsoModesForUser(User) := Modes if {
    GroupKeys := {lower(k) |
        some k in object.get(User, "groupKeys", [])
        k != ""
    }
    Modes := {Assignment.Mode |
        some Assignment in AssignmentForGroup
        Assignment.GroupKey in GroupKeys
    }
}

IsPrivilegedUserNonCompliant(User) if {
    some Mode in GroupSsoModesForUser(User)
    not SsoModeRepresentsGoogleAuthOnly(Mode)
}

IsPrivilegedUserNonCompliant(User) if {
    count(GroupSsoModesForUser(User)) == 0
    OuPath := utils.AddLeadingSlash(object.get(User, "orgUnitPath", ""))
    Mode := NearestSsoModeInOuLineage(OuPath)
    not SsoModeRepresentsGoogleAuthOnly(Mode)
}

SsoModeRepresentsGoogleAuthOnly(NewValue) if {
    Normalized := upper(NewValue)
    Normalized == "SSO_OFF"
}

SsoModeRepresentsGoogleAuthOnly(NewValue) if {
    Normalized := upper(NewValue)
    Normalized == "SSO_MODE_UNSPECIFIED"
}

SsoModeRepresentsGoogleAuthOnly(NewValue) if {
    Normalized := upper(NewValue)
    Normalized == ""
}

NonComplianceMessage6_1 := concat(" ", [
    "SSO is enabled for an OU containing privileged accounts.",
    "Privileged accounts must authenticate via Google Workspace,",
    "not via an external identity provider."
])

NonCompliantOUs6_1 contains {
    "Name": DisplayNameByPath(OuPath),
    "Value": NonComplianceMessage6_1
}
if {
    some user in input.privileged_users
    IsPrivilegedUserNonCompliant(user)
    OuPath := utils.AddLeadingSlash(object.get(user, "orgUnitPath", ""))
}

PrivilegedUsersError if {
    input.privileged_users_error != null
}

InboundSsoAssignmentsError if {
    input.inbound_sso_assignments_error != null
}

NoSuchEvent6_1 if {
    PrivilegedUsersError
}

NoSuchEvent6_1 if {
    InboundSsoAssignmentsError
}

tests contains {
    "PolicyId": CommonControlsId6_1,
    "Prerequisites": [
        "directory/v1/roles/list",
        "directory/v1/roleAssignments/list",
        "directory/v1/users/list",
        "cloudidentity/v1/inboundSsoAssignments/list"
    ],
    "Criticality": "Shall",
    "ReportDetails": concat("", [
        "Unable to determine privileged account SSO state. ",
        "privileged_users_error=",
        sprintf("%v", [input.privileged_users_error]),
        "; inbound_sso_assignments_error=",
        sprintf("%v", [input.inbound_sso_assignments_error]),
        ". Please manually verify that all administrative accounts use ",
        "Google Workspace authentication and not an external IdP."
    ]),
    "ActualValue": {"NonCompliantOUs": []},
    "RequirementMet": false,
    "NoSuchEvent": true
}
if {
    NoSuchEvent6_1
}

tests contains {
    "PolicyId": CommonControlsId6_1,
    "Prerequisites": [
        "directory/v1/roles/list",
        "directory/v1/roleAssignments/list",
        "directory/v1/users/list",
        "cloudidentity/v1/inboundSsoAssignments/list"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs6_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs6_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    not PrivilegedUsersError
    not InboundSsoAssignmentsError
    Status := count(NonCompliantOUs6_1) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.6.2
#--

CommonControlsId6_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.6.2")

AccountNoun6_2(1) := "account"
AccountNoun6_2(Count) := "accounts" if Count != 1

ThereIsAre6_2(1) := "is"
ThereIsAre6_2(Count) := "are" if Count != 1

DisabledCountWord6_2(1) := "one"
DisabledCountWord6_2(Count) := format_int(Count, 10) if Count != 1

# "There is also one suspended super admin account: a@example.com"
DisabledAccountsClause6_2(Kind, Emails) := sprintf(
    "There %s also %s %s super admin %s: %s",
    [
        ThereIsAre6_2(count(Emails)),
        DisabledCountWord6_2(count(Emails)),
        Kind,
        AccountNoun6_2(count(Emails)),
        concat(", ", sort(Emails))
    ]
)

ActiveSuperAdminsDetails6_2(ActiveAdmins) := sprintf(
    "There %s %d active super admin %s: %s.",
    [
        ThereIsAre6_2(count(ActiveAdmins)),
        count(ActiveAdmins),
        AccountNoun6_2(count(ActiveAdmins)),
        concat(", ", sort(ActiveAdmins))
    ]
) if {
    count(ActiveAdmins) > 0
}

ActiveSuperAdminsDetails6_2(ActiveAdmins) := "There are 0 active super admin accounts." if {
    count(ActiveAdmins) == 0
}

# Disabled-account sentences only (no "Note:" wrapper). Empty when none.
DisabledSuperAdminsDetails6_2(SuspendedAdmins, ArchivedAdmins) := "" if {
    count(SuspendedAdmins) == 0
    count(ArchivedAdmins) == 0
}

DisabledSuperAdminsDetails6_2(SuspendedAdmins, ArchivedAdmins) := concat("", [
    DisabledAccountsClause6_2("suspended", SuspendedAdmins),
    ". "
]) if {
    count(SuspendedAdmins) > 0
    count(ArchivedAdmins) == 0
}

DisabledSuperAdminsDetails6_2(SuspendedAdmins, ArchivedAdmins) := concat("", [
    DisabledAccountsClause6_2("archived", ArchivedAdmins),
    ". "
]) if {
    count(SuspendedAdmins) == 0
    count(ArchivedAdmins) > 0
}

DisabledSuperAdminsDetails6_2(SuspendedAdmins, ArchivedAdmins) := concat("", [
    DisabledAccountsClause6_2("suspended", SuspendedAdmins),
    ". There ",
    ThereIsAre6_2(count(ArchivedAdmins)),
    " also ",
    DisabledCountWord6_2(count(ArchivedAdmins)),
    " archived super admin ",
    AccountNoun6_2(count(ArchivedAdmins)),
    ": ",
    concat(", ", sort(ArchivedAdmins)),
    ". "
]) if {
    count(SuspendedAdmins) > 0
    count(ArchivedAdmins) > 0
}

# Single Note that includes any disabled-account text plus break-glass guidance.
SuperAdminsNotes6_2(SuspendedAdmins, ArchivedAdmins, BreakGlassAccounts) := concat("", [
    " <i>Note: ",
    DisabledSuperAdminsDetails6_2(SuspendedAdmins, ArchivedAdmins),
    "Exceptions are allowed for \"break glass\" super admin accounts. ",
    "\"Break glass\" accounts can be specified in a config file. ",
    format_int(count(BreakGlassAccounts), 10),
    " break glass accounts are currently configured.<i>"
])

tests contains {
    "PolicyId": CommonControlsId6_2,
    "Prerequisites": ["directory/v1/users/list"],
    "Criticality": "Shall",
    "ReportDetails": concat("", [
        ActiveSuperAdminsDetails6_2(ActiveAdmins),
        SuperAdminsNotes6_2(SuspendedAdmins, ArchivedAdmins, BreakGlassAccounts)
    ]),
    "ActualValue": {
        "active": ActiveAdmins,
        "suspended": SuspendedAdmins,
        "archived": ArchivedAdmins
    },
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    # Prefer archived over suspended when both are true so each account is
    # reported in only one disabled category.
    ArchivedAdmins := {
        Admin.primaryEmail |
        some Admin in input.super_admins
        Admin.archived == true
    }
    SuspendedAdmins := {
        Admin.primaryEmail |
        some Admin in input.super_admins
        Admin.suspended == true
        not ArchivedAdmins[Admin.primaryEmail]
    }
    ActiveAdmins := {
        Admin.primaryEmail |
        some Admin in input.super_admins
        not SuspendedAdmins[Admin.primaryEmail]
        not ArchivedAdmins[Admin.primaryEmail]
    }
    BreakGlassAccounts := {account | some account in input.break_glass_accounts}
    filterBreakGlassAccounts := {
        admin |
        some admin in ActiveAdmins
        not BreakGlassAccounts[admin]
    }
    Conditions := {
        count(filterBreakGlassAccounts) >= 2,
        count(filterBreakGlassAccounts) <= 8
    }
    Status := (false in Conditions) == false
}
#--

########################
# GWS.COMMONCONTROLS.7 #
########################

#
# Baseline GWS.COMMONCONTROLS.7.1
#--

CommonControlsId7_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.7.1")

GetFriendlyConflictMethod(Value) :=
    "automatically inviting users to transfer unmanaged accounts to managed ones" if {
    Value == "AUTOMATICALLY_SEND_INVITATIONS"
} else := "preserving the conflicting account" if {
    Value == "PRESERVE_CONFLICTING_ACCOUNT"
} else := Value

NonComplianceMessage7_1(value) := sprintf("Conflicting accounts are managed by %s.",
                                          [value])

NonCompliantOUs7_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage7_1(GetFriendlyConflictMethod(conflictAcctMgmt))
}
if {
    some OU, settings in input.policies
    section := settings.provisioning_conflicting_accounts_management
    conflictAcctMgmt := section.option
    conflictAcctMgmt != "REPLACE_CONFLICTING_ACCOUNT"
}

tests contains {
    "PolicyId": CommonControlsId7_1,
    "Prerequisites": ["policy/provisioning_conflicting_accounts_management.option"],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs7_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs7_1},
    "RequirementMet": Status
}
if {
    Status := count(NonCompliantOUs7_1) == 0
}

#--

########################
# GWS.COMMONCONTROLS.8 #
########################

#
# Baseline GWS.COMMONCONTROLS.8.1
#--

CommonControlsId8_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.8.1")

NonComplianceMessage8_1 := "Super admins are allowed to recover their accounts."

NonCompliantOUs8_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage8_1
}
if {
    some OU, settings in input.policies
    settings.security_super_admin_account_recovery.enableAccountRecovery == true
}

tests contains {
    "PolicyId": CommonControlsId8_1,
    "Prerequisites": ["policy/security_super_admin_account_recovery.enableAccountRecovery"],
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

#
# Baseline GWS.COMMONCONTROLS.8.2
#--

CommonControlsId8_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.8.2")

NonComplianceMessage8_2 := "Users and non-super admins are allowed to recover their accounts."

NonCompliantOUs8_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage8_2
}
if {
    some OU, settings in input.policies
    settings.security_user_account_recovery.enableAccountRecovery == true
}

tests contains {
    "PolicyId": CommonControlsId8_2,
    "Prerequisites": ["policy/security_user_account_recovery.enableAccountRecovery"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs8_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs8_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs8_2) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.8.3
#--

CommonControlsId8_3 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.8.3")

tests contains {
    "PolicyId": CommonControlsId8_3,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": utils.ManualCheckMessage,
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

########################
# GWS.COMMONCONTROLS.9 #
########################

#
# Baseline GWS.COMMONCONTROLS.9.1
#--

CommonControlsId9_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.9.1")

tests contains {
    "PolicyId": CommonControlsId9_1,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#
# Baseline GWS.COMMONCONTROLS.9.2
#--

CommonControlsId9_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.9.2")

tests contains {
    "PolicyId": CommonControlsId9_2,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#########################
# GWS.COMMONCONTROLS.10 #
#########################

#
# Baseline GWS.COMMONCONTROLS.10.1
#--

CommonControlsId10_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.10.1")

ServiceToScopeMapping := {
    "Drive": {"DRIVE_ALL", "DRIVE_HIGH_RISK"},
    "Gmail": {"GMAIL_ALL", "GMAIL_HIGH_RISK"},
    "Calendar": {"CALENDAR_ALL"},
    "Contacts": {"CONTACTS_ALL"},
    "Google Workspace Admin": {"GSUITE_ADMIN_ALL"},
    "Vault": {"VAULT_ALL"},
    "Cloud Platform": {"CLOUD_PLATFORM"},
    "Cloud Billing": {"CLOUD_BILLING"},
    "Cloud Machine Learning": {"CLOUD_ML"},
    "Apps Script API": {"APPS_SCRIPT_API"},
    "Apps Script Runtime": {"APPS_SCRIPT_RUNTIME"},
    "Classroom": {"CLASSROOM_ALL", "CLASSROOM_HIGH_RISK"},
    "Tasks": {"TASKS"},
    "Groups": {"GROUPS"},
    "Chat": {"CHAT", "CHAT_HIGH_RISK"},
    "Google Sign-in": {"SIGN_IN"},
    "Meet": {"MEET"},
    "Cloud Search": {"CLOUD_SEARCH"}
}

EnabledScopes contains Scope if {
    some OU, settings in input.policies
    some Service in settings.api_controls_google_services.services
    Scope := Service.scopesGroup
}

# Only services that are restricted are shown in api_controls_google_services, so we know that if
# any of the scopes listed above are missing, its corresponding service is unrestricted. For
# services that have multiple scopes (e.g., Drive), only one of the scopes needs to be present for
# it to be restricted.
UnrestrictedServices10_1 contains Service if {
    some Service in object.keys(ServiceToScopeMapping)
    count(intersection({ServiceToScopeMapping[Service], EnabledScopes})) == 0
}

# NOTE: App access cannot be controlled at the group/OU level

ReportDetails10_1(true) := "Requirement met."

ReportDetails10_1(false) := concat("", [
    "The following services allow access: ",
    concat(", ", UnrestrictedServices10_1), "."
])

tests contains {
    "PolicyId": CommonControlsId10_1,
    "Prerequisites": ["policy/api_controls_google_services.services"],
    "Criticality": "Shall",
    "ReportDetails": ReportDetails10_1(Status),
    "ActualValue": "",
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(UnrestrictedServices10_1) == 0
}

#
# Baseline GWS.COMMONCONTROLS.10.2
#--

CommonControlsId10_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.10.2")

# NOTE: This setting is only applicable to Drive, Gmail, Classroom and Chat

HighRiskScopes := ["DRIVE_HIGH_RISK", "GMAIL_HIGH_RISK", "CLASSROOM_HIGH_RISK", "CHAT_HIGH_RISK"]

UnrestrictedServices10_2 contains UnrestrictedService if {
    some OU, settings in input.policies
    some service in settings.api_controls_google_services.services
    service.scopesGroup in HighRiskScopes
    UnrestrictedService := split(service.scopesGroup, "_")[0]
}

ReportDetails10_2(true) := "Requirement met."

ReportDetails10_2(false) := concat("", [
    "The following services allow access: ",
    concat(", ", UnrestrictedServices10_2), "."
])

tests contains {
    "PolicyId": CommonControlsId10_2,
    "Prerequisites": ["policy/api_controls_google_services.services"],
    "Criticality": "Shall",
    "ReportDetails": ReportDetails10_2(Status),
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(UnrestrictedServices10_2) == 0
}

#--

#
# Baseline GWS.COMMONCONTROLS.10.3
#--

CommonControlsId10_3 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.10.3")

# NOTE: this setting cannot be set at the group level.

NonComplianceMessage10_3 := "Trust internal apps is ON."

NonCompliantOUs10_3 contains {
    "Name": OU,
    "Value": NonComplianceMessage10_3
}
if {
    some OU, settings in input.policies
    settings.api_controls_internal_apps.trustInternalApps == true
}

tests contains {
    "PolicyId": CommonControlsId10_3,
    "Prerequisites": ["policy/api_controls_internal_apps.trustInternalApps"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs10_3, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs10_3},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs10_3) == 0
}

#--

#
# Baseline GWS.COMMONCONTROLS.10.4
#--

CommonControlsId10_4 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.10.4")

# NOTE: this setting cannot be set at the group level.

# NOTE: The Policy API returns ACCESS_LEVEL_UNSPECIFIED, BLOCK_ALL and ALLOW_SIGN_IN_ONLY,
# as documented by Google. The legacy values (UNSPECIFIED_UBER_BLOCK, BLOCK_ALL_SCOPES and
# ALLOW_SIGN_IN_SCOPES_ONLY) are also accepted.
GetFriendlyValue10_4(Value) := "Allow users to access any third-party apps" if {
    Value in {"ACCESS_LEVEL_UNSPECIFIED", "UNSPECIFIED_UBER_BLOCK"}
} else := "Allow users to access third-party apps that only request basic info needed for Sign in with Google" if {
    Value in {"ALLOW_SIGN_IN_ONLY", "ALLOW_SIGN_IN_SCOPES_ONLY"}
} else := Value

NonCompliantOUs10_4 contains {
    "Name": OU,
    "Value": concat("", ["Unconfigured third-party app access is set to: ", GetFriendlyValue10_4(accessLevel), "."]),
}
if {
    some OU, settings in input.policies
    accessLevel := settings.api_controls_unconfigured_third_party_apps.accessLevel
    not accessLevel in {"BLOCK_ALL", "BLOCK_ALL_SCOPES"}
}

tests contains {
    "PolicyId": CommonControlsId10_4,
    "Prerequisites": ["policy/api_controls_unconfigured_third_party_apps.accessLevel"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs10_4, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs10_4},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs10_4) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.10.5
#--

CommonControlsId10_5 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.10.5")

# NOTE: this setting cannot be set at the group level.
NonComplianceMessage10_5 := "Users are allowed to manage access to less secure apps."

NonCompliantOUs10_5 contains {
    "Name": OU,
    "Value": NonComplianceMessage10_5
}
if {
    some OU, settings in input.policies
    lessSecureAppsSetting := settings.security_less_secure_apps.allowLessSecureApps
    lessSecureAppsSetting != false
}

tests contains {
    "PolicyId": CommonControlsId10_5,
    "Prerequisites": ["policy/security_less_secure_apps.allowLessSecureApps"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs10_5, []),
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs10_5) == 0
}

#--

#########################
# GWS.COMMONCONTROLS.11 #
#########################

#
# Baseline GWS.COMMONCONTROLS.11.1
#--

CommonControlsId11_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.11.1")

LogMessage11_1_A := "Apps Access Setting Allowlist access"
LogMessage11_1_B := "Apps Access Setting allow_all_internal_apps"

NonCompliancePrefix11_1 := "Users can install and run any"
NonComplianceMessage11_1(anyApp) := sprintf("%s app from the Marketplace.",
                                            [NonCompliancePrefix11_1]) if {
    anyApp == true
} else := sprintf("%s internal app, even if it's not allowlisted.",
                  [NonCompliancePrefix11_1])

NonCompliantOUs11_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage11_1(true)
}
if {
    some OU, settings in input.policies
    access := settings.workspace_marketplace_apps_access_options.accessLevel
    not access in {"ALLOW_LISTED_APPS", "ALLOW_NONE"}
}

NonCompliantOUs11_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage11_1(false)
}
if {
    some OU, settings in input.policies
    access := settings.workspace_marketplace_apps_access_options.accessLevel
    access == "ALLOW_LISTED_APPS"
    allowInternal := settings.workspace_marketplace_apps_access_options.allowAllInternalApps
    allowInternal != false
}

NonCompliantOUs11_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage11_1(false)
}
if {
    some OU, settings in input.policies
    access := settings.workspace_marketplace_apps_access_options.accessLevel
    access == "ALLOW_NONE"
    allowInternal := settings.workspace_marketplace_apps_access_options.allowAllInternalApps
    allowInternal != false
}

tests contains {
    "PolicyId": CommonControlsId11_1,
    "Prerequisites": [
        "policy/workspace_marketplace_apps_access_options.accessLevel",
        "policy/workspace_marketplace_apps_access_options.allowAllInternalApps"
    ],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs11_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs11_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs11_1) == 0
}
#--

#########################
# GWS.COMMONCONTROLS.12 #
#########################

#
# Baseline GWS.COMMONCONTROLS.12.1
#--

CommonControlsId12_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.12.1")

Msg12_1 := "The following apps with individual admin control have Takeout enabled: %s"
NonComplianceMessage12_1(EnabledApps) := sprintf(Msg12_1,
                                                 [concat(", ", sort(EnabledApps))])

NonComplianceMessage12_1a := "Takeout is enabled for services without an individual admin control."

NonCompliantOUs12_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage12_1a

}
if {
    some OU, _ in input.policies
    takeoutStatus := utils.AppExplicitStatus(input.policies, "takeout", OU)
    takeoutStatus != "DISABLED"
}

Takeout := {"blogger": "Blogger",
            "books": "Google Books",
            "location_history": "Timeline - Location History",
            "maps": "Google Maps",
            "pay": "Google Pay",
            "photos": "Google Photos",
            "play": "Google Play",
            "play_console": "Google Play Console",
            "youtube": "YouTube"}

NonCompliantOUs12_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage12_1(EnabledApps)

}
if {
    some OU, settings in input.policies
    EnabledApps :=[value
		           | some key, value in Takeout
                     section := sprintf("%s_user_takeout", [key])
                     section in object.keys(settings)
                     state := settings[section].takeoutStatus
                     state != "DISABLED"]
    count(EnabledApps) > 0
}

tests contains {
    "PolicyId": CommonControlsId12_1,
    "Prerequisites": [
        "policy/takeout_service_status.serviceState",
        "policy/blogger_user_takeout.takeoutStatus",
        "policy/books_user_takeout.takeoutStatus",
        "policy/location_history_user_takeout.takeoutStatus",
        "policy/maps_user_takeout.takeoutStatus",
        "policy/pay_user_takeout.takeoutStatus",
        "policy/photos_user_takeout.takeoutStatus",
        "policy/play_user_takeout.takeoutStatus",
        "policy/play_console_user_takeout.takeoutStatus",
        "policy/youtube_user_takeout.takeoutStatus"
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

#########################
# GWS.COMMONCONTROLS.13 #
#########################

#
# Baseline GWS.COMMONCONTROLS.13.1
#--

CommonControlsId13_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.13.1")

ConjugateToBe(n) := "is" if n == 1 else := "are"

AlertsTableLink := "See <a href=\"#alerts\">System Defined Alerts</a> for more details."

CommonControls13_1_Details(TotalRuleCount, EnabledRulesCount) := Message if {
    DisabledRulesCount := TotalRuleCount - EnabledRulesCount
    Message := sprintf("Of the %d required rules, %d %s enabled and %d %s %s %s",
                       [TotalRuleCount,
                        EnabledRulesCount,
                        ConjugateToBe(EnabledRulesCount),
                        DisabledRulesCount,
                        ConjugateToBe(DisabledRulesCount),
                        "disabled. ",
                        AlertsTableLink])
}

tests contains {
    "PolicyId": CommonControlsId13_1,
    "Prerequisites": ["policy/rule_system_defined_alerts"],
    "Criticality": "Shall",
    "ReportDetails": CommonControls13_1_Details(TotalRules, TotalEnabled),
    "ActualValue": {
        "enabled_rules": EnabledRules,
        "disabled_rules": DisabledRules
    },
    "RequirementMet": Status
}
if {
    SystemRules := input.policies[utils.TopLevelOU].rule_system_defined_alerts
    EnabledRules := [r.displayName | some r in SystemRules; r.state == "ACTIVE"]
    DisabledRules := [r.displayName | some r in SystemRules; r.state == "INACTIVE"]
    TotalEnabled := count(EnabledRules)
    TotalRules := count(SystemRules)
    Status := TotalRules == TotalEnabled
}
#--

#########################
# GWS.COMMONCONTROLS.14 #
#########################

#
# Baseline GWS.COMMONCONTROLS.14.1
#--

CommonControlsId14_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.14.1")

tests contains {
    "PolicyId": CommonControlsId14_1,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#
# Baseline GWS.COMMONCONTROLS.14.2
#--

CommonControlsId14_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.14.2")

tests contains {
    "PolicyId": CommonControlsId14_2,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#########################
# GWS.COMMONCONTROLS.15 #
#########################

#
# Baseline GWS.COMMONCONTROLS.15.1
#--

CommonControlsId15_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.15.1")

NonComplianceMessage15_1(value) := sprintf("Region selected to store data at rest: %s",
                                          [value])

GetFriendlyValue15_1(Value) := "unspecified" if {
    Value == "REGION_UNSPECIFIED"
} else := "unrestricted (any region)" if {
    Value == "ANY_REGION"
} else := "United States only" if {
    Value == "US"
} else := "Europe only" if {
    Value == "EUROPE"
} else := Value

NonCompliantOUs15_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage15_1(GetFriendlyValue15_1(region))
}
if {
    some OU, settings in input.policies
    region := settings.data_regions_data_at_rest_region.region
    region != "US"
}

tests contains {
    "PolicyId": CommonControlsId15_1,
    "Prerequisites": ["policy/data_regions_data_at_rest_region.region"],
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

#
# Baseline GWS.COMMONCONTROLS.15.2
#--

CommonControlsId15_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.15.2")

NonComplianceMessage15_2 :=
    "Data processing not restricted to selected data at rest region"

NonCompliantOUs15_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage15_2
}
if {
    some OU, settings in input.policies
    limit := settings.data_regions_data_processing_region.limitToStorageRegion
    limit != true
}

tests contains {
    "PolicyId": CommonControlsId15_2,
    "Prerequisites": [
        "policy/data_regions_data_processing_region.limitToStorageRegion"],
    "Criticality": "Shall",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs15_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs15_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs15_2) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.16.1
#--

CommonControlsId16_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.16.1")

NonComplianceMessage16_1 := "Access to additional services without individual control is ON"

NonCompliantOUs16_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage16_1
}
if {
    some OU, settings in input.policies

    # This is a "backwards" logic one from Google - the setting name is key to
    # understanding:  the "restrictions" are "disabled" when users can
    # access additional services.

    entServiceState := utils.AppExplicitStatus(input.policies,
                                               "enterprise_service_restrictions",
                                               OU)
    entServiceState != "ENABLED"
}

tests contains {
    "PolicyId": CommonControlsId16_1,
    "Prerequisites": ["policy/enterprise_service_restrictions_service_status.serviceState"],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs16_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs16_1},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs16_1) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.16.2
#--

CommonControlsId16_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.16.2")

NonComplianceMessage16_2 := "Early access apps are ENABLED"

NonCompliantOUs16_2 contains {
    "Name": OU,
    "Value": NonComplianceMessage16_2
}
if {
    some OU, settings in input.policies
    appState := utils.AppExplicitStatus(input.policies, "early_access_apps", OU)
    appState == "ENABLED"
}

tests contains {
    "PolicyId": CommonControlsId16_2,
    "Prerequisites": ["policy/early_access_apps_service_status.serviceState"],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs16_2, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs16_2},
    "RequirementMet": Status,
    "NoSuchEvent": false
}
if {
    Status := count(NonCompliantOUs16_2) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.16.3
#--

CommonControlsId16_3:= utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.16.3")

tests contains {
    "PolicyId": CommonControlsId16_3,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": false
}
#--

#
# Baseline GWS.COMMONCONTROLS.16.4
#--

CommonControlsId16_4:= utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.16.4")

tests contains {
    "PolicyId": CommonControlsId16_4,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": false
}
#--

#
# Baseline GWS.COMMONCONTROLS.17.1
#--
CommonControlsId17_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.17.1")
NonComplianceMessage17_1 := "Multi-party approval is not required for sensitive admin actions."

NonCompliantOUs17_1 contains {
    "Name": OU,
    "Value": NonComplianceMessage17_1
}
if {
    some OU, settings in input.policies
    section := settings.multi_party_approval_require_approvals
    multiPartyApprovals := section.multiPartyApprovalState
    multiPartyApprovals != "ENABLED"
}

tests contains {
    "PolicyId": CommonControlsId17_1,
    "Prerequisites": ["policy/multi_party_approval_require_approvals.multiPartyApprovalState"],
    "Criticality": "Should",
    "ReportDetails": utils.ReportDetails(NonCompliantOUs17_1, []),
    "ActualValue": {"NonCompliantOUs": NonCompliantOUs17_1},
    "RequirementMet": Status
}
if {
    Status := count(NonCompliantOUs17_1) == 0
}
#--

#
# Baseline GWS.COMMONCONTROLS.17.2
#--
CommonControlsId17_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.17.2")

tests contains {
    "PolicyId": CommonControlsId17_2,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": utils.ManualCheckMessage,
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#
# Baseline GWS.COMMONCONTROLS.17.3
#--
CommonControlsId17_3 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.17.3")

tests contains {
    "PolicyId": CommonControlsId17_3,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": utils.ManualCheckMessage,
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#
# Baseline GWS.COMMONCONTROLS.17.4
#--
CommonControlsId17_4 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.17.4")

tests contains {
    "PolicyId": CommonControlsId17_4,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": utils.ManualCheckMessage,
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#########################
# GWS.COMMONCONTROLS.18 #
#########################

# TODO access actual API capabilities for DLP, the following checks are placeholders.

#
# Baseline GWS.COMMONCONTROLS.18.1
#--

CommonControlsId18_1 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.18.1")

tests contains {
    "PolicyId": CommonControlsId18_1,
    "Prerequisites": [],
    "Criticality": "Shall/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--

#
# Baseline GWS.COMMONCONTROLS.18.2
#--

CommonControlsId18_2 := utils.PolicyIdWithSuffix("GWS.COMMONCONTROLS.18.2")

tests contains {
    "PolicyId": CommonControlsId18_2,
    "Prerequisites": [],
    "Criticality": "Should/Not-Implemented",
    "ReportDetails": "Currently not able to be tested automatically; please manually check.",
    "ActualValue": "",
    "RequirementMet": false,
    "NoSuchEvent": true
}
#--
