package gmail
import future.keywords

#
# GWS.GMAIL.2.1
#--
test_DKIM_Correct_V1 if {
    # Test DKIM when there's only one domain
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["Requirement met.", DNSLink])
}

test_DKIM_Correct_V2 if {
    # Test DKIM when there's multiple domains
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test1.name",
                "rdata": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            },
            {
                "domain": "test2.name",
                "rdata": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            }
        ],
        "domains": ["test1.name", "test2.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["Requirement met.", DNSLink])
}

test_DKIM_Incorrect_V1 if {
    # Test DKIM when there's multiple domains and only one is correct
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test1.name",
                "rdata": ["v=DKIM1; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            },
            {
                "domain": "test2.name",
                "rdata": []
            }
        ],
        "domains": ["test1.name", "test2.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 2 agency domain(s) found in violation: test2.name.", DNSLink])
}

test_DKIM_Incorrect_V2 if {
    # Test DKIM when there's only one domain and it's wrong
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": []
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 1 agency domain(s) found in violation: test.name.", DNSLink])
}

test_DKIM_RevokedKey if {
    # An empty p= value means the key has been revoked (RFC 6376 3.6.1),
    # so the requirement should not be met
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v=DKIM1; k=rsa; p="]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 1 agency domain(s) found in violation: test.name.", DNSLink])
}

test_DKIM_NoKeyMaterial if {
    # A record with no public key at all should not satisfy the requirement
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v=DKIM1;"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 1 agency domain(s) found in violation: test.name.", DNSLink])
}

test_DKIM_TestingMode if {
    # A record in testing mode (t=y) must not be treated as a real key
    # (RFC 6376 3.6.1), so the requirement should not be met
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v=DKIM1; t=y; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 1 agency domain(s) found in violation: test.name.", DNSLink])
}

test_DKIM_NoVersionTag if {
    # The v=DKIM1 version tag is optional (RFC 6376 3.6.1), so a valid
    # record without it should satisfy the requirement
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["Requirement met.", DNSLink])
}

test_DKIM_WhitespaceAroundDelimiters if {
    # RFC 6376 3.2 allows whitespace around the tag delimiters, so a
    # valid record with such whitespace should satisfy the requirement
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v = DKIM1; k = rsa; p = MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAlaknWsKvtbTLAxtWSF5sDt"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["Requirement met.", DNSLink])
}
#--

test_DKIM_DmarcRecordIsNotDkim if {
    # A wildcard DNS entry can answer the selector lookup with another record type
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v=DMARC1; p=reject"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 1 agency domain(s) found in violation: test.name.", DNSLink])
}

test_DKIM_TestingModeInFlagList if {
    # t=y counts when listed with other flags
    PolicyId := GmailId2_1
    Output := tests with input as {
        "dkim_records": [
            {
                "domain": "test.name",
                "rdata": ["v=DKIM1; t=s : y; p=MIIBIjAN"]
            }
        ],
        "domains": ["test.name"]
    }

    RuleOutput := [Result | some Result in Output; Result.PolicyId == PolicyId]
    count(RuleOutput) == 1
    not RuleOutput[0].RequirementMet
    not RuleOutput[0].NoSuchEvent
    RuleOutput[0].ReportDetails == concat(" ", ["1 of 1 agency domain(s) found in violation: test.name.", DNSLink])
}
