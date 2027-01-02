"""
Tests for the PolicyAPI class.

"""
from unittest.mock import Mock
import pytest
import dns
import dns.rdataclass
import dns.rdatatype
import dns.rrset
from scubagoggles.robust_dns import RobustDNSClient

class TestRobustDNSClient:
    """ Tests the RobustDNS class methods """

    @pytest.fixture
    def mock_resolver(self, mocker):
        """ Mocks the dns.resolver.Resolver Class """
        return mocker.patch('scubagoggles.robust_dns.dns.resolver.Resolver')

    @pytest.fixture
    def mock_dns_query_https(self, mocker):
        """Mocks dns.query.https."""
        return mocker.patch('scubagoggles.robust_dns.dns.query.https')

    @pytest.mark.parametrize("subtest, expected",
    [
        (1, "cloudflare-dns.com"),
        (2, "2606:4700:4700::1111"),
        (3, ""),
    ])
    def test_get_doh_server(self, mock_resolver, mock_dns_query_https, subtest, expected):
        """
        Test DOH Server Retrieval
        This method tests the 'doh_server' method, and simulates
        (using Mocks), three test cases where:
        The first DOH server is availible,
        The first DOH server is not availible, but the second is
        None of the DOH servers are availible
        Unit Tests are constructed by cases (listed in the pytest.mark.parameterize decorator)
        subtest : The specific unit test case covering a unique logical/branching scenario
        expected : Expected value (for returned server);  "" indicates no servers are availible
        """
        robust_dns_client = RobustDNSClient()
        mock_resolver.assert_called()
        match subtest:
            # The first server works as intended (cloudflare-dns.com)
            case 1:
                good_response = Mock()
                good_response.rcode.return_value = dns.rcode.NOERROR
                mock_dns_query_https.return_value = good_response
                assert robust_dns_client.get_doh_server() == expected
            # The first server is not valid but the second server is valid ([2606:4700:4700::1111])
            case 2:
                good_return = Mock()
                good_return.rcode.return_value = dns.rcode.NOERROR
                # simulate effects (exceptions/returns) for the next two DoH requests
                mock_dns_query_https.side_effect = [Exception("time out"), good_return]
                assert robust_dns_client.get_doh_server() == expected
            # none of the servers are availible
            case 3:
                # Timeout side effect for all three DoH requests
                mock_dns_query_https.side_effect = Exception("time out")
                assert robust_dns_client.get_doh_server() is None
        # Move the Assert Statements inside the cases (match)
        # since case #3 uses 'is None' instead of '==' comparison

    @pytest.mark.parametrize("subtest, max_tries",
    [
        (1,2),
        (2,2),
        (3,2),
        (4,2),
        (5,2),
        (6,2),
        (7,3),
        (8,3),
        (9,2),
        (10,2)
    ])
    #pylint: disable
    def test_doh_query(self, mocker, mock_resolver, mock_dns_query_https, subtest, max_tries): # pylint: disable=too-many-positional-arguments
        """
        Test DOH Query
        This method tests the 'doh_query' method and provides extensive unit
        testing coverage of different branching cases, conditionals,
        and logical behavior of the doh_query method.
        Unit Tests are constructed by cases (listed in the pytest.mark.parameterize decorator)
        subtest : The specific unit test case covering a unique logical/branching scenario
        max_tries : Used for looping behavior; Number of max_tries to run the
        DOH query passed into the doh_query method parameter 'max_tries'
        """
        robust_dns_client = RobustDNSClient()
        mock_resolver.assert_called()
        doh_server_mock = mocker.patch('scubagoggles.robust_dns.RobustDNSClient.get_doh_server')
        query = "An example query."

        # setup for doh_query return value
        answers = []
        nxdomain = False
        errors = []
        log_entries = []

        # valid working server example (valid for all the cases except the first test case)
        doh_server_mock.return_value = "cloudflare-dns.com"

        match subtest:
            # Case where no servers are availible:
            case 1:
                # no server availible
                doh_server_mock.return_value = None
                # mock the response of the get_doh_server function
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "NA, DoH servers unreachable",
                    "query_answers": []
                })
            # Case where there is a valid server availible but
            # Response is 0, 'Answer' IS NOT in the Json response
            case 2:
                response = Mock()
                response.rcode.return_value = dns.rcode.NOERROR
                response.answer = []
                mock_dns_query_https.return_value = response
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned 0 txt records",
                    "query_answers": []
                })
            # Case where there is a valid server availible
            # but Response is 0, 'Answer' IS in the Json response
            case 3:
                # Answers exists in json response (3 answers)
                response = Mock()
                response.rcode.return_value = dns.rcode.NOERROR
                response.answer = [dns.rrset.from_text_list(
                    "example.com.", 300, dns.rdataclass.IN, dns.rdatatype.TXT,
                    ['"An answer with quotes, to be removed."',
                     '"A quote-free answer"', '""'])]
                mock_dns_query_https.return_value = response
                # expected answers (double-quotes removed)
                answers = ["An answer with quotes, to be removed.", "A quote-free answer", ""]
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned 3 txt records",
                    "query_answers": answers
                })
            # Case where there is a valid server
            # availible but Response is 3
            case 4:
                response = Mock()
                response.rcode.return_value = dns.rcode.NXDOMAIN
                response.answer = []
                mock_dns_query_https.return_value = response
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned NXDomain",
                    "query_answers": []
                })
            # Case where there is a valid server and the
            # Status code is non-Zero and not 3
            case 5:
                # non-zero Status code and Status code is not 1
                response = Mock()
                response.rcode.return_value = 1
                response.answer = []
                mock_dns_query_https.return_value = response
                # 2 tries
                for _ in range(max_tries):
                    log_entries.append({
                        "query_name": query,
                        "query_method": "DoH",
                        "query_result": "Query returned response code 1",
                        "query_answers": []
                    })
                    errors.append("Response code 1")
            # Case where there is a valid server,
            # Status code is 1 the first iteration,
            # and 3 the second iteration.
            case 6:
                # Mock response [rcode 1]
                status_one_return = Mock()
                status_one_return.rcode.return_value = 1
                status_one_return.answer = []
                # Mock response [rcode NXDOMAIN]
                status_three_return = Mock()
                status_three_return.rcode.return_value = dns.rcode.NXDOMAIN
                status_three_return.answer = []
                # return values for the next two iterations
                mock_dns_query_https.side_effect = [status_one_return, status_three_return]

                # Expected return values for status code 1
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned response code 1",
                    "query_answers": []
                })
                errors.append("Response code 1")

                # Expected return values for status code 3
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned NXDomain",
                    "query_answers": []
                })
            # Exception case (from requests.get)
            case 7:
                mock_dns_query_https.side_effect = Exception("time out")
                # append log entries from Exception
                for _ in range(max_tries):
                    log_entries.append({
                        "query_name": query,
                        "query_method": "DoH",
                        "query_result": "Query resulted in exception time out",
                        "query_answers": []
                    })
                    errors.append("time out")
            # Exception occurs on First Iteration, but Status Code 3 occurs on next iteration
            case 8:
                status_three_return = Mock()
                status_three_return.rcode.return_value = dns.rcode.NXDOMAIN
                status_three_return.answer = []
                #return values for the next two iterations
                mock_dns_query_https.side_effect = [
                    Exception("time out"),
                    status_three_return
                ]

                # expected log entries from Exception side effect
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query resulted in exception time out",
                    "query_answers": []
                })
                errors.append("time out")

                # expected log entries from Status 3 Code
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned NXDomain",
                    "query_answers": []
                })
            # Case where the TXT record is split across multiple
            # character-strings
            case 9:
                # A TXT record longer than 255 octets, e.g. an RSA-2048 DKIM
                # key, is split into multiple character-strings, which must be
                # concatenated with no separator (RFC 7208 Section 3.3 and
                # RFC 6376 Section 3.6.2.2).
                chunk_one = "v=DKIM1; k=rsa; p=" + "a" * 230
                chunk_two = "b" * 120
                response = Mock()
                response.rcode.return_value = dns.rcode.NOERROR
                response.answer = [dns.rrset.from_text_list(
                    "selector1._domainkey.example.com.", 300,
                    dns.rdataclass.IN, dns.rdatatype.TXT,
                    [f'"{chunk_one}" "{chunk_two}"'])]
                mock_dns_query_https.return_value = response
                answers = [chunk_one + chunk_two]
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned 1 txt records",
                    "query_answers": answers
                })
            # Case where the answer section also contains the CNAMEs that
            # lead to the TXT record(s) of an aliased name
            case 10:
                response = Mock()
                response.rcode.return_value = dns.rcode.NOERROR
                response.answer = [
                    dns.rrset.from_text("www.example.com.", 300,
                        dns.rdataclass.IN, dns.rdatatype.CNAME,
                        "example.com."),
                    dns.rrset.from_text_list("example.com.", 300,
                        dns.rdataclass.IN, dns.rdatatype.TXT,
                        ['"v=spf1 -all"'])]
                mock_dns_query_https.return_value = response
                # Only the TXT record is an answer; the CNAME is not
                answers = ["v=spf1 -all"]
                log_entries.append({
                    "query_name": query,
                    "query_method": "DoH",
                    "query_result": "Query returned 1 txt records",
                    "query_answers": answers
                })
        # Expected return value of doh_query()
        return_value = {
                "answers": answers,
                "nxdomain": nxdomain,
                "log_entries": log_entries,
                "errors": errors
        }
        # Test Case Assertion
        assert robust_dns_client.doh_query(query, max_tries) == return_value




    @pytest.mark.parametrize("subtest, max_tries",
    [
        (1, 2),
        (2, 2),
        (3, 2),
        (4, 2),
        (5, 3),
        (6, 2)
    ])
    # NOTE : No need to have a different constructor for the
    # nameservers attributes with mock-testing (document this in code)
    def test_traditional_query(self, mock_resolver, subtest, max_tries):
        """
        Test Traditional Query
        This method tests the 'traditional_query' method and provides extensive unit
        testing coverage of different branching cases, conditionals,
        and logical behavior of the traditional_query method.
        Unit Tests are constructed by cases (listed in the pytest.mark.parameterize decorator)
        subtest : The specific unit test case covering a unique logical/branching scenario
        max_tries : Used for looping behavior; Number of max_tries to run the
        DOH query passed into the traditional_query method parameter 'max_tries'
        """
        robust_dns_client = RobustDNSClient()
        #mock_resolver.assert_called()
        query = "An example query."
        answers = []
        nxdomain = False
        errors = []
        log_entries = []
        resolver_instance = mock_resolver.return_value

        match subtest:
        # TEST CASE 1 : General Result Succeeded  (Loop count = 2)
            case 1:
                # Successful DNS resolver query returning two TXT records
                resolver_instance.resolve.return_value = dns.rrset.from_text_list(
                    "example.com.", 300, dns.rdataclass.IN, dns.rdatatype.TXT,
                    ['"127.0.0.1"', '"192.68.1.1"'])
                answers = ["127.0.0.1", "192.68.1.1"]
                log_entries.append({
                    "query_name": query,
                    "query_method": "traditional",
                    "query_result": "Query returned 2 txt records",
                    "query_answers": answers
                })
                robust_dns_client.traditional_query(query, max_tries)
                resolver_instance.resolve.assert_called()
        # TEST CASE 2 : dns.resolver.NoAnswer  (Loop count = 2)
            case 2:
                #simulate no answer
                resolver_instance.resolve.side_effect = dns.resolver.NoAnswer
                log_entries.append({
                    "query_name": query,
                    "query_method": "traditional",
                    "query_result": "Query returned 0 txt records",
                    "query_answers": []
                })
        # TEST CASE 3 : dns.resolver.NXDOMAIN  (Loop count = 2)
            case 3:
                resolver_instance.resolve.side_effect = dns.resolver.NXDOMAIN
                log_entries.append({
                    "query_name": query,
                    "query_method": "traditional",
                    "query_result": "Query returned NXDOMAIN",
                    "query_answers": []
                })
                nxdomain = True
        # TEST CASE 4 : General Exception   (Loop count = 2)
            case 4:
                exception = dns.resolver.Timeout("Timeout")
                resolver_instance.resolve.side_effect = exception
                # The query failed, possibly a transient failure. Retry if we haven't reached
                # max_tries.
                for _ in range(max_tries):
                    log_entries.append({
                        "query_name": query,
                        "query_method": "traditional",
                        "query_result": "Query resulted in exception Timeout",
                        "query_answers": []
                    })
                    errors.append("Timeout")
        # TEST CASE 5 : General Exception   +   Result Succeeded (Loop count = 3)
            case 5:
                exception = dns.resolver.Timeout("Timeout")
                resolver_instance.resolve.side_effect = [exception, dns.resolver.NoAnswer]
                # The query failed, possibly a transient failure. Retry if we haven't reached
                # max_tries.
                # First Loop
                log_entries.append({
                    "query_name": query,
                    "query_method": "traditional",
                    "query_result": "Query resulted in exception Timeout",
                    "query_answers": []
                })
                errors.append("Timeout")

                # Second loop
                log_entries.append({
                    "query_name": query,
                    "query_method": "traditional",
                    "query_result": "Query returned 0 txt records",
                    "query_answers": []
                })
                # Then Break
        # TEST CASE 6 : TXT record split across multiple character-strings
        # (Loop count = 2)
            case 6:
                # A TXT record longer than 255 octets, e.g. an RSA-2048 DKIM
                # key, is split into multiple character-strings, which must be
                # concatenated with no separator (RFC 7208 Section 3.3 and
                # RFC 6376 Section 3.6.2.2).
                chunk_one = "v=DKIM1; k=rsa; p=" + "a" * 230
                chunk_two = "b" * 120
                resolver_instance.resolve.return_value = dns.rrset.from_text_list(
                    "selector1._domainkey.example.com.", 300,
                    dns.rdataclass.IN, dns.rdatatype.TXT,
                    [f'"{chunk_one}" "{chunk_two}"'])
                answers = [chunk_one + chunk_two]
                log_entries.append({
                    "query_name": query,
                    "query_method": "traditional",
                    "query_result": "Query returned 1 txt records",
                    "query_answers": answers
                })
        # Expected return value of traditional_query()
        return_value = {
            "answers": answers,
            "nxdomain": nxdomain,
            "log_entries": log_entries,
            "errors": errors
        }
        assert robust_dns_client.traditional_query(query, max_tries) == return_value



    @pytest.mark.parametrize("subtest, max_tries",
    [
        (1, 2),     # Note : max_tries for these test cases is mostly irrelevant here,
        (2, 2),     # since in-class methods traditional_query and doh_query are being mocked
        (3, 2),
    ])
    def test_query(self, mocker, mock_resolver, subtest, max_tries):
        """
        Test  Query
        This method tests the 'query' method and provides extensive unit
          testing coverage of different branching cases, conditionals,
        and logical behavior of the query method.
        The query method invokes the traditional_query method and doh_query method.
        There is little branching or logical behavior to capture,
        and the traditional_query and doh_query methods are mocked.

        Unit Tests are constructed by cases (listed in the pytest.mark.parameterize decorator)
        subtest : The specific unit test case covering a unique logical/branching scenario
        max_tries : Used for looping behavior; Number of max_tries to attempt query / queries.
        max_tries is propogated through the traditional_query and doh_query methods,
        but because those are mocked, this parameter is mostly irrelevant
        """
        query = "An example query."
        robust_dns_client = None
        traditional_query_mock = None
        # traditional query patch name
        trad_query_patch = 'scubagoggles.robust_dns.RobustDNSClient.traditional_query'
        # doh query patch name
        doh_query_patch = 'scubagoggles.robust_dns.RobustDNSClient.doh_query'
        # expected return value for query()
        expected = None

        match subtest:
        # TEST CASE 1 : Traditional Query Succeeded, No need for DOH Query
            case 1:
                robust_dns_client = RobustDNSClient()
                mock_resolver.assert_called()
                # Set up constructor as normal (regular instance)
                traditional_query_mock = mocker.patch(trad_query_patch)
                # Expected Result of query() method and traditional_query() method
                traditional_expected = {
                    # Answers don't matter here, just as long as its a non empty list
                    "answers": ["127.0.0.1", "192.68.1.1"],
                    "nxdomain": False,
                    "log_entries": [],
                    "errors": []
                }
                # mock result of traditional_query()
                traditional_query_mock.return_value = traditional_expected
                # Expected Result of query() method
                expected = traditional_expected
        # TEST CASE 2 : Traditional Query Failed, Retry with DOH Query
            case 2:
                # Set up constructor as normal (regular instance)
                robust_dns_client = RobustDNSClient()
                mock_resolver.assert_called()
                # Mock Traditional Query
                traditional_query_mock = mocker.patch(trad_query_patch)
                # Mock Doh Query
                doh_query_mock = mocker.patch(doh_query_patch)
                # for convenience, do not add log entries
                # mock result of traditional_query()
                traditional_expected = {
                    # answers is empty list, so logically, DOH query should be executed
                    "answers": [],
                    "nxdomain": False,
                    "log_entries": [],
                    "errors": []
                }
                # mock result of doh_query()
                # for convenience, same as traditional_query()
                doh_expected = traditional_expected
                # Mock return value of traditional_query()
                traditional_query_mock.return_value = traditional_expected
                # Mock return value of doh_query()
                doh_query_mock.return_value = doh_expected
                # Expected Result of query() method
                expected = doh_expected

        # TEST CASE 3 : Traditional Query Failed, Do not with DOH Query as skip_doh_query = True
            case 3:
                # Set up constructor with skip_doh_query = True
                robust_dns_client = RobustDNSClient(skip_doh = True)
                # Traditional Query needs to be mocked
                traditional_query_mock = mocker.patch(trad_query_patch)
                # Expected result of traditional_query()
                traditional_expected = {
                    # answers is empty list. DOH Query is skipped
                    # because skip_doh was set to True
                    "answers": [],
                    "nxdomain": False,
                    "log_entries": [],
                    "errors": []
                }
                # Mock return value of traditional_query()
                traditional_query_mock.return_value = traditional_expected
                # Expected Result of query() method
                expected = traditional_expected
        # Test Case Assertion
        assert robust_dns_client.query(query, max_tries) == expected
