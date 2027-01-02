# pylint: disable=too-many-lines
"""
test_provider tests the Provider class.
"""
import pytest
from google.auth.exceptions import RefreshError
from googleapiclient.errors import HttpError
from scubagoggles.provider import Provider
from scubagoggles.scuba_constants import ApiReference

from scubagoggles.Testing.Unit.Python.provider.domain_cases import (
    LIST_DOMAINS_CASES,
    LIST_ALIAS_DOMAINS_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.dns_cases import (
    GET_SPF_RECORDS_CASES,
    GET_DKIM_RECORDS_CASES,
    GET_DMARC_RECORDS_CASES,
    GET_DNSINFO_CASES,
    PARSE_DMARC_RECORD_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.admin_ou_cases import (
    GET_SUPER_ADMIN_CASES,
    GET_OU_CASES,
    GET_TOPLEVEL_OU_CASES,
    GET_TENANT_INFO_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.log_cases import (
    GET_GWS_LOGS_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.group_cases import (
    GET_GROUP_SETTINGS_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.get_list_cases import (
    GET_LIST_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.license_cases import (
    GET_LICENSE_DATA_CASES,
)
from scubagoggles.Testing.Unit.Python.provider.gws_providers_cases import (
    COLLECT_ORGANIZATIONAL_UNITS_CASES,
    COLLECT_GWS_LOGS_CASES,
    ASSEMBLE_PROVIDER_ITEMS_CASES,
)

# Disable "protected-access" because we test some internal methods
# pylint: disable=protected-access
# pylint: disable=too-many-public-methods

class TestProvider:
    """Unit tests for the Provider class."""

    @pytest.fixture
    def mock_build(self, mocker):
        """
        Fixture that patches the googleapiclient.discovery build()
        method so no Google API clients are created during tests.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        """
        mock_credentials = mocker.Mock()
        mock_credentials.scopes = []
        mock_gws_auth = mocker.Mock()
        mock_gws_auth.credentials = mock_credentials
        mocker.patch(
            "scubagoggles.provider.GwsAuth",
            return_value=mock_gws_auth
        )
        mock_service = mocker.Mock()
        mock_directory = mocker.Mock()
        mock_orgunits = mocker.MagicMock()
        mock_groups = mocker.Mock()

        mock_orgunits.list.return_value.execute.return_value = {
            "organizationUnits": [{
                "orgUnitPath": "/",
                "name": "Root OU",
            }]
        }
        mock_directory.orgunits.return_value = mock_orgunits
        mock_directory.groups.return_value = mock_groups

        def mock_side_effect(service_name, version, **_kwargs):
            if service_name == "admin" and version == "directory_v1":
                return mock_directory
            return mock_service

        mocker.patch("scubagoggles.provider.build", side_effect=mock_side_effect)
        return mock_service, mock_directory

    def _provider(self, **overrides) -> Provider:
        """
        Helper method that constructs a Provider instance with default parameters,
        overrides can be specified if preferred.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param mock_build: Fixture that patches the googleapiclient.discovery build() method.
        :param **overrides: Overrides for the Provider parameters.
        """
        defaults = {
            "customer_id": "test_customer",
            "credentials_file": "credentials.json",
            "metadata_auth": False,
            "svc_account_email": "svc@test.com",
        }
        params = {**defaults, **overrides}
        return Provider(**params)

    @pytest.mark.usefixtures("mock_build")
    def test_exit(self, mocker):
        """
        Verifies Provider.__exit__ closes all service resources.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        """
        provider = self._provider()

        for key in provider._services:
            mock_resource = mocker.Mock()
            provider._services[key] = mock_resource

        provider.__exit__(None, None, None)

        for resource in provider._services.values():
            resource.close.assert_called_once()

    def test_initialize_services(self, mock_build):
        """
        Verifies Provider initialization creates services for reports,
        directory, and groups.

        :param mock_build: Fixture that patches the googleapiclient.discovery build() method.
        """
        # _initialize_services() is called in __init__,
        # calling the provider instance is sufficient for testing
        provider = self._provider()

        assert set(provider._services.keys()) == {"reports", "directory", "groups"}

        mock_service, mock_directory = mock_build
        for key in ["reports", "groups"]:
            assert provider._services[key] is mock_service
        assert provider._services["directory"] is mock_directory

    @pytest.mark.parametrize(
        ("api_response", "expected_domains"),
        LIST_DOMAINS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_list_domains(
        self,
        mocker,
        api_response,
        expected_domains
    ):
        """
        Verifies Provider.list_domains() returns the `domains` list
        from the Directory API.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param api_response: Parametrized object representing the API response.
        :param expected_domains: Parametrized list representing the expected domains.
        """
        provider = self._provider()

        directory = mocker.Mock()
        provider._services["directory"] = directory

        mock_domains = mocker.Mock()
        domains_ctx_manager = mocker.MagicMock()
        domains_ctx_manager.__enter__.return_value = mock_domains
        domains_ctx_manager.__exit__.return_value = False
        directory.domains.return_value = domains_ctx_manager
        mock_domains.list.return_value.execute.return_value = api_response

        result = provider.list_domains()
        assert result == expected_domains

    @pytest.mark.parametrize(
        ("api_response", "expected_aliases"),
        LIST_ALIAS_DOMAINS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_list_alias_domains(
        self,
        mocker,
        api_response,
        expected_aliases
    ):
        """
        Verifies Provider.list_alias_domains() returns the `domainAliases` list
        from the Directory API.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param mock_build: Fixture that patches the googleapiclient.discovery build() method.
        :param api_response: Parametrized object representing the API response.
        :param expected_aliases: Parametrized list representing the expected domain aliases.
        """
        provider = self._provider()

        directory = mocker.Mock()
        provider._services["directory"] = directory

        mock_aliases = mocker.Mock()
        alias_ctx_manager = mocker.MagicMock()
        alias_ctx_manager.__enter__.return_value = mock_aliases
        alias_ctx_manager.__exit__.return_value = False
        directory.domainAliases.return_value = alias_ctx_manager
        mock_aliases.list.return_value.execute.return_value = api_response

        result = provider.list_alias_domains()
        assert result == expected_aliases

    @pytest.mark.parametrize(
        ("domains", "query_response", "expected_spf_records"),
        GET_SPF_RECORDS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_spf_records(
        self,
        mocker,
        domains,
        query_response,
        expected_spf_records
    ):
        """
        Verifies Provider.get_spf_records() queries/returns the expected
        TXT records for each domain; returns expected output with `domain`,
        `rdata`, and `log` keys.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param domains: Parametrized set of domains to query for SPF records.
        :param query_response: Parametrized mapping of domain to query response.
        :param expected_spf_records: Parametrized list representing the SPF results.
        """
        provider = self._provider()

        def query_side_effect(domain):
            return query_response[domain]
        mock_query = mocker.patch.object(
            provider._dns_client, "query", side_effect=query_side_effect
        )

        result = provider.get_spf_records(domains)
        sorted_result = sorted(result, key=lambda x: x["domain"])
        sorted_expected = sorted(expected_spf_records, key=lambda x: x["domain"])
        assert sorted_result == sorted_expected
        assert mock_query.call_count == len(domains)

    @pytest.mark.parametrize(
        ("domains", "query_responses", "expected_dkim_records"),
        GET_DKIM_RECORDS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_dkim_records(
        self,
        mocker,
        domains,
        query_responses,
        expected_dkim_records
    ):
        """
        Verifies Provider.get_dkim_records() queries DKIM TXT records
        using the configured selectors and returns expected output.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param domains: Parametrized set of domains to query for DKIM records.
        :param query_responses: Parametrized mapping of domain to query response.
        :param expected_dkim_records: Parametrized list representing the DKIM results.
        """
        provider = self._provider()

        def query_side_effect(qname):
            return query_responses.get(qname, {
                "answers": [],
                "nxdomain": False,
                "log_entries": []
            })

        mock_query = mocker.patch.object(
            provider._dns_client,
            "query",
            side_effect=query_side_effect
        )

        result = provider.get_dkim_records(domains)
        result_map = {
            item["domain"]: {
                "rdata": item["rdata"],
                "log": item["log"]
            }
            for item in result
        }

        for expected in expected_dkim_records:
            domain = expected["domain"]
            assert domain in result_map
            assert result_map[domain]["rdata"] == expected["rdata"]

            result_log = result_map[domain]["log"]
            for expected_log in expected.get("log", []):
                assert expected_log in result_log, \
                f"Log entry {expected_log} not found for domain {domain}: {result_log}"

        assert mock_query.call_count >= len(domains)

    @pytest.mark.usefixtures("mock_build")
    def test_get_dkim_records_checks_every_selector(self, mocker):
        """
        A revoked key under an earlier selector must not hide the key published
        under a later one.
        """
        provider = self._provider()
        records = {
            "google._domainkey.example.com": ["v=DKIM1; p="],
            "selector1._domainkey.example.com": ["v=DKIM1; k=rsa; p=MIIB"],
        }
        mocker.patch.object(
            provider._dns_client,
            "query",
            side_effect=lambda qname: {"answers": records.get(qname, []), "log_entries": []}
        )

        result = provider.get_dkim_records({"example.com"})

        assert result[0]["rdata"] == ["v=DKIM1; p=", "v=DKIM1; k=rsa; p=MIIB"]

    @pytest.mark.parametrize(
        ("domains", "query_responses", "expected_dmarc_records"),
        GET_DMARC_RECORDS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_dmarc_records(
        self,
        mocker,
        domains,
        query_responses,
        expected_dmarc_records
    ):
        """
        Verifies Provider.get_dmarc_records() queries DMARC TXT records
        at "_dmarc.<domain>" and returns expected results.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param domains: Parametrized set of domains/subdomains to query for DMARC records.
        :param query_responses: Parametrized mapping of query name, e.g. "_dmarc.example.com",
        to the DNS client response object that contains `answers`, `nxdomain`, and `log_entries`.
        :param expected_dmarc_records: Parametrized list representing the DMARC results.
        """
        provider = self._provider()

        def query_side_effect(qname):
            return query_responses.get(qname, {
                "answers": [],
                "nxdomain": False,
                "log_entries": ["unexpected query"]
            })

        mock_query = mocker.patch.object(
            provider._dns_client,
            "query",
            side_effect=query_side_effect
        )

        result = provider.get_dmarc_records(domains)

        sorted_result = sorted(result, key=lambda x: x["domain"])
        sorted_expected = sorted(expected_dmarc_records, key=lambda x: x["domain"])
        assert sorted_result == sorted_expected
        assert mock_query.call_count >= len(domains)

    @pytest.mark.parametrize(
        "cases",
        GET_DNSINFO_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_dnsinfo(self, mocker, cases):
        """
        Verify if get_dnsinfo() collects verified base and alias domains,
        calls the respective methods (get_spf_records, get_dkim_records, etc.),
        then returns aggregated results in the expected key format. The test cases
        defined here confirm if the correct domains/alias domains are returned,
        returns the expected object format for domains/alias domains, spf_records,
        dkim_records, and dmarc_records.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing domain and DNS record information.
        """
        provider = self._provider()

        base_domains = cases["base_domains"]
        alias_domains = cases["alias_domains"]
        spf_output = cases["spf_output"]
        dkim_output = cases["dkim_output"]
        dmarc_output = cases["dmarc_output"]
        expected_calls = cases["expected_calls"]

        mocker.patch.object(provider, "list_domains", return_value=base_domains)
        mocker.patch.object(provider, "list_alias_domains", return_value=alias_domains)

        spf_mock = mocker.patch.object(provider, "get_spf_records", return_value=spf_output)
        spf_mock.__name__ = "get_spf_records"
        dkim_mock = mocker.patch.object(provider, "get_dkim_records", return_value=dkim_output)
        dkim_mock.__name__ = "get_dkim_records"
        dmarc_mock = mocker.patch.object(provider, "get_dmarc_records", return_value=dmarc_output)
        dmarc_mock.__name__ = "get_dmarc_records"

        result = provider.get_dnsinfo()

        if expected_calls:
            assert result["domains"] == cases.get("expected_base_domains", ["example.com"])
            assert result["alias_domains"] == cases.get("expected_alias_domains", ["alias.com"])
            assert result["spf_records"] == spf_output
            assert result["dkim_records"] == dkim_output
            assert result["dmarc_records"] == dmarc_output

            # Verify DNS methods are added to successful calls
            assert "get_spf_records" in provider._successful_calls
            assert "get_dkim_records" in provider._successful_calls
            assert "get_dmarc_records" in provider._successful_calls
        else:
            assert not result["domains"]
            assert not result["alias_domains"]
            assert not result["spf_records"]
            assert not result["dkim_records"]
            assert not result["dmarc_records"]

            spf_mock.assert_not_called()
            dkim_mock.assert_not_called()
            dmarc_mock.assert_not_called()

    @pytest.mark.parametrize(
        "cases",
        GET_SUPER_ADMIN_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_super_admins(
        self,
        mocker,
        cases
    ):
        """
        Verify if Provider.get_super_admins() retrieves admin users
        from the Directory API.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing user list and expected results.
        """
        provider = self._provider()

        users_resource = mocker.Mock(name="users_resource")
        users_ctx_manager = mocker.MagicMock(name="users_ctx_manager")
        users_ctx_manager.__enter__.return_value = users_resource
        users_ctx_manager.__exit__.return_value = False

        # users() context manager returns users resource passed into _get_list
        provider._services["directory"].users.return_value = users_ctx_manager

        # Patch _get_list for API success/fail cases
        get_list_mock = mocker.patch.object(Provider, "_get_list", autospec=True)
        if cases["get_list_raises"]:
            get_list_mock.side_effect = cases["get_list_raises"]
        else:
            get_list_mock.return_value = cases["user_list"]

        if cases["expect_success_call"]:
            result = provider.get_super_admins()
        else:
            with pytest.warns(
                RuntimeWarning,
                match="Exception thrown while getting super admins; outputs will be incorrect"
            ):
                result = provider.get_super_admins()

        assert result == cases["expected"]

        if cases["expect_success_call"]:
            assert ApiReference.LIST_USERS.value in provider._successful_calls
            assert ApiReference.LIST_USERS.value not in provider._unsuccessful_calls

            get_list_mock.assert_called_once()
            resource_arg, item_arg = get_list_mock.call_args.args[:2]
            assert resource_arg is users_resource
            assert item_arg == "users"
            # "test_customer" is the default customer specified in _provider() above
            assert get_list_mock.call_args.kwargs["customer"] == "test_customer"
            assert get_list_mock.call_args.kwargs["query"] == "isAdmin=True"
        else:
            assert ApiReference.LIST_USERS.value not in provider._successful_calls
            assert ApiReference.LIST_USERS.value in provider._unsuccessful_calls

    @pytest.mark.parametrize(
        "cases",
        GET_OU_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_ous(self, mocker, cases):
        """
        Verifies Provider.get_ous() gets OUs from the Directory API
        and returns the raw OU list. These tests cover successful API response
        with multiple OUs, no OUs, API exceptions, and correct
        successful/unsuccessful ApiReference calls.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param mock_build: Fixture that patches the googleapiclient.discovery build() method.
        :param cases: Parametrized test cases containing metadata for OU response/exceptions.
        """
        provider = self._provider()

        # Clear calls since get_toplevel_ou is called during provider initialization.
        # get_toplevel_ou calls the same ApiReference.LIST_OUS, so it'll be listed
        # under successful_calls prior to get_ous() being called.
        provider._successful_calls.clear()
        provider._unsuccessful_calls.clear()

        orgunits_resource = mocker.Mock(name="orgunits_resource")
        orgunits_ctx_manager = mocker.MagicMock(name="orgunits_ctx_manager")
        orgunits_ctx_manager.__enter__.return_value = orgunits_resource
        orgunits_ctx_manager.__exit__.return_value = False

        provider._services["directory"].orgunits.return_value = orgunits_ctx_manager

        if cases["raises"] is not None:
            orgunits_resource.list.return_value.execute.side_effect = cases["raises"]

            with pytest.warns(RuntimeWarning, match="Exception thrown while getting top level OU"):
                result = provider.get_ous()
        else:
            orgunits_resource.list.return_value.execute.return_value = cases["api_response"]
            result = provider.get_ous()

        assert result == cases["expected"]

        if cases["expect_success_call"]:
            assert ApiReference.LIST_OUS.value in provider._successful_calls
            assert ApiReference.LIST_OUS.value not in provider._unsuccessful_calls

            # If successful, verify API was called with correct parameters
            orgunits_resource.list.assert_called_once_with(
                customerId="test_customer",
                type="allIncludingParent"
            )
        else:
            assert ApiReference.LIST_OUS.value not in provider._successful_calls
            assert ApiReference.LIST_OUS.value in provider._unsuccessful_calls

    @pytest.mark.parametrize(
            "cases",
            GET_TOPLEVEL_OU_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_toplevel_ou(self, mocker, cases):
        """
        Verifies if Provider.get_toplevel_ou() gets the tenant's
        root OU. These test cases the presence of a root OU, absence of a root OU,
        exception handling for warning/raise, and RefreshError exceptions
        if access to the requested API is denied.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing metadata for OU response/exceptions.
        """
        provider = self._provider()

        provider._successful_calls.clear()
        provider._unsuccessful_calls.clear()

        orgunits_resource = mocker.Mock(name="orgunits_resource")
        orgunits_ctx_manager = mocker.MagicMock(name="orgunits_ctx_manager")
        orgunits_ctx_manager.__enter__.return_value = orgunits_resource
        orgunits_ctx_manager.__exit__.return_value = False
        provider._services["directory"].orgunits.return_value = orgunits_ctx_manager

        if cases["raises"] is not None:
            orgunits_resource.list.return_value.execute.side_effect = cases["raises"]

            if isinstance(cases["raises"], RefreshError):
                with pytest.raises(
                    RefreshError,
                    match="access_denied: Requested client not authorized"
                ):
                    provider.get_toplevel_ou()
            else:
                with pytest.warns(
                    RuntimeWarning,
                    match="Exception thrown while getting top level OU"
                ):
                    with pytest.raises(Exception, match="API error"):
                        provider.get_toplevel_ou()

            # No return value for exception cases, set to the default expected value
            result = cases["expected"]
        else:
            orgunits_resource.list.return_value.execute.return_value = cases["api_response"]
            result = provider.get_toplevel_ou()

        assert result == cases["expected"]

        if cases["expect_success_call"]:
            assert ApiReference.LIST_OUS.value in provider._successful_calls
            assert ApiReference.LIST_OUS.value not in provider._unsuccessful_calls

            orgunits_resource.list.assert_called_once_with(
                customerId="test_customer",
                orgUnitPath="/",
                type="allIncludingParent"
            )
        else:
            assert ApiReference.LIST_OUS.value not in provider._successful_calls
            # get_toplevel_ou re-raises the exception in _check_scopes(exc),
            # so _unsuccessful_calls may not be recorded.

    @pytest.mark.parametrize(
        "cases",
        GET_TENANT_INFO_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_tenant_info(self, mocker, cases):
        """
        Verifies if Provider.get_tenant_info() gets the tenant/customer
        metadata. These test cases cover successful calls to customers.get().execute(),
        handling cases where a primary domain is missing, exception handling,
        and correct successful/unsuccessful ApiReference calls.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing metadata
                      for tenant info response/exceptions.
        """
        provider = self._provider()

        provider._successful_calls.clear()
        provider._unsuccessful_calls.clear()
        provider._top_ou = "Root OU"

        customers_resource = mocker.Mock(name="customers_resource")
        provider._services["directory"].customers.return_value = customers_resource
        get_request = mocker.Mock(name="customers_get_request")
        customers_resource.get.return_value = get_request

        if cases["customer_side_effect"] is not None:
            get_request.execute.side_effect = cases["customer_side_effect"]
        else:
            get_request.execute.return_value = cases["customer_execute"]

        # We're not testing list_domains, mock with parametrized value
        mocker.patch.object(provider, "list_domains", return_value=cases["domains"])

        if cases["expect_warning"]:
            with pytest.warns(
                RuntimeWarning,
                match="Exception thrown while retrieving customer list"
            ):
                with pytest.raises(UnboundLocalError):
                    provider.get_tenant_info()

            assert ApiReference.LIST_CUSTOMERS.value in provider._unsuccessful_calls
        else:
            result = provider.get_tenant_info()
            assert result == cases["expected"]
            assert ApiReference.LIST_CUSTOMERS.value not in provider._unsuccessful_calls

        customers_resource.get.assert_called_once_with(customerKey="test_customer")
        get_request.execute.assert_called_once()

    @pytest.mark.parametrize(
        "cases",
        GET_GWS_LOGS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_gws_logs(self, mocker, cases):
        """
        Verifies if Provider.get_gws_logs() retrieves Admin logs and
        filters them by the requested product/event type. These test
        cases cover calls to Provider._get_list() for reports.activities().list
        results, filtering on different events, and exception handling.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing metadata for GWS logs response/exceptions.
        """
        provider = self._provider()

        activities_resource = mocker.Mock(name="activities_resource")
        activities_ctx_manager = mocker.MagicMock(name="activities_ctx_manager")
        activities_ctx_manager.__enter__.return_value = activities_resource
        activities_ctx_manager.__exit__.return_value = False
        provider._services["reports"].activities.return_value = activities_ctx_manager

        get_list = mocker.patch.object(Provider, "_get_list", return_value=cases["reports"])

        if cases["expect_warning"]:
            with pytest.warns(
                RuntimeWarning,
                match="An exception was thrown while getting the logs"
            ):
                result = provider.get_gws_logs(products=cases["products"], event=cases["event"])
        else:
            result = provider.get_gws_logs(products=cases["products"], event=cases["event"])

        assert result == cases["expected"]

        get_list.assert_called_once_with(
            activities_resource,
            "items",
            userKey="all",
            applicationName="admin",
            eventName=cases["event"]
        )

    @pytest.mark.parametrize(
        "cases",
        GET_GROUP_SETTINGS_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_group_settings(self, mocker, cases):
        """
        Verifies Provider.get_group_settings() lists groups from the Directory
        API and then gets group settings from the Groups Settings API.
        These test cases cover successful listing of groups, successful retrieval of
        each group's settings, Directory API exceptions, Groups Settings API
        exceptions, and correct successful/unsuccessful ApiReference calls.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing metadata for OU response/exceptions.
        """
        provider = self._provider()

        directory_service = provider._services["directory"]
        groups_service = provider._services["groups"]

        ds_groups_resource = mocker.Mock(name="ds_groups_resource")
        ds_ctx_manager = mocker.MagicMock(name="ds_ctx_manager")
        ds_ctx_manager.__enter__.return_value = ds_groups_resource
        ds_ctx_manager.__exit__.return_value = False
        directory_service.groups.return_value = ds_ctx_manager

        gs_groups_resource = mocker.Mock(name="gs_groups_resource")
        gs_ctx_manager = mocker.MagicMock(name="gs_ctx_manager")
        gs_ctx_manager.__enter__.return_value = gs_groups_resource
        gs_ctx_manager.__exit__.return_value = False
        groups_service.groups.return_value = gs_ctx_manager

        get_list_mock = mocker.patch.object(Provider, "_get_list")
        get_list_mock.side_effect = cases["directory_side_effect"] or None
        get_list_mock.return_value = cases["groups_list_return"]

        gs_get_request = mocker.Mock(name="gs_get_request")
        if cases["groups_side_effect"] is not None:
            gs_get_request.execute.side_effect = cases["groups_side_effect"]
        else:
            gs_get_request.execute.side_effect = cases["groups_expected"]

        gs_groups_resource.get.return_value = gs_get_request

        warning_expected = (cases["directory_side_effect"] is not None or
                            cases["groups_side_effect"] is not None)

        if warning_expected:
            with pytest.warns(
                RuntimeWarning,
                match="Exception thrown while getting group settings; outputs will be incorrect"
            ):
                result = provider.get_group_settings()

            assert result == { "group_settings": [] }
            assert ApiReference.LIST_GROUPS.value not in provider._successful_calls
            assert ApiReference.GET_GROUP.value not in provider._successful_calls
            assert ApiReference.LIST_GROUPS.value in provider._unsuccessful_calls
            assert ApiReference.GET_GROUP.value in provider._unsuccessful_calls
        else:
            result = provider.get_group_settings()
            assert result == { "group_settings": cases["groups_expected"] }
            assert ApiReference.LIST_GROUPS.value in provider._successful_calls
            assert ApiReference.GET_GROUP.value in provider._successful_calls
            assert ApiReference.LIST_GROUPS.value not in provider._unsuccessful_calls
            assert ApiReference.GET_GROUP.value not in provider._unsuccessful_calls

            assert gs_groups_resource.get.call_count == len(cases["groups_list_return"])
            for group in cases["groups_list_return"]:
                gs_groups_resource.get.assert_any_call(groupUniqueId=group["email"])
            assert gs_get_request.execute.call_count == len(cases["groups_list_return"])

        get_list_mock.assert_called_once_with(
            ds_groups_resource,
            "groups",
            customer="test_customer"
        )

    @staticmethod
    def _setup_license_data_mock(mocker, provider, cases):
        """
        Configure licensing API mocks for get_license_data() tests.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param provider: Provider instance under test.
        :param cases: Parametrized test case metadata.
        """
        mocker.patch.object(provider, "list_domains", return_value=cases["domains"])
        mocker.patch(
            "scubagoggles.provider.KNOWN_PRODUCT_IDS",
            cases["product_ids"],
        )

        license_assignments = mocker.Mock(name="license_assignments")
        licensing_service = mocker.Mock(name="licensing_service")
        licensing_service.licenseAssignments.return_value = license_assignments

        product_pages = cases.get("product_responses", {})

        def list_for_product(**kwargs):
            product_id = kwargs["productId"]
            pages = product_pages[product_id]
            if pages == "raises":
                raise Exception(f"{product_id} unavailable")
            if pages == "raises_global":
                response = mocker.Mock()
                response.status = 403
                response.reason = (
                    'Enterprise License Manager API has not been used in project '
                    '123 before or it is disabled.'
                )
                raise HttpError(response, b'accessNotConfigured')

            if kwargs.get("pageToken"):
                page = pages[1]
            else:
                page = pages[0]

            request = mocker.Mock(name=f"license_request_{product_id}")
            request.execute.return_value = page
            return request

        license_assignments.listForProduct.side_effect = list_for_product

        if cases.get("build_raises") is not None:
            mocker.patch(
                "scubagoggles.provider.build",
                side_effect=cases["build_raises"],
            )
        else:
            def build_side_effect(service_name, version, **_kwargs):
                if service_name == "licensing" and version == "v1":
                    return licensing_service
                return mocker.Mock(name=f"{service_name}_{version}")

            mocker.patch("scubagoggles.provider.build", side_effect=build_side_effect)

        return license_assignments

    @pytest.mark.parametrize(
        "cases",
        GET_LICENSE_DATA_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_license_data(self, mocker, cases):
        """
        Verifies Provider.get_license_data() aggregates license assignments
        per SKU, handles pagination and partial product failures, and records
        successful/unsuccessful ApiReference calls.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing license API metadata.
        """
        provider = self._provider()
        provider._successful_calls.clear()
        provider._unsuccessful_calls.clear()

        license_assignments = self._setup_license_data_mock(mocker, provider, cases)

        if cases.get("expect_warning"):
            with pytest.warns(
                RuntimeWarning,
                match="Exception thrown while getting license data; "
                      "subscription table will be omitted"
            ):
                result = provider.get_license_data(quiet=True)
        elif cases.get("expect_product_warning"):
            with pytest.warns(
                RuntimeWarning,
                match="Exception thrown while getting license data for "
            ):
                result = provider.get_license_data(quiet=True)
        else:
            result = provider.get_license_data(quiet=True)

        assert result == cases["expected"]

        api_call = ApiReference.LIST_LICENSE_ASSIGNMENTS.value
        if cases["expect_success_call"]:
            assert api_call in provider._successful_calls
            assert api_call not in provider._unsuccessful_calls
        else:
            assert api_call not in provider._successful_calls
            assert api_call in provider._unsuccessful_calls

        if cases.get("build_raises") is None and cases["product_responses"]:
            license_assignments.listForProduct.assert_any_call(
                productId=cases["product_ids"][0],
                customerId=cases["expected_customer_id"],
                maxResults=1000,
            )
            if "expected_api_calls" in cases:
                assert (
                    license_assignments.listForProduct.call_count
                    == cases["expected_api_calls"]
                )

    @pytest.mark.usefixtures("mock_build")
    def test_is_global_license_failure(self, mocker):
        """Verifies systemic license API failures are detected for fail-fast."""
        response = mocker.Mock()
        response.status = 403
        response.reason = 'Forbidden'
        content = (
            b'{"error":{"errors":[{"reason":"accessNotConfigured"}],'
            b'"message":"Enable licensing.googleapis.com"}}'
        )
        assert Provider._is_global_license_failure(HttpError(response, content))

        response.reason = (
            'Enterprise License Manager API has not been used in project '
            '123 before or it is disabled.'
        )
        assert Provider._is_global_license_failure(HttpError(response, b''))

        response.status = 404
        assert not Provider._is_global_license_failure(
            HttpError(response, b'Not Found')
        )

    @pytest.mark.parametrize(
        "cases",
        GET_LIST_CASES
    )
    @pytest.mark.usefixtures("mock_build")
    def test_get_list(self, mocker, cases):
        """
        Verifies Provider._get_list() handles single-page responses,
        multi-page pagination, empty responses, and missing item keys.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing page responses and expected results.
        """
        provider = self._provider()

        mock_resource = mocker.Mock()

        mock_requests = []
        for page_response in cases["pages"]:
            mock_request = mocker.Mock()
            mock_request.execute.return_value = page_response
            mock_requests.append(mock_request)

        # First request from _get_list()
        mock_resource.list.return_value = mock_requests[0]

        list_next_returns = mock_requests[1:] + [None]
        mock_resource.list_next.side_effect = list_next_returns

        result = provider._get_list(mock_resource, cases["item_key"], query="test=true")

        assert result == cases["expected"]
        mock_resource.list.assert_called_once_with(query="test=true")

        for mock_request in mock_requests:
            mock_request.execute.assert_called_once()

        assert mock_resource.list_next.call_count == len(cases["pages"])

    @pytest.mark.usefixtures("mock_build")
    def test_check_scopes(self, mocker):
        """
        Verifies if Provider._check_scopes() handles auth-related
        exceptions.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        """
        provider = self._provider()

        provider._credentials = mocker.Mock()
        provider._credentials.scopes = ["scopeA", "scopeB"]

        log_error = mocker.patch("scubagoggles.provider.log.error")

        denied_exc = Exception("access_denied: Requested client not authorized.")
        with pytest.raises(Exception) as excinfo:
            provider._check_scopes(denied_exc)

        assert excinfo.value is denied_exc
        log_error.assert_called_once_with(
            "Your credential may be missing one of the following scopes: %s",
            ["scopeA", "scopeB"],
        )

        log_error.reset_mock()
        other_exc = Exception("some other error")
        with pytest.raises(Exception) as excinfo:
            provider._check_scopes(other_exc)

        assert excinfo.value is other_exc
        log_error.assert_not_called()

    @pytest.mark.usefixtures("mock_build")
    def test_is_privileged_role(self):
        """Verifies privileged role classification logic."""
        assert Provider._is_privileged_role({"isSuperAdminRole": True})
        assert Provider._is_privileged_role({"roleName": "SERVICES ADMIN"})
        assert Provider._is_privileged_role({
            "rolePrivileges": [{"privilegeName": "USERS_ALL"}]
        })
        assert not Provider._is_privileged_role({
            "roleName": "Help Desk",
            "rolePrivileges": [{"privilegeName": "NOT_PRIVILEGED"}]
        })

    @pytest.mark.usefixtures("mock_build")
    def test_collect_privileged_user_ids(self, mocker):
        """Verifies role/user aggregation for privileged IDs."""
        provider = self._provider()
        users = [
            {"id": "super-1", "isAdmin": True, "isDelegatedAdmin": False},
            {"id": "delegated-1", "isAdmin": False, "isDelegatedAdmin": True},
            {"id": "normal-1", "isAdmin": False, "isDelegatedAdmin": False},
        ]

        directory = provider._services["directory"]
        roles_resource = mocker.Mock(name="roles_resource")
        roles_ctx = mocker.MagicMock(name="roles_ctx")
        roles_ctx.__enter__.return_value = roles_resource
        roles_ctx.__exit__.return_value = False
        directory.roles.return_value = roles_ctx

        assignments_resource = mocker.Mock(name="assignments_resource")
        assignments_ctx = mocker.MagicMock(name="assignments_ctx")
        assignments_ctx.__enter__.return_value = assignments_resource
        assignments_ctx.__exit__.return_value = False
        directory.roleAssignments.return_value = assignments_ctx

        get_list_mock = mocker.patch.object(Provider, "_get_list", autospec=True)
        get_list_mock.side_effect = [
            [
                {"roleId": "role-priv", "roleName": "GROUPS ADMIN"},
                {"roleId": "role-unpriv", "roleName": "Help Desk"}
            ],
            [
                {"assigneeType": "USER", "assignedTo": "normal-1", "roleId": "role-priv"},
                {"assigneeType": "GROUP", "assignedTo": "group-1", "roleId": "role-priv"},
                {"assigneeType": "USER", "assignedTo": "normal-2", "roleId": "role-unpriv"}
            ]
        ]

        result = provider._collect_privileged_user_ids(users)
        assert result == {"super-1", "delegated-1", "normal-1"}

    @pytest.mark.usefixtures("mock_build")
    def test_get_privileged_users_error_propagation(self, mocker):
        """Verifies privileged_users_error and unsuccessful API references."""
        provider = self._provider()
        mocker.patch.object(
            provider,
            "_list_directory_users",
            side_effect=Exception("roles unavailable")
        )

        with pytest.warns(
            RuntimeWarning,
            match="Exception thrown while getting privileged users"
        ):
            result = provider.get_privileged_users()

        assert not result["privileged_users"]
        assert result["privileged_users_error"] == "roles unavailable"
        assert ApiReference.LIST_ROLES.value in provider._unsuccessful_calls
        assert ApiReference.LIST_ROLE_ASSIGNMENTS.value in provider._unsuccessful_calls
        assert ApiReference.LIST_USERS.value in provider._unsuccessful_calls

    @pytest.mark.usefixtures("mock_build")
    def test_get_cloud_identity_customer_parent_my_customer(self, mocker):
        """Verifies my_customer alias resolves to canonical customer id."""
        provider = self._provider(customer_id="my_customer")
        customers_resource = mocker.Mock(name="customers_resource")
        provider._services["directory"].customers.return_value = customers_resource
        customers_resource.get.return_value.execute.return_value = {"id": "C00abc123"}

        result = provider._get_cloud_identity_customer_parent()
        assert result == "customers/C00abc123"
        customers_resource.get.assert_called_once_with(customerKey="my_customer")

    @pytest.mark.usefixtures("mock_build")
    def test_get_cloud_identity_customer_parent_my_customer_missing_id(self, mocker):
        """Verifies alias resolution fails when canonical customer id missing."""
        provider = self._provider(customer_id="my_customer")
        customers_resource = mocker.Mock(name="customers_resource")
        provider._services["directory"].customers.return_value = customers_resource
        customers_resource.get.return_value.execute.return_value = {}

        with pytest.raises(RuntimeError, match="Unable to resolve canonical customer id"):
            provider._get_cloud_identity_customer_parent()

    @pytest.mark.usefixtures("mock_build")
    def test_get_inbound_sso_assignments_pagination(self, mocker):
        """Verifies paged inbound SSO responses are combined correctly."""
        provider = self._provider(customer_id="test_customer")
        session = mocker.Mock(name="authorized_session")
        response_page_1 = mocker.Mock(name="response_page_1")
        response_page_1.raise_for_status.return_value = None
        response_page_1.json.return_value = {
            "inboundSsoAssignments": [{"name": "a1"}],
            "nextPageToken": "next"
        }
        response_page_2 = mocker.Mock(name="response_page_2")
        response_page_2.raise_for_status.return_value = None
        response_page_2.json.return_value = {
            "inboundSsoAssignments": [{"name": "a2"}]
        }
        session.get.side_effect = [response_page_1, response_page_2]
        mocker.patch("scubagoggles.provider.auth_requests.AuthorizedSession",
                     return_value=session)

        result = provider.get_inbound_sso_assignments()
        assert result == {
            "inbound_sso_assignments": [{"name": "a1"}, {"name": "a2"}],
            "inbound_sso_assignments_error": None
        }
        assert ApiReference.LIST_INBOUND_SSO_ASSIGNMENTS.value in provider._successful_calls
        assert session.get.call_count == 2
        first_call_params = session.get.call_args_list[0].kwargs["params"]
        assert first_call_params["filter"] == 'customer=="customers/test_customer"'
        session.close.assert_called_once()

    @pytest.mark.usefixtures("mock_build")
    def test_get_inbound_sso_assignments_error_propagation(self, mocker):
        """Verifies inbound_sso_assignments_error on request failures."""
        provider = self._provider(customer_id="test_customer")
        session = mocker.Mock(name="authorized_session")
        session.get.side_effect = Exception("cloud identity denied")
        mocker.patch("scubagoggles.provider.auth_requests.AuthorizedSession",
                     return_value=session)

        with pytest.warns(
            RuntimeWarning,
            match="Exception thrown while getting inbound SSO assignments"
        ):
            result = provider.get_inbound_sso_assignments()

        assert not result["inbound_sso_assignments"]
        assert result["inbound_sso_assignments_error"] == "cloud identity denied"
        assert ApiReference.LIST_INBOUND_SSO_ASSIGNMENTS.value in provider._unsuccessful_calls
        session.close.assert_called_once()

    @pytest.mark.usefixtures("mock_build")
    def test_get_inbound_sso_assignments_customer_parent_error_propagation(self, mocker):
        """Verifies customer-parent resolution failures are handled gracefully."""
        provider = self._provider(customer_id="my_customer")
        mocker.patch.object(
            provider,
            "_get_cloud_identity_customer_parent",
            side_effect=RuntimeError("Unable to resolve canonical customer id")
        )
        authorized_session = mocker.patch(
            "scubagoggles.provider.auth_requests.AuthorizedSession"
        )

        with pytest.warns(
            RuntimeWarning,
            match="Exception thrown while getting inbound SSO assignments"
        ):
            result = provider.get_inbound_sso_assignments()

        assert not result["inbound_sso_assignments"]
        assert result["inbound_sso_assignments_error"] == "Unable to resolve canonical customer id"
        assert ApiReference.LIST_INBOUND_SSO_ASSIGNMENTS.value in provider._unsuccessful_calls
        authorized_session.assert_not_called()

    @pytest.mark.parametrize(
        ("dns_answers", "expected"),
        PARSE_DMARC_RECORD_CASES
    )
    def test_parse_dmarc_record(
        self,
        dns_answers,
        expected
    ):
        """
        Verify if Provider.get_super_admins() retrieves admin users
        from the Directory API.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases containing user list and expected results.
        """

        # note that parse_dmarc_record is a static function so we don't actually need to use the
        # instantiated provider. It also doesn't actually make any DNS queries or call any APIs so
        # no need to mock that
        assert Provider._parse_dmarc_record(dns_answers) == expected

    @pytest.mark.parametrize("cases", COLLECT_ORGANIZATIONAL_UNITS_CASES)
    @pytest.mark.usefixtures("mock_build")
    def test_collect_organizational_units(self, mocker, cases):
        """
        Verifies Provider._collect_organizational_units() gathers OU data
        and OU names, and warns when get_ous() fails.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases for OU collection.
        """
        provider = self._provider()
        provider._top_ou = cases["top_ou"]

        if cases["get_ous_raises"] is not None:
            mocker.patch.object(
                provider, "get_ous", side_effect=cases["get_ous_raises"]
            )
        else:
            mocker.patch.object(
                provider, "get_ous", return_value=cases["ous_response"]
            )

        if cases["expect_warning"]:
            with pytest.warns(
                RuntimeWarning,
                match="Exception thrown while getting tenant data"
            ):
                result = provider._collect_organizational_units()
        else:
            result = provider._collect_organizational_units()

        for key in cases["expected_keys"]:
            assert key in result

        if cases["expected_ou_names"] is not None:
            assert set(result["organizational_unit_names"]) == cases["expected_ou_names"]
            assert result["organizational_units"] == cases["ous_response"]
        else:
            assert "organizational_unit_names" not in result

    @pytest.mark.parametrize("cases", COLLECT_GWS_LOGS_CASES)
    @pytest.mark.usefixtures("mock_build")
    def test_collect_gws_logs(self, mocker, cases):
        """
        Verifies Provider._collect_gws_logs() merges per-event logs into the
        product aggregator and tracks API call success/failure.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases for log collection.
        """
        provider = self._provider()

        if cases["get_gws_logs_raises"] is not None:
            mocker.patch.object(
                provider, "get_gws_logs", side_effect=cases["get_gws_logs_raises"]
            )
        else:
            mocker.patch.object(
                provider,
                "get_gws_logs",
                side_effect=cases["get_gws_logs_side_effect"]
            )

        if cases["expect_warning"]:
            with pytest.warns(
                RuntimeWarning,
                match="Provider Exception thrown while getting the logs"
            ):
                result = provider._collect_gws_logs(cases["products"], quiet=True)
        else:
            result = provider._collect_gws_logs(cases["products"], quiet=True)

        assert result == cases["expected"]

        if cases["expect_success_call"]:
            assert ApiReference.LIST_ACTIVITIES.value in provider._successful_calls
        else:
            assert ApiReference.LIST_ACTIVITIES.value not in provider._successful_calls

        if cases["expect_unsuccessful_call"]:
            assert ApiReference.LIST_ACTIVITIES.value in provider._unsuccessful_calls
        else:
            assert ApiReference.LIST_ACTIVITIES.value not in provider._unsuccessful_calls

    @pytest.mark.parametrize("cases", ASSEMBLE_PROVIDER_ITEMS_CASES)
    @pytest.mark.usefixtures("mock_build")
    def test_assemble_provider_items(self, mocker, cases):
        """
        Verifies Provider._assemble_provider_items() packs logs under
        {product}_logs keys and collects optional DNS / commoncontrols data.

        :param mocker: pytest-mock fixture used to create mocks/patch functions.
        :param cases: Parametrized test cases for provider item assembly.
        """
        provider = self._provider()

        if cases["get_tenant_info_raises"] is not None:
            mocker.patch.object(
                provider,
                "get_tenant_info",
                side_effect=cases["get_tenant_info_raises"]
            )
        else:
            mocker.patch.object(
                provider, "get_tenant_info", return_value=cases["tenant_info"]
            )

        mocker.patch.object(
            provider, "get_dnsinfo", return_value=cases["dns_info"] or {}
        )
        mocker.patch.object(
            provider, "get_group_settings", return_value=cases["group_settings"] or {}
        )

        if cases["include_commoncontrols"]:
            mocker.patch.object(
                provider, "get_super_admins", return_value={"super_admins": []}
            )
            mocker.patch.object(
                provider, "get_privileged_users", return_value={"privileged_users": []}
            )
            mocker.patch.object(
                provider,
                "get_inbound_sso_assignments",
                return_value={"inbound_sso_assignments": []}
            )
            mocker.patch.object(
                provider, "get_license_data", return_value={"license_data": {}}
            )

        if cases["expect_warning"]:
            with pytest.warns(
                RuntimeWarning,
                match="Uncaught Exception thrown while getting other data"
            ):
                result = provider._assemble_provider_items(
                    cases["product_to_items"],
                    cases["product_to_logs"],
                    quiet=True
                )
        else:
            result = provider._assemble_provider_items(
                cases["product_to_items"],
                cases["product_to_logs"],
                quiet=True
            )

        for key in cases["expected_log_keys"]:
            assert key in result
            product = key.removesuffix("_logs")
            assert result[key] == {"items": cases["product_to_logs"][product]}

        if not cases["expect_warning"]:
            assert result["tenant_info"] == cases["tenant_info"]
            assert "group_settings" in result

        if cases["expect_dns"]:
            assert "spf_records" in result
        else:
            assert "spf_records" not in result

        if cases["expect_commoncontrols"]:
            assert "super_admins" in result
            assert "privileged_users" in result
            assert "inbound_sso_assignments" in result
            assert "license_data" in result

    @pytest.mark.usefixtures("mock_build")
    def test_call_gws_providers_orchestration(self, mocker):
        """
        Verifies call_gws_providers() calls the three submethods in order,
        attaches policies, and returns the final product_to_items dict.
        """
        provider = self._provider()

        ou_data = {
            "organizational_units": {"organizationUnits": []},
            "organizational_unit_names": ["", "Root OU"],
        }
        product_logs = {"si": [{"id": "1"}]}
        assembled = {
            **ou_data,
            "policies": {"policy": True},
            "si_logs": {"items": [{"id": "1"}]},
            "tenant_info": {"ID": "t1"},
        }

        collect_ous = mocker.patch.object(
            provider, "_collect_organizational_units", return_value=ou_data
        )
        collect_logs = mocker.patch.object(
            provider, "_collect_gws_logs", return_value=product_logs
        )
        assemble = mocker.patch.object(
            provider, "_assemble_provider_items", return_value=assembled
        )

        mock_policy_api = mocker.MagicMock()
        mock_policy_api.__enter__.return_value = mock_policy_api
        mock_policy_api.__exit__.return_value = False
        mock_policy_api.get_policies.return_value = {"policy": True}
        mock_policy_api.verify.return_value = set()
        mocker.patch("scubagoggles.provider.PolicyAPI", return_value=mock_policy_api)

        provider._successful_calls = {"ok"}
        provider._unsuccessful_calls = set()
        provider._missing_policies = set()

        result = provider.call_gws_providers(["si"], quiet=True)

        collect_ous.assert_called_once_with()
        collect_logs.assert_called_once_with(["si"], True)
        assemble.assert_called_once()
        assert assemble.call_args.args[0]["policies"] == {"policy": True}
        assert assemble.call_args.args[1] == product_logs

        assert result["successful_calls"] == ["ok"]
        assert result["unsuccessful_calls"] == []
        assert result["missing_policies"] == []
        assert result["si_logs"] == {"items": [{"id": "1"}]}
