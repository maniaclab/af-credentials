"""Tests for ProxyClient (af_credentials.proxy): the client side of the
x509/VOMS proxy and krb5 ticket redeem contracts --
``POST {broker_url}/v1/credentials/{x509,krb5}/redeem`` (see the module
docstring in proxy.py and this package's README for the exact
request/response shapes).
"""

from __future__ import annotations

import base64
import stat
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx2
import pytest

from af_credentials.proxy import (
    ProxyClient,
    ProxyNotAvailableError,
    ProxyRedeemError,
    ServiceXAccessToken,
)

BROKER_URL = "https://broker.af.example.org"
_REDEEM_PATH = "/v1/credentials/x509/redeem"

_PEM = "-----BEGIN CERTIFICATE-----\nfake-proxy-material\n-----END CERTIFICATE-----\n"
_DN = "/DC=ch/DC=cern/OU=Organic Units/OU=Users/CN=kratsg/CN=123456/CN=Giordon Stark"
_EXPIRES_AT = (datetime.now(UTC) + timedelta(hours=1)).isoformat()

_CCACHE_BYTES = b"fake-ccache-binary-content"
_PRINCIPAL = "gstark@CERN.CH"
_REALM = "CERN.CH"
_RENEW_UNTIL = (datetime.now(UTC) + timedelta(days=7)).isoformat()


def _redeem_response(
    *,
    status_code: int = 200,
    remaining_seconds: int = 3600,
    detail: str | dict[str, str] | None = None,
    nickname: str | None = None,
    voms_attributes: list[str] | None = None,
) -> dict[str, object]:
    if status_code != 200:
        return {"detail": detail or "error"}
    return {
        "pem": _PEM,
        "dn": _DN,
        "voms_attributes": voms_attributes
        if voms_attributes is not None
        else ["/atlas/Role=NULL/Capability=NULL"],
        "expires_at": _EXPIRES_AT,
        "remaining_seconds": remaining_seconds,
        "nickname": nickname,
    }


def _client_for(
    response_kwargs: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
    captured_requests: list[httpx2.Request] | None = None,
) -> httpx2.AsyncClient:
    body = _redeem_response(status_code=status_code, **(response_kwargs or {}))

    def handler(request: httpx2.Request) -> httpx2.Response:
        if captured_requests is not None:
            captured_requests.append(request)
        return httpx2.Response(status_code, json=body)

    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


def _krb5_redeem_response(
    *,
    status_code: int = 200,
    remaining_seconds: int = 3600,
    detail: str | None = None,
    renew_until: str | None = _RENEW_UNTIL,
) -> dict[str, object]:
    if status_code != 200:
        return {"detail": detail or "error"}
    return {
        "ccache_b64": base64.b64encode(_CCACHE_BYTES).decode(),
        "principal": _PRINCIPAL,
        "realm": _REALM,
        "expires_at": _EXPIRES_AT,
        "remaining_seconds": remaining_seconds,
        "renew_until": renew_until,
    }


def _krb5_client_for(
    response_kwargs: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
) -> httpx2.AsyncClient:
    body = _krb5_redeem_response(status_code=status_code, **(response_kwargs or {}))

    def handler(request: httpx2.Request) -> httpx2.Response:
        return httpx2.Response(status_code, json=body)

    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


_ACCESS_TOKEN = "eyJhbGciOiJSUzI1NiJ9.fake-servicex-access-token"


def _servicex_redeem_response(
    *,
    status_code: int = 200,
    remaining_seconds: int = 3600,
    detail: str | None = None,
    expires_at: str = _EXPIRES_AT,
) -> dict[str, object]:
    if status_code != 200:
        return {"detail": detail or "error"}
    return {
        "access_token": _ACCESS_TOKEN,
        "expires_at": expires_at,
        "remaining_seconds": remaining_seconds,
    }


def _servicex_client_for(
    response_kwargs: dict[str, Any] | None = None,
    *,
    status_code: int = 200,
    captured_requests: list[httpx2.Request] | None = None,
) -> httpx2.AsyncClient:
    body = _servicex_redeem_response(status_code=status_code, **(response_kwargs or {}))

    def handler(request: httpx2.Request) -> httpx2.Response:
        if captured_requests is not None:
            captured_requests.append(request)
        return httpx2.Response(status_code, json=body)

    return httpx2.AsyncClient(transport=httpx2.MockTransport(handler))


class TestKindParameter:
    async def test_default_kind_is_x509_and_posts_to_x509_path(self) -> None:
        requests: list[httpx2.Request] = []
        http_client = _client_for(captured_requests=requests)
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer"):
            pass

        assert str(requests[0].url) == f"{BROKER_URL}/v1/credentials/x509/redeem"

    async def test_explicit_krb5_kind_posts_to_krb5_path(self) -> None:
        requests: list[httpx2.Request] = []
        body = _krb5_redeem_response()

        def handler(request: httpx2.Request) -> httpx2.Response:
            requests.append(request)
            return httpx2.Response(200, json=body)

        http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with await client.ticket_file("bearer"):
            pass

        assert str(requests[0].url) == f"{BROKER_URL}/v1/credentials/krb5/redeem"

    async def test_explicit_servicex_kind_posts_to_servicex_path(self) -> None:
        requests: list[httpx2.Request] = []
        http_client = _servicex_client_for(captured_requests=requests)
        client = ProxyClient(BROKER_URL, kind="servicex", http_client=http_client)

        await client.access_token("bearer")

        assert str(requests[0].url) == f"{BROKER_URL}/v1/credentials/servicex/redeem"


class TestKindGuards:
    async def test_proxy_file_on_krb5_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL, kind="krb5")

        with pytest.raises(ValueError, match="krb5"):
            await client.proxy_file("bearer")

    async def test_pem_bytes_on_krb5_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL, kind="krb5")

        with pytest.raises(ValueError, match="krb5"):
            await client.pem_bytes("bearer")

    async def test_ticket_file_on_x509_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL)  # default kind="x509"

        with pytest.raises(ValueError, match="x509"):
            await client.ticket_file("bearer")

    async def test_ccache_bytes_on_x509_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL)

        with pytest.raises(ValueError, match="x509"):
            await client.ccache_bytes("bearer")

    async def test_access_token_on_x509_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL)  # default kind="x509"

        with pytest.raises(ValueError, match="x509"):
            await client.access_token("bearer")

    async def test_access_token_on_krb5_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL, kind="krb5")

        with pytest.raises(ValueError, match="krb5"):
            await client.access_token("bearer")

    async def test_proxy_file_on_servicex_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL, kind="servicex")

        with pytest.raises(ValueError, match="servicex"):
            await client.proxy_file("bearer")

    async def test_ticket_file_on_servicex_client_raises(self) -> None:
        client = ProxyClient(BROKER_URL, kind="servicex")

        with pytest.raises(ValueError, match="servicex"):
            await client.ticket_file("bearer")


class TestTicketFileHappyPath:
    async def test_sends_expected_request(self) -> None:
        requests: list[httpx2.Request] = []
        body = _krb5_redeem_response()

        def handler(request: httpx2.Request) -> httpx2.Response:
            requests.append(request)
            return httpx2.Response(200, json=body)

        http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with await client.ticket_file("my-bearer-token"):
            pass

        assert len(requests) == 1
        request = requests[0]
        assert request.method == "POST"
        assert str(request.url) == f"{BROKER_URL}/v1/credentials/krb5/redeem"
        assert request.headers["authorization"] == "Bearer my-bearer-token"
        assert request.content == b"{}"

    async def test_file_created_with_decoded_ccache_and_0600_permissions(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with await client.ticket_file("bearer") as handle:
            assert handle.path.exists()
            assert handle.path.read_bytes() == _CCACHE_BYTES
            mode = stat.S_IMODE(handle.path.stat().st_mode)
            assert mode == 0o600
            assert handle.principal == _PRINCIPAL
            assert handle.realm == _REALM

    async def test_directory_created_with_0700_permissions(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with await client.ticket_file("bearer") as handle:
            mode = stat.S_IMODE(handle.path.parent.stat().st_mode)
            assert mode == 0o700

    async def test_context_manager_deletes_file_on_exit(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        handle = await client.ticket_file("bearer")
        path = handle.path
        assert path.exists()
        with handle:
            pass
        assert not path.exists()

    async def test_renew_until_surfaced_when_present(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with await client.ticket_file("bearer") as handle:
            assert handle.renew_until is not None

    async def test_renew_until_none_when_not_renewable(self) -> None:
        http_client = _krb5_client_for(response_kwargs={"renew_until": None})
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with await client.ticket_file("bearer") as handle:
            assert handle.renew_until is None

    async def test_two_calls_get_independent_handles(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        first = await client.ticket_file("bearer")
        second = await client.ticket_file("bearer")

        assert first.path != second.path
        first.close()
        assert second.path.exists()
        second.close()


class TestCcacheBytes:
    async def test_returns_decoded_ccache_as_bytes(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        result = await client.ccache_bytes("bearer")

        assert result == _CCACHE_BYTES

    async def test_does_not_write_any_file(self) -> None:
        http_client = _krb5_client_for()
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        await client.ccache_bytes("bearer")

        assert client._dir is None


class TestKrb5NotAvailableAndErrors:
    async def test_404_raises_ticket_not_available(self) -> None:
        http_client = _krb5_client_for(
            status_code=404, response_kwargs={"detail": "no linked credential"}
        )
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with pytest.raises(ProxyNotAvailableError, match="no linked"):
            await client.ticket_file("bearer")

    async def test_short_remaining_raises_not_available(self) -> None:
        http_client = _krb5_client_for(response_kwargs={"remaining_seconds": 30})
        client = ProxyClient(
            BROKER_URL, kind="krb5", min_remaining=60.0, http_client=http_client
        )

        with pytest.raises(ProxyNotAvailableError, match="30"):
            await client.ticket_file("bearer")

    async def test_500_raises_redeem_error(self) -> None:
        http_client = _krb5_client_for(
            status_code=500, response_kwargs={"detail": "mint failed"}
        )
        client = ProxyClient(BROKER_URL, kind="krb5", http_client=http_client)

        with pytest.raises(ProxyRedeemError, match="mint failed"):
            await client.ticket_file("bearer")


class TestProxyFileHappyPath:
    async def test_sends_expected_request(self) -> None:
        requests: list[httpx2.Request] = []
        http_client = _client_for(captured_requests=requests)
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("my-bearer-token"):
            pass

        assert len(requests) == 1
        request = requests[0]
        assert request.method == "POST"
        assert str(request.url) == f"{BROKER_URL}{_REDEEM_PATH}"
        assert request.headers["authorization"] == "Bearer my-bearer-token"
        assert request.content == b"{}"

    async def test_file_created_with_content_and_0600_permissions(self) -> None:
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer") as handle:
            assert handle.path.exists()
            assert handle.path.read_text() == _PEM
            mode = stat.S_IMODE(handle.path.stat().st_mode)
            assert mode == 0o600
            assert handle.dn == _DN

    async def test_directory_created_with_0700_permissions(self) -> None:
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer") as handle:
            mode = stat.S_IMODE(handle.path.parent.stat().st_mode)
            assert mode == 0o700

    async def test_context_manager_deletes_file_on_exit(self) -> None:
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        handle = await client.proxy_file("bearer")
        path = handle.path
        assert path.exists()
        with handle:
            pass
        assert not path.exists()

    async def test_close_is_idempotent(self) -> None:
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        handle = await client.proxy_file("bearer")
        handle.close()
        handle.close()  # must not raise on an already-deleted file
        assert not handle.path.exists()

    async def test_two_calls_get_independent_handles(self) -> None:
        """No caching of handles across calls -- each proxy_file() call gets its own file, and closing one must not affect the other."""
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        first = await client.proxy_file("bearer")
        second = await client.proxy_file("bearer")

        assert first.path != second.path
        first.close()
        assert second.path.exists()
        second.close()


class TestProxyHandleNickname:
    async def test_nickname_surfaced_when_present(self) -> None:
        http_client = _client_for(response_kwargs={"nickname": "gstark"})
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer") as handle:
            assert handle.nickname == "gstark"

    async def test_nickname_null_reflects_extraction_failure(self) -> None:
        """`nickname: null` is a legitimate broker response -- VOMS attribute extraction can genuinely fail for a real user -- not a compat concern."""
        http_client = _client_for(response_kwargs={"nickname": None})
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer") as handle:
            assert handle.nickname is None

    async def test_missing_nickname_key_raises(self) -> None:
        """The broker always sends `nickname` now -- an absent key is a broker bug this client no longer tolerates."""
        body = {
            "pem": _PEM,
            "dn": _DN,
            "voms_attributes": ["/atlas/Role=NULL/Capability=NULL"],
            "expires_at": _EXPIRES_AT,
            "remaining_seconds": 3600,
        }

        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=body)

        http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(KeyError):
            await client.proxy_file("bearer")


class TestProxyHandleVomsAttributes:
    async def test_voms_attributes_surfaced_when_present(self) -> None:
        http_client = _client_for(
            response_kwargs={"voms_attributes": ["/atlas/Role=production"]}
        )
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer") as handle:
            assert handle.voms_attributes == ["/atlas/Role=production"]

    async def test_voms_attributes_empty_list_surfaced(self) -> None:
        http_client = _client_for(response_kwargs={"voms_attributes": []})
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with await client.proxy_file("bearer") as handle:
            assert handle.voms_attributes == []

    async def test_missing_voms_attributes_key_raises(self) -> None:
        """The broker always sends `voms_attributes` -- an absent key is a broker bug this client does not tolerate."""
        body = {
            "pem": _PEM,
            "dn": _DN,
            "expires_at": _EXPIRES_AT,
            "remaining_seconds": 3600,
            "nickname": None,
        }

        def handler(request: httpx2.Request) -> httpx2.Response:
            return httpx2.Response(200, json=body)

        http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(KeyError):
            await client.proxy_file("bearer")


class TestPemBytes:
    async def test_returns_pem_as_bytes(self) -> None:
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        result = await client.pem_bytes("bearer")

        assert result == _PEM.encode()

    async def test_does_not_write_any_file(self) -> None:
        http_client = _client_for()
        client = ProxyClient(BROKER_URL, http_client=http_client)

        await client.pem_bytes("bearer")

        assert client._dir is None  # whitebox: no lazy dir created


class TestProxyNotAvailable:
    async def test_404_raises_proxy_not_available_with_detail(self) -> None:
        http_client = _client_for(
            status_code=404,
            response_kwargs={"detail": "no linked .globus for this user"},
        )
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(ProxyNotAvailableError, match="no linked"):
            await client.proxy_file("bearer")

    async def test_short_remaining_raises_proxy_not_available(self) -> None:
        http_client = _client_for(response_kwargs={"remaining_seconds": 30})
        client = ProxyClient(BROKER_URL, min_remaining=60.0, http_client=http_client)

        with pytest.raises(ProxyNotAvailableError, match="30"):
            await client.proxy_file("bearer")

    async def test_remaining_exactly_at_floor_is_accepted(self) -> None:
        http_client = _client_for(response_kwargs={"remaining_seconds": 60})
        client = ProxyClient(BROKER_URL, min_remaining=60.0, http_client=http_client)

        handle = await client.proxy_file("bearer")
        handle.close()


class TestProxyRedeemError:
    async def test_500_raises_proxy_redeem_error(self) -> None:
        http_client = _client_for(
            status_code=500, response_kwargs={"detail": "mint failed"}
        )
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(ProxyRedeemError, match="mint failed"):
            await client.proxy_file("bearer")

    async def test_500_error_carries_status_code(self) -> None:
        http_client = _client_for(status_code=500)
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(ProxyRedeemError) as exc_info:
            await client.proxy_file("bearer")
        assert exc_info.value.status_code == 500

    @pytest.mark.parametrize(
        ("detail", "expected"),
        [
            pytest.param("plain message", "plain message", id="string"),
            pytest.param(
                {"error": "not_a_platform_member", "message": "Ask to join /af."},
                "Ask to join /af.",
                id="dict-with-message",
            ),
            pytest.param(
                {"error": "not_a_platform_member"},
                "not_a_platform_member",
                id="dict-error-only",
            ),
            pytest.param(
                {"reason": "other"},
                str({"reason": "other"}),
                id="dict-without-known-keys",
            ),
        ],
    )
    async def test_403_detail_shapes(
        self, detail: str | dict[str, str], expected: str
    ) -> None:
        http_client = _client_for(status_code=403, response_kwargs={"detail": detail})
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(ProxyRedeemError) as exc_info:
            await client.proxy_file("bearer")
        assert exc_info.value.detail == expected


class TestAccessTokenHappyPath:
    async def test_sends_expected_request(self) -> None:
        requests: list[httpx2.Request] = []
        http_client = _servicex_client_for(captured_requests=requests)
        client = ProxyClient(BROKER_URL, kind="servicex", http_client=http_client)

        await client.access_token("my-bearer-token")

        assert len(requests) == 1
        request = requests[0]
        assert request.method == "POST"
        assert str(request.url) == f"{BROKER_URL}/v1/credentials/servicex/redeem"
        assert request.headers["authorization"] == "Bearer my-bearer-token"
        assert request.content == b"{}"

    async def test_returns_servicex_access_token(self) -> None:
        http_client = _servicex_client_for()
        client = ProxyClient(BROKER_URL, kind="servicex", http_client=http_client)

        result = await client.access_token("bearer")

        assert isinstance(result, ServiceXAccessToken)
        assert result.access_token == _ACCESS_TOKEN
        assert result.expires_at == datetime.fromisoformat(_EXPIRES_AT)

    async def test_does_not_write_any_file(self) -> None:
        http_client = _servicex_client_for()
        client = ProxyClient(BROKER_URL, kind="servicex", http_client=http_client)

        await client.access_token("bearer")

        assert client._dir is None


class TestExpiresAtParsing:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("2030-01-02T03:04:05Z", datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)),
            ("2030-01-02T03:04:05+00:00", datetime(2030, 1, 2, 3, 4, 5, tzinfo=UTC)),
            (
                "2030-01-02T03:04:05.250000Z",
                datetime(2030, 1, 2, 3, 4, 5, 250000, tzinfo=UTC),
            ),
            (
                "2030-01-02T03:04:05.250000+00:00",
                datetime(2030, 1, 2, 3, 4, 5, 250000, tzinfo=UTC),
            ),
        ],
    )
    async def test_accepts_utc_timestamps(self, raw: str, expected: datetime) -> None:
        http_client = _servicex_client_for({"expires_at": raw})
        client = ProxyClient(
            BROKER_URL, kind="servicex", min_remaining=0, http_client=http_client
        )

        result = await client.access_token("bearer")

        assert result.expires_at == expected

    @pytest.mark.parametrize(
        ("raw", "message"),
        [
            ("not-a-timestamp", "Invalid isoformat string"),
            ("", "Invalid isoformat string"),
            ("2030-13-45T00:00:00Z", "month must be in 1..12"),
        ],
    )
    async def test_invalid_timestamp_raises_value_error(
        self, raw: str, message: str
    ) -> None:
        http_client = _servicex_client_for({"expires_at": raw})
        client = ProxyClient(
            BROKER_URL, kind="servicex", min_remaining=0, http_client=http_client
        )

        with pytest.raises(ValueError, match=message):
            await client.access_token("bearer")


class TestServiceXNotAvailableAndErrors:
    async def test_404_raises_not_available(self) -> None:
        http_client = _servicex_client_for(
            status_code=404, response_kwargs={"detail": "no linked refresh token"}
        )
        client = ProxyClient(BROKER_URL, kind="servicex", http_client=http_client)

        with pytest.raises(ProxyNotAvailableError, match="no linked"):
            await client.access_token("bearer")

    async def test_short_remaining_raises_not_available(self) -> None:
        http_client = _servicex_client_for(response_kwargs={"remaining_seconds": 30})
        client = ProxyClient(
            BROKER_URL, kind="servicex", min_remaining=60.0, http_client=http_client
        )

        with pytest.raises(ProxyNotAvailableError, match="30"):
            await client.access_token("bearer")

    async def test_500_raises_redeem_error(self) -> None:
        http_client = _servicex_client_for(
            status_code=500, response_kwargs={"detail": "redeem failed"}
        )
        client = ProxyClient(BROKER_URL, kind="servicex", http_client=http_client)

        with pytest.raises(ProxyRedeemError, match="redeem failed"):
            await client.access_token("bearer")


class TestTransportErrorsPropagate:
    async def test_connect_error_raises(self) -> None:
        def handler(request: httpx2.Request) -> httpx2.Response:
            raise httpx2.ConnectError("connection refused")

        http_client = httpx2.AsyncClient(transport=httpx2.MockTransport(handler))
        client = ProxyClient(BROKER_URL, http_client=http_client)

        with pytest.raises(httpx2.ConnectError):
            await client.proxy_file("bearer")
