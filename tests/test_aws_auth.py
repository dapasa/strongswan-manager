"""Unit tests for AWS IAM Identity Center authentication (AUTH_MODE=aws).

Tests cover:
  - Token validation (prefix, base64url decode, URL structural checks)
  - STS call and caller parsing
  - Admin path (AdministratorAccess → all features)
  - Feature computation via SimulatePrincipalPolicy
  - User upsert (create vs update, deactivated kill switch)

All external calls (STS HTTP, IAM) are mocked.
asyncio_mode = "auto" is set in pyproject.toml — no @pytest.mark.asyncio needed.
"""
from __future__ import annotations

import base64
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

# Minimal env so the app loads with AUTH_MODE=aws before any import
os.environ.setdefault("AUTH_MODE", "aws")
os.environ.setdefault("JWT_SECRET_KEY", "test-secret-key-for-aws-auth-tests-only")
os.environ.setdefault("AWS_IDENTITY_ACCOUNT_ID", "590183967565")
os.environ.setdefault("AWS_IDENTITY_AUDIENCE", "strongswan-manager-dev")
os.environ.setdefault("KMS_PSK_KEY_ID", "alias/strongswan-psk-test")
os.environ.setdefault("VPN_PRIMARY_INSTANCE_NAME", "vpn-primary")
os.environ.setdefault("VPN_SECONDARY_INSTANCE_NAME", "vpn-secondary")

from app.auth.aws_auth import (
    _ADMIN_POLICY_ARN,
    _SSO_ARN_RE,
    _TOKEN_PREFIX,
    _is_email,
    _validate_presigned_url,
    compute_features,
    is_admin,
    parse_caller,
    validate_and_decode_token,
)
from app.exceptions import AuthenticationError, AuthorizationError


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_valid_url(
    *,
    host: str = "sts.us-east-1.amazonaws.com",
    path: str = "/",
    action: str = "GetCallerIdentity",
    version: str = "2011-06-15",
    signed_headers: str = "host;x-amz-date;x-strongswan-manager-id",
    expires: str = "300",
) -> str:
    return (
        f"https://{host}{path}"
        f"?Action={action}"
        f"&Version={version}"
        f"&X-Amz-Algorithm=AWS4-HMAC-SHA256"
        f"&X-Amz-Credential=ASIAXXX"
        f"&X-Amz-Date=20261203T000000Z"
        f"&X-Amz-Expires={expires}"
        f"&X-Amz-SignedHeaders={signed_headers}"
        f"&X-Amz-Signature=abc123"
    )


def _encode_token(url: str) -> str:
    encoded = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
    return f"{_TOKEN_PREFIX}{encoded}"


# ---------------------------------------------------------------------------
# Token validation
# ---------------------------------------------------------------------------


class TestValidateAndDecodeToken:
    def test_valid_token_returns_url(self):
        url = _make_valid_url()
        token = _encode_token(url)
        decoded = validate_and_decode_token(token)
        assert decoded == url

    def test_missing_prefix_raises(self):
        url = _make_valid_url()
        encoded = base64.urlsafe_b64encode(url.encode()).rstrip(b"=").decode()
        with pytest.raises(AuthenticationError, match="missing prefix"):
            validate_and_decode_token(encoded)

    def test_invalid_base64_raises(self):
        with pytest.raises(AuthenticationError, match="base64url"):
            validate_and_decode_token(f"{_TOKEN_PREFIX}!!!not-base64!!!")

    def test_http_scheme_rejected(self):
        url = _make_valid_url().replace("https://", "http://")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="scheme must be https"):
            validate_and_decode_token(token)

    def test_wrong_host_rejected(self):
        url = _make_valid_url(host="evil.example.com")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="unexpected STS host"):
            validate_and_decode_token(token)

    def test_non_root_path_rejected(self):
        url = _make_valid_url(path="/some/path")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="path must be /"):
            validate_and_decode_token(token)

    def test_wrong_action_rejected(self):
        url = _make_valid_url(action="GetSessionToken")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="Action must be GetCallerIdentity"):
            validate_and_decode_token(token)

    def test_wrong_version_rejected(self):
        url = _make_valid_url(version="2010-01-01")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="Version must be 2011-06-15"):
            validate_and_decode_token(token)

    def test_audience_missing_from_signed_headers_rejected(self):
        url = _make_valid_url(signed_headers="host;x-amz-date")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="x-strongswan-manager-id"):
            validate_and_decode_token(token)

    def test_expires_too_large_rejected(self):
        url = _make_valid_url(expires="901")
        token = _encode_token(url)
        with pytest.raises(AuthenticationError, match="X-Amz-Expires exceeds 900"):
            validate_and_decode_token(token)

    def test_expires_exactly_900_accepted(self):
        url = _make_valid_url(expires="900")
        token = _encode_token(url)
        decoded = validate_and_decode_token(token)
        assert decoded == url

    def test_sts_amazonaws_com_accepted(self):
        url = _make_valid_url(host="sts.amazonaws.com")
        token = _encode_token(url)
        decoded = validate_and_decode_token(token)
        assert decoded == url


# ---------------------------------------------------------------------------
# Caller parsing
# ---------------------------------------------------------------------------


class TestParseCaller:
    _VALID_ARN = (
        "arn:aws:sts::590183967565:assumed-role/"
        "AWSReservedSSO_NetworkEngineer_abc123/frankie@example.com"
    )

    def test_valid_caller(self):
        result = {
            "Account": "590183967565",
            "Arn": self._VALID_ARN,
        }
        arn, role_name, perm_set, session = parse_caller(result, "590183967565")
        assert role_name == "AWSReservedSSO_NetworkEngineer_abc123"
        assert perm_set == "NetworkEngineer"
        assert session == "frankie@example.com"
        assert arn == self._VALID_ARN

    def test_wrong_account_rejected(self):
        result = {"Account": "999999999999", "Arn": self._VALID_ARN}
        with pytest.raises(AuthenticationError, match="not the expected account"):
            parse_caller(result, "590183967565")

    def test_non_sso_arn_rejected(self):
        result = {
            "Account": "590183967565",
            "Arn": "arn:aws:iam::590183967565:user/someuser",
        }
        with pytest.raises(AuthenticationError, match="SSO assumed-role pattern"):
            parse_caller(result, "590183967565")

    def test_non_sso_role_rejected(self):
        # Role name does not start with AWSReservedSSO_
        result = {
            "Account": "590183967565",
            "Arn": "arn:aws:sts::590183967565:assumed-role/MyCustomRole/session",
        }
        with pytest.raises(AuthenticationError, match="SSO assumed-role pattern"):
            parse_caller(result, "590183967565")


# ---------------------------------------------------------------------------
# Admin check
# ---------------------------------------------------------------------------


def _make_paginator_iam(policy_arns: list[str]) -> MagicMock:
    """Return a mock IAM client whose paginator yields one page of attached policies."""
    iam = MagicMock()
    pages = [{"AttachedPolicies": [{"PolicyArn": a} for a in policy_arns]}]
    paginator = MagicMock()
    paginator.paginate.return_value = iter(pages)
    iam.get_paginator.return_value = paginator
    return iam


class TestIsAdmin:
    _ROLE_ARN = (
        "arn:aws:iam::590183967565:role/aws-reserved/sso.amazonaws.com/"
        "AWSReservedSSO_NetworkEngineer_abc123"
    )

    def test_admin_access_returns_true(self):
        iam = _make_paginator_iam([_ADMIN_POLICY_ARN])
        assert is_admin(iam, self._ROLE_ARN) is True

    def test_non_admin_returns_false(self):
        iam = _make_paginator_iam(["arn:aws:iam::aws:policy/ReadOnlyAccess"])
        assert is_admin(iam, self._ROLE_ARN) is False

    def test_empty_policies_returns_false(self):
        iam = _make_paginator_iam([])
        assert is_admin(iam, self._ROLE_ARN) is False


# ---------------------------------------------------------------------------
# Feature computation
# ---------------------------------------------------------------------------


def _make_settings(
    *,
    account: str = "590183967565",
    region: str = "us-east-1",
    config_bucket: str = "dev-strongswan-config",
    capture_bucket: str = "dev-strongswan-captures",
    route_tables: list[str] | None = None,
) -> MagicMock:
    s = MagicMock()
    s.aws_identity_account_id = account
    s.aws_region = region
    s.strongswan_config_bucket = config_bucket
    s.capture_bucket = capture_bucket
    s.managed_route_table_ids = route_tables if route_tables is not None else ["rtb-aaa111"]
    return s


def _make_simulate_iam(allowed_actions: set[str]) -> MagicMock:
    """Return a mock IAM client where only actions in allowed_actions are 'allowed'."""

    def _simulate(**kwargs):
        action = kwargs["ActionNames"][0]
        decision = "allowed" if action in allowed_actions else "explicitDeny"
        return {
            "EvaluationResults": [
                {"EvalDecision": decision, "EvalActionName": action}
            ]
        }

    iam = MagicMock()
    iam.simulate_principal_policy.side_effect = _simulate
    return iam


class TestComputeFeatures:
    _ROLE_ARN = (
        "arn:aws:iam::590183967565:role/aws-reserved/sso.amazonaws.com/"
        "AWSReservedSSO_NetworkEngineer_abc123"
    )

    def test_all_allowed(self):
        iam = _make_simulate_iam({"s3:PutObject", "ec2:CreateRoute", "ssm:StartSession"})
        settings = _make_settings()
        features = compute_features(iam, self._ROLE_ARN, settings, [])
        assert set(features) == {
            "tunnels.write",
            "tunnels.psk",
            "iptables.snat",
            "iptables.filter",
            "routes.write",
            "tunnels.connect",
            "capture.headers",
        }

    def test_none_allowed(self):
        iam = _make_simulate_iam(set())
        settings = _make_settings()
        features = compute_features(iam, self._ROLE_ARN, settings, [])
        assert features == []

    def test_only_s3_allowed(self):
        # s3:PutObject allowed → tunnels.write, tunnels.psk, iptables.snat,
        # iptables.filter, capture.headers; ec2/ssm not allowed → no routes/connect
        iam = _make_simulate_iam({"s3:PutObject"})
        settings = _make_settings(route_tables=["rtb-aaa111"])
        features = compute_features(iam, self._ROLE_ARN, settings, [])
        assert "tunnels.write" in features
        assert "tunnels.psk" in features
        assert "iptables.snat" in features
        assert "iptables.filter" in features
        assert "capture.headers" in features
        assert "routes.write" not in features
        assert "tunnels.connect" not in features

    def test_no_config_bucket_skips_s3_features(self):
        iam = _make_simulate_iam({"s3:PutObject", "ec2:CreateRoute", "ssm:StartSession"})
        settings = _make_settings(config_bucket="")
        features = compute_features(iam, self._ROLE_ARN, settings, [])
        assert "tunnels.write" not in features
        assert "tunnels.psk" not in features
        assert "iptables.snat" not in features
        assert "iptables.filter" not in features

    def test_no_route_tables_skips_routes_write(self):
        iam = _make_simulate_iam({"s3:PutObject", "ec2:CreateRoute", "ssm:StartSession"})
        settings = _make_settings(route_tables=[])
        features = compute_features(iam, self._ROLE_ARN, settings, [])
        assert "routes.write" not in features

    def test_instance_arns_passed_to_ssm_simulate(self):
        iam = _make_simulate_iam({"ssm:StartSession"})
        settings = _make_settings(config_bucket="", capture_bucket="", route_tables=[])
        instance_arns = ["arn:aws:ec2:us-east-1:590183967565:instance/i-0abc123"]
        compute_features(iam, self._ROLE_ARN, settings, instance_arns)

        # Verify the simulate call used the concrete instance ARN
        call_kwargs = iam.simulate_principal_policy.call_args_list[0][1]
        assert call_kwargs["ResourceArns"] == instance_arns
        # ContextEntries must include the StrongSwan tag
        ctx = {e["ContextKeyName"]: e["ContextKeyValues"] for e in call_kwargs["ContextEntries"]}
        assert ctx.get("ssm:resourceTag/StrongSwan") == ["true"]

    def test_wildcard_arn_used_when_no_instance_ids(self):
        iam = _make_simulate_iam({"ssm:StartSession"})
        settings = _make_settings(config_bucket="", capture_bucket="", route_tables=[])
        compute_features(iam, self._ROLE_ARN, settings, [])

        call_kwargs = iam.simulate_principal_policy.call_args_list[0][1]
        assert any("instance/*" in r for r in call_kwargs["ResourceArns"])


# ---------------------------------------------------------------------------
# User upsert
# ---------------------------------------------------------------------------


class TestUpsertAwsUser:
    def _make_db(self, existing_user: MagicMock | None = None) -> AsyncMock:
        db = AsyncMock()
        db.add = MagicMock()  # SQLAlchemy session.add() is synchronous
        db.delete = MagicMock()  # session.delete() is also synchronous
        result = MagicMock()
        result.scalar_one_or_none.return_value = existing_user
        result.scalars.return_value.all.return_value = []
        db.execute = AsyncMock(return_value=result)
        return db

    async def test_creates_new_user(self):
        from app.auth.aws_auth import upsert_aws_user

        db = self._make_db(existing_user=None)
        settings = _make_settings()

        with patch(
            "app.auth.aws_auth._lookup_shortcut_member_id",
            new=AsyncMock(return_value=None),
        ):
            await upsert_aws_user(
                db,
                account="590183967565",
                session_name="frankie@example.com",
                role="operator",
                enabled_features=["tunnels.write"],
                settings=settings,
            )

        db.add.assert_called()
        # First add call is the User object
        added = db.add.call_args_list[0][0][0]
        assert added.sub == "aws:590183967565:frankie@example.com"
        assert added.email == "frankie@example.com"
        assert added.role == "operator"

    async def test_deactivated_user_raises(self):
        from app.auth.aws_auth import upsert_aws_user

        existing = MagicMock()
        existing.is_active = False
        db = self._make_db(existing_user=existing)
        settings = _make_settings()

        with pytest.raises(AuthorizationError, match="deactivated"):
            await upsert_aws_user(
                db,
                account="590183967565",
                session_name="frankie@example.com",
                role="operator",
                enabled_features=[],
                settings=settings,
            )

    async def test_non_email_session_name_sets_empty_email(self):
        from app.auth.aws_auth import upsert_aws_user

        db = self._make_db(existing_user=None)
        settings = _make_settings()

        with patch(
            "app.auth.aws_auth._lookup_shortcut_member_id",
            new=AsyncMock(return_value=None),
        ):
            await upsert_aws_user(
                db,
                account="590183967565",
                session_name="frankie",
                role="viewer",
                enabled_features=[],
                settings=settings,
            )

        added = db.add.call_args_list[0][0][0]
        assert added.email == ""
        assert added.display_name == "frankie"


# ---------------------------------------------------------------------------
# is_email helper
# ---------------------------------------------------------------------------


def test_is_email_with_email():
    assert _is_email("frankie@example.com") is True


def test_is_email_without_at():
    assert _is_email("frankieexample") is False


def test_is_email_without_domain_dot():
    assert _is_email("frankie@localhost") is False
