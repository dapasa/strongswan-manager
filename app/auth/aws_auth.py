"""AWS IAM Identity Center authentication via vvconnect presigned STS tokens.

Flow:
  1. vvconnect presigns STS GetCallerIdentity with the user's SSO role credentials
     and delivers the token to the browser as a URL fragment.
  2. The browser POSTs the token to POST /api/v1/auth/aws.
  3. This module validates the token format (SSRF protection), calls STS, verifies
     the caller, resolves IAM permissions, and upserts the user.

Security notes:
  - Token validation is strict: only https://sts.us-east-1.amazonaws.com/ or
    sts.amazonaws.com are accepted. Any other URL is rejected before making a
    network call (SSRF protection).
  - The audience header (x-strongswan-manager-id) is included in the STS
    presigned signature, so it cannot be stripped without invalidating the URL.
  - The presigned URL and token are never written to logs.
"""

from __future__ import annotations

import base64
import re
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlparse

import boto3
import httpx
from botocore.exceptions import ClientError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import TIER1_PERMISSION_KEYS, Server, User, UserPermission
from app.exceptions import AuthenticationError, AuthorizationError, InfrastructureError
from app.logging_config import get_logger
from app.services import audit

if TYPE_CHECKING:
    from fastapi import Request
    from app.config import Settings

logger = get_logger(__name__)

# Token prefix
_TOKEN_PREFIX = "ssm-aws-v1."

# Allowed STS hosts
_ALLOWED_STS_HOSTS = {"sts.us-east-1.amazonaws.com", "sts.amazonaws.com"}

# SSO assumed-role ARN pattern: arn:aws:sts::<acct>:assumed-role/AWSReservedSSO_<PermSet>_<suffix>/<session>
_SSO_ARN_RE = re.compile(
    r"^arn:aws:sts::(?P<account>\d+):assumed-role/"
    r"(?P<role_name>AWSReservedSSO_(?P<permission_set>[^_]+)_[^/]+)/"
    r"(?P<session>.+)$"
)

# AdministratorAccess managed policy ARN
_ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

# HTTP timeout for the STS call (seconds)
_STS_TIMEOUT_SECONDS = 10


# ---------------------------------------------------------------------------
# Token validation (SSRF protection)
# ---------------------------------------------------------------------------


def validate_and_decode_token(token: str) -> str:
    """Validate token format and return the presigned URL.

    Raises AuthenticationError on any validation failure.
    Token content and URL are never logged.
    """
    if not token.startswith(_TOKEN_PREFIX):
        raise AuthenticationError("Invalid token format: missing prefix")

    encoded = token[len(_TOKEN_PREFIX):]

    # base64url-decode without padding
    # Add padding back for Python's decoder
    padding = 4 - len(encoded) % 4
    if padding != 4:
        encoded = encoded + "=" * padding
    try:
        url = base64.urlsafe_b64decode(encoded).decode("utf-8")
    except Exception:
        raise AuthenticationError("Invalid token: base64url decoding failed")

    _validate_presigned_url(url)
    return url


def _validate_presigned_url(url: str) -> None:
    """Validate the presigned URL structure.

    Raises AuthenticationError if any validation fails.
    URL is not logged.
    """
    try:
        parsed = urlparse(url)
    except Exception:
        raise AuthenticationError("Invalid token: URL parsing failed")

    # Scheme must be https
    if parsed.scheme != "https":
        raise AuthenticationError("Invalid token: URL scheme must be https")

    # Host must be an allowed STS endpoint
    if parsed.netloc not in _ALLOWED_STS_HOSTS:
        raise AuthenticationError("Invalid token: unexpected STS host")

    # Path must be /
    if parsed.path not in ("", "/"):
        raise AuthenticationError("Invalid token: URL path must be /")

    # Parse query string
    try:
        qs = parse_qs(parsed.query, keep_blank_values=True)
    except Exception:
        raise AuthenticationError("Invalid token: URL query parsing failed")

    def _get_one(key: str) -> str | None:
        vals = qs.get(key)
        return vals[0] if vals else None

    # Required query params
    if _get_one("Action") != "GetCallerIdentity":
        raise AuthenticationError("Invalid token: Action must be GetCallerIdentity")

    if _get_one("Version") != "2011-06-15":
        raise AuthenticationError("Invalid token: Version must be 2011-06-15")

    # SignedHeaders must include x-strongswan-manager-id (audience binding)
    signed_headers_raw = _get_one("X-Amz-SignedHeaders") or ""
    signed_headers = {h.strip().lower() for h in signed_headers_raw.split(";")}
    if "x-strongswan-manager-id" not in signed_headers:
        raise AuthenticationError("Invalid token: x-strongswan-manager-id not in X-Amz-SignedHeaders")

    # X-Amz-Expires must be present and <= 900
    expires_str = _get_one("X-Amz-Expires")
    if not expires_str:
        raise AuthenticationError("Invalid token: X-Amz-Expires missing")
    try:
        expires = int(expires_str)
    except ValueError:
        raise AuthenticationError("Invalid token: X-Amz-Expires not an integer")
    if expires > 900:
        raise AuthenticationError("Invalid token: X-Amz-Expires exceeds 900")


# ---------------------------------------------------------------------------
# STS call
# ---------------------------------------------------------------------------


async def call_sts(url: str, audience: str) -> dict[str, Any]:
    """GET the presigned STS URL and return the GetCallerIdentity result dict.

    Raises AuthenticationError on any failure.
    URL is not logged.
    """
    try:
        async with httpx.AsyncClient(
            timeout=_STS_TIMEOUT_SECONDS,
            follow_redirects=False,
        ) as client:
            response = await client.get(
                url,
                headers={
                    "x-strongswan-manager-id": audience,
                    "Accept": "application/json",
                },
            )
    except httpx.TimeoutException:
        raise AuthenticationError("STS call timed out")
    except Exception as exc:
        raise AuthenticationError(f"STS call failed: {type(exc).__name__}")

    if response.status_code != 200:
        raise AuthenticationError(f"STS call returned HTTP {response.status_code}")

    try:
        body = response.json()
    except Exception:
        raise AuthenticationError("STS response is not valid JSON")

    # JSON response from STS GetCallerIdentity
    # Shape: {"GetCallerIdentityResponse": {"GetCallerIdentityResult": {"Account": "...", "Arn": "...", "UserId": "..."}}}
    try:
        result = body["GetCallerIdentityResponse"]["GetCallerIdentityResult"]
    except (KeyError, TypeError):
        raise AuthenticationError("Unexpected STS response shape")

    return result


# ---------------------------------------------------------------------------
# Caller validation
# ---------------------------------------------------------------------------


def parse_caller(result: dict[str, Any], expected_account: str) -> tuple[str, str, str, str]:
    """Validate the caller's account and ARN format.

    Returns (arn, role_name, permission_set_name, session_name).
    Raises AuthenticationError on validation failure.
    """
    account = result.get("Account", "")
    arn = result.get("Arn", "")

    if account != expected_account:
        raise AuthenticationError(f"Caller account {account} is not the expected account")

    m = _SSO_ARN_RE.match(arn)
    if not m:
        raise AuthenticationError("Caller ARN does not match expected SSO assumed-role pattern")

    return (
        arn,
        m.group("role_name"),
        m.group("permission_set"),
        m.group("session"),
    )


# ---------------------------------------------------------------------------
# IAM helpers
# ---------------------------------------------------------------------------


def _get_iam_client(settings: "Settings") -> Any:
    """Return a boto3 IAM client using the app's default credential chain."""
    return boto3.client("iam", region_name=settings.aws_region)


def resolve_role_arn(iam: Any, role_name: str) -> str:
    """Resolve the full IAM role ARN (with path) for an SSO-reserved role name.

    Raises AuthenticationError if the role cannot be found.
    """
    try:
        resp = iam.get_role(RoleName=role_name)
        return resp["Role"]["Arn"]
    except ClientError as exc:
        code = exc.response.get("Error", {}).get("Code", "")
        if code == "NoSuchEntity":
            raise AuthenticationError(f"IAM role '{role_name}' not found")
        raise InfrastructureError("iam", f"GetRole failed: {exc}") from exc


def is_admin(iam: Any, role_arn: str) -> bool:
    """Return True if the role has AdministratorAccess attached."""
    try:
        paginator = iam.get_paginator("list_attached_role_policies")
        for page in paginator.paginate(RoleName=_role_name_from_arn(role_arn)):
            for policy in page.get("AttachedPolicies", []):
                if policy.get("PolicyArn") == _ADMIN_POLICY_ARN:
                    return True
        return False
    except ClientError as exc:
        raise InfrastructureError("iam", f"ListAttachedRolePolicies failed: {exc}") from exc


def _role_name_from_arn(role_arn: str) -> str:
    """Extract the role name from an IAM role ARN."""
    # ARN format: arn:aws:iam::<acct>:role/<path>/<name> or arn:aws:iam::<acct>:role/<name>
    return role_arn.rsplit("/", 1)[-1]


def compute_features(
    iam: Any,
    role_arn: str,
    settings: "Settings",
    server_instance_arns: list[str],
) -> list[str]:
    """Compute the set of enabled Tier 1 features for the given IAM role.

    Uses one SimulatePrincipalPolicy call per feature. A feature is enabled only
    if every simulated resource evaluates to 'allowed'.

    Returns a list of enabled feature keys from TIER1_PERMISSION_KEYS.
    """
    acct = settings.aws_identity_account_id or ""
    config_bucket = settings.strongswan_config_bucket
    capture_bucket = settings.capture_bucket

    # Build the simulation spec per feature
    # (feature_key, action, resources, context_entries)
    specs: list[tuple[str, str, list[str], list[dict]]] = []

    if config_bucket:
        specs.append((
            "tunnels.write",
            "s3:PutObject",
            [f"arn:aws:s3:::{config_bucket}/connections/example.conf"],
            [],
        ))
        specs.append((
            "tunnels.psk",
            "s3:PutObject",
            [f"arn:aws:s3:::{config_bucket}/secrets/example.secrets"],
            [],
        ))
        specs.append((
            "iptables.snat",
            "s3:PutObject",
            [f"arn:aws:s3:::{config_bucket}/snat/example.conf"],
            [],
        ))
        specs.append((
            "iptables.filter",
            "s3:PutObject",
            [f"arn:aws:s3:::{config_bucket}/iptables-filter/example.conf"],
            [],
        ))

    rtbs = settings.managed_route_table_ids
    if rtbs:
        route_resources = [
            f"arn:aws:ec2:us-east-1:{acct}:route-table/{rtb}"
            for rtb in rtbs
        ]
        specs.append((
            "routes.write",
            "ec2:CreateRoute",
            route_resources,
            [],
        ))

    # tunnels.connect — use instance ARNs if available, else wildcard with tag context
    ssm_context = [{
        "ContextKeyName": "ssm:resourceTag/StrongSwan",
        "ContextKeyValues": ["true"],
        "ContextKeyType": "string",
    }]
    if server_instance_arns:
        ssm_resources = server_instance_arns
    else:
        ssm_resources = [f"arn:aws:ec2:us-east-1:{acct}:instance/*"]

    specs.append((
        "tunnels.connect",
        "ssm:StartSession",
        ssm_resources,
        ssm_context,
    ))

    if capture_bucket:
        # Prefix used by capture_service.py: captures/{id}.pcap
        specs.append((
            "capture.headers",
            "s3:PutObject",
            [f"arn:aws:s3:::{capture_bucket}/captures/1.pcap"],
            [],
        ))

    enabled: list[str] = []
    for feature_key, action, resources, context_entries in specs:
        if _simulate_allowed(iam, role_arn, action, resources, context_entries):
            enabled.append(feature_key)

    return enabled


def _simulate_allowed(
    iam: Any,
    role_arn: str,
    action: str,
    resources: list[str],
    context_entries: list[dict],
) -> bool:
    """Return True if SimulatePrincipalPolicy allows action on all resources."""
    try:
        kwargs: dict[str, Any] = {
            "PolicySourceArn": role_arn,
            "ActionNames": [action],
            "ResourceArns": resources,
        }
        if context_entries:
            kwargs["ContextEntries"] = context_entries

        resp = iam.simulate_principal_policy(**kwargs)
        results = resp.get("EvaluationResults", [])
        return all(r.get("EvalDecision") == "allowed" for r in results) and len(results) > 0
    except ClientError as exc:
        logger.warning(
            "iam_simulate_failed",
            action=action,
            error=str(exc),
        )
        return False


# ---------------------------------------------------------------------------
# User upsert
# ---------------------------------------------------------------------------


async def _lookup_shortcut_member_id(email: str, settings: "Settings") -> str | None:
    """Try to find a Shortcut member ID by email. Never raises."""
    from app.services.secrets_cache import resolve_shortcut_token

    try:
        token = resolve_shortcut_token(settings)
        if not token:
            return None

        async with httpx.AsyncClient(
            base_url="https://api.app.shortcut.com/api/v3",
            headers={"Shortcut-Token": token},
            timeout=10.0,
        ) as client:
            resp = await client.get("/members")
            if resp.status_code != 200:
                return None
            members = resp.json()
            if not isinstance(members, list):
                return None
            for m in members:
                profile = m.get("profile", {})
                if profile.get("email_address", "").lower() == email.lower():
                    return m.get("id")
    except Exception as exc:  # noqa: BLE001
        logger.warning("shortcut_member_lookup_failed", error=str(exc))
    return None


def _is_email(value: str) -> bool:
    """Heuristic: does the value look like an email address?"""
    return "@" in value and "." in value.split("@")[-1]


async def upsert_aws_user(
    db: AsyncSession,
    *,
    account: str,
    session_name: str,
    role: str,
    enabled_features: list[str],
    settings: "Settings",
    request: "Request | None" = None,
) -> User:
    """Upsert the user record for an AWS SSO caller.

    sub format: aws:<account>:<session_name>
    email: session_name if it looks like an email, else empty string
    display_name: session_name
    role: derived from admin check / feature count
    Tier 1 permissions: replaced with enabled_features

    A deactivated user (is_active=False) is rejected — the kill switch.
    """
    sub = f"aws:{account}:{session_name}"
    email = session_name if _is_email(session_name) else ""
    display_name = session_name

    result = await db.execute(select(User).where(User.sub == sub))
    user = result.scalar_one_or_none()

    if user is None:
        user = User(
            sub=sub,
            email=email,
            display_name=display_name,
            role=role,
            is_active=True,
        )
        db.add(user)
        await db.flush()
        logger.info("aws_user_created", sub=sub, role=role)
    else:
        if not user.is_active:
            raise AuthorizationError("Account is deactivated")
        user.email = email
        user.display_name = display_name
        user.role = role
        await db.flush()

    # Replace Tier 1 permissions atomically
    await _replace_tier1_permissions(db, user.id, enabled_features)

    # Try to resolve Shortcut member ID if not already set
    if not user.shortcut_member_id and email:
        sc_id = await _lookup_shortcut_member_id(email, settings)
        if sc_id:
            user.shortcut_member_id = sc_id
            await db.flush()
            logger.info("shortcut_member_id_resolved", user_id=user.id)

    return user


async def _replace_tier1_permissions(
    db: AsyncSession,
    user_id: int,
    feature_keys: list[str],
) -> None:
    """Replace all Tier 1 user_permissions rows with feature_keys."""
    valid_keys = set(TIER1_PERMISSION_KEYS)
    new_keys = {k for k in feature_keys if k in valid_keys}

    # Load existing
    result = await db.execute(
        select(UserPermission).where(UserPermission.user_id == user_id)
    )
    existing = {p.permission_key: p for p in result.scalars().all()}

    # Remove rows not in new set
    for key, perm_obj in existing.items():
        if key not in new_keys:
            await db.delete(perm_obj)

    # Add rows not yet in DB
    for key in new_keys:
        if key not in existing:
            db.add(UserPermission(user_id=user_id, permission_key=key))

    await db.flush()


# ---------------------------------------------------------------------------
# Full AWS auth flow
# ---------------------------------------------------------------------------


async def aws_login(
    token: str,
    db: AsyncSession,
    settings: "Settings",
    request: "Request | None" = None,
) -> tuple[User, str]:
    """Validate an AWS SSO token, derive permissions, upsert user, issue JWT.

    Returns (user, access_token).
    Raises AuthenticationError / AuthorizationError on any failure.
    Token and presigned URL are never logged.
    """
    # 1. Validate token format and extract presigned URL
    presigned_url = validate_and_decode_token(token)

    audience = settings.aws_identity_audience or ""
    expected_account = settings.aws_identity_account_id or ""

    # 2. Call STS
    sts_result = await call_sts(presigned_url, audience)

    # 3. Parse and validate caller
    arn, role_name, permission_set_name, session_name = parse_caller(sts_result, expected_account)

    logger.info(
        "aws_auth_caller_identified",
        permission_set=permission_set_name,
        # arn is not logged (may contain the session name which could identify the user)
    )

    # 4. Resolve IAM role ARN (with path)
    iam = _get_iam_client(settings)
    role_arn = resolve_role_arn(iam, role_name)

    # 5. Admin check
    admin = is_admin(iam, role_arn)

    if admin:
        derived_role = "admin"
        enabled_features = list(TIER1_PERMISSION_KEYS)
    else:
        # 6. Compute features — load server instance ARNs
        servers_result = await db.execute(
            select(Server).where(
                Server.deleted_at.is_(None),
                Server.ec2_instance_id.is_not(None),
            )
        )
        servers = list(servers_result.scalars().all())
        acct = expected_account
        region = settings.aws_region
        server_instance_arns = [
            f"arn:aws:ec2:{region}:{acct}:instance/{s.ec2_instance_id}"
            for s in servers
            if s.ec2_instance_id
        ]

        enabled_features = compute_features(iam, role_arn, settings, server_instance_arns)
        derived_role = "operator" if enabled_features else "viewer"

    logger.info(
        "aws_auth_permissions_computed",
        permission_set=permission_set_name,
        derived_role=derived_role,
        features=enabled_features,
    )

    # 7. Upsert user
    user = await upsert_aws_user(
        db,
        account=expected_account,
        session_name=session_name,
        role=derived_role,
        enabled_features=enabled_features,
        settings=settings,
        request=request,
    )

    # 8. Audit login
    from sqlalchemy import func
    user.last_login_at = func.now()
    await audit.log_action(
        db,
        user_id=user.id,
        entity_type="user",
        entity_id=user.id,
        action="login",
        new_state={
            "auth_mode": "aws",
            "permission_set": permission_set_name,
            "derived_role": derived_role,
            "features": enabled_features,
        },
        request=request,
    )
    await db.commit()

    # 9. Issue JWT with aws-mode lifetime
    from app.auth.local import create_access_token
    access_token = create_access_token(
        user_id=user.id,
        sub=user.sub,
        role=user.role,
        expire_minutes=settings.aws_auth_jwt_expire_minutes,
    )

    logger.info("aws_auth_success", user_id=user.id, permission_set=permission_set_name)
    return user, access_token
