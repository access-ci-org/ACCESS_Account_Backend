import json
import re
import ssl
import string
import xml.etree.ElementTree as ET
from asyncio import gather
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from enum import Enum
from typing import Annotated

import httpx
import jwt
from botocore.exceptions import ClientError
from botocore.exceptions import ConnectionError as BotoConnectionError
from fastapi import (
    APIRouter,
    Depends,
    FastAPI,
    HTTPException,
    Request,
    status,
)
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi_utilities import repeat_every
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy import delete
from sqlmodel import col
from starlette.exceptions import HTTPException as StarletteHTTPException

from auth import (
    TokenPayload,
    create_access_token,
    decode_otp_token,
    require_otp,
    require_otp_or_login,
    require_own_username_access,
    require_username_access,
)
from config import (
    ADMIN_USERNAMES,
    AWS_SNS_TOPIC_ARN,
    CILOGON_AUTHORIZATION_URL,
    CILOGON_LINK_CLIENT_ID,
    CILOGON_LOGIN_CLIENT_ID,
    CORS_ORIGINS,
    DEBUG,
    EXPIRED_OTP_CLEANUP_INTERVAL_SECONDS,
    IDP_BY_DOMAIN_CACHE_REFRESH_INTERVAL_SECONDS,
    OTP_LIFETIME_MINUTES,
    RATE_LIMIT_STORAGE_URL,
)
from database import OTPEntry, get_session, init_db
from models import (
    AcademicStatus,
    AcademicStatusResponse,
    AccountResponse,
    AddSSHKeyRequest,
    CountriesResponse,
    CreateAccountRequest,
    DegreesResponse,
    DomainResponse,
    HealthCheckResponse,
    IdentitiesResponse,
    Identity,
    IdP,
    JWTResponse,
    LinkIdentityRequest,
    OidcInfoResponse,
    OidcGrantType,
    OidcTokenRequest,
    OidcTokenResponse,
    ResourceUsernamesResponse,
    SendOTPRequest,
    SSHKey,
    SSHKeysResponse,
    TermsAndConditionsResponse,
    TimeZonesResponse,
    UpdateAccountRequest,
    UpdatePasswordRequest,
    VerifyOTPRequest,
)
from services.account_service import (
    comanage_client,
    get_account_data,
    identity_client,
    safe_get,
    visible_resource_usernames,
)
from services.async_utils import gather_all
from services.cilogon_client import CILogonClient
from services.comanage_registry_client import CoManageRegistryClient
from services.email_service import (
    confirm_sns_subscription,
    get_email_from_body,
    is_valid_email,
    log_ses_event,
    send_verification_email,
    ses,
    verify_sns_message,
)
from services.email_service import ping as ses_ping
from services.http_errors import (
    ExpectedHTTPException,
    handle_http_exception,
    handle_rate_limit_exceeded,
    handle_validation_error,
)
from services.identity_client import Degree as IdentityDegree
from services.identity_client import IdentityServiceClient
from services.idp_service import build_idp_domain_mapping
from services.logs_service import (
    log_requests,
    logger,
    obfuscate_email,
    obfuscate_string,
    record_exception,
    set_request_user,
)
from services.otp_service import (
    generate_otp,
    store_otp,
    verify_stored_otp,
)
from services.password_policy import validate_access_password
from services.ssh_key_service import calculate_ssh_fingerprint_sha256
from services.time_zone_service import get_time_zones

limiter = Limiter(
    key_func=get_remote_address,
    storage_uri=RATE_LIMIT_STORAGE_URL,
    strategy="fixed-window",
)


# IDP by Domain
IDP_BY_DOMAIN: dict[str, list[IdP]] = {}


# cron job to clean up expired OTPs
@repeat_every(seconds=EXPIRED_OTP_CLEANUP_INTERVAL_SECONDS)  # runs every minute
def clear_expired_otps():
    # logger.info("Running expired OTP cleanup task")
    cutoff = datetime.now(UTC) - timedelta(minutes=OTP_LIFETIME_MINUTES)

    with get_session() as session:
        # Bulk delete expired OTP entries
        stmt = delete(OTPEntry).where(col(OTPEntry.created_at) < cutoff)

        result = session.exec(stmt)
        session.commit()

        _rows_deleted = result.rowcount or 0
    # logger.info(f"Expired OTP cleanup task completed, removed {rows_deleted} entries")


@repeat_every(seconds=IDP_BY_DOMAIN_CACHE_REFRESH_INTERVAL_SECONDS, wait_first=True)
async def refresh_idp_domain_mapping():
    global IDP_BY_DOMAIN
    try:
        if DEBUG:
            logger.info("Refreshing IdP domain mapping...")

        new_map = await build_idp_domain_mapping()
        IDP_BY_DOMAIN = new_map
        if DEBUG:
            logger.info(f"Refreshed IdP domain mapping entries: {len(IDP_BY_DOMAIN)}")

    except (httpx.HTTPError, ET.ParseError) as e:
        logger.exception(f"Failed to refresh IdP domain mapping: {e}")


# Initialize the OTP database
@asynccontextmanager
async def lifespan(app: FastAPI):
    print("Starting up... Initializing database.")
    init_db()
    print("Database initialized.")
    await clear_expired_otps()  # pyright: ignore[reportGeneralTypeIssues]  # Initial cleanup on startup

    global IDP_BY_DOMAIN
    try:
        print("Fetching IdP metadata...")
        IDP_BY_DOMAIN = await build_idp_domain_mapping()
        logger.info(f"Loaded IdP domain mapping entries: {len(IDP_BY_DOMAIN)}")
    except (httpx.HTTPError, ET.ParseError) as e:
        logger.exception(f"Failed to load IdP domain mapping: {e}")
        IDP_BY_DOMAIN = {}
    yield


app = FastAPI(
    title="ACCESS Account API",
    description="API for ACCESS CI accounts and registration",
    # The API docs are only for local development; test and production
    # deployments don't publish them.
    docs_url="/api/docs" if DEBUG else None,
    redoc_url="/api/redoc" if DEBUG else None,
    openapi_url="/openapi.json" if DEBUG else None,
    version="0.1.0",
    lifespan=lifespan,
)

app.state.limiter = limiter
# These handlers build the same responses as FastAPI's and slowapi's own; they
# also note the error on the request, so the request log can decide whether to
# report it to Slack.
app.add_exception_handler(RateLimitExceeded, handle_rate_limit_exceeded)  # pyright: ignore[reportArgumentType]
app.add_exception_handler(StarletteHTTPException, handle_http_exception)  # pyright: ignore[reportArgumentType]
app.add_exception_handler(RequestValidationError, handle_validation_error)  # pyright: ignore[reportArgumentType]

# Registered before CORSMiddleware so that CORS ends up the outer of the two:
# preflight requests are answered by CORS and never reach the request log, while
# every real request -- including the error responses built by the exception and
# rate-limit handlers, which run further in -- passes through it.
app.middleware("http")(log_requests)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Create router with /api/v1 prefix
router = APIRouter(prefix="/api/v1")


# Health Routes
async def _check_service_health(probe) -> dict:
    """Run a connectivity probe and report whether the service was reachable.

    `probe()` returns the actual HTTP status code on success (even a 4xx/5xx
    counts as "reachable" -- we got a response). Only a connection-level
    failure (timeout, DNS, TLS, refused connection) counts as unreachable.
    """
    try:
        status_code = await probe()
    except ClientError as exc:
        # AWS responded (even with an auth/permissions error) -- still reachable.
        error = exc.response.get("Error", {})
        status_code = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return {
            "reachable": True,
            "status_code": status_code,
            "detail": error.get("Code"),
        }
    except (httpx.RequestError, ssl.SSLError, BotoConnectionError) as exc:
        return {"reachable": False, "status_code": None, "detail": str(exc)}
    return {"reachable": True, "status_code": status_code, "detail": None}


@router.get(
    "/health",
    tags=["Health"],
    summary="Check backend service connectivity",
    description="Make parallel connectivity checks against CoManage Registry, "
    "CILogon, the Identity Service, and AWS SES, and report whether each is "
    "reachable. Always returns HTTP 200 -- inspect the response body for "
    "per-service status.",
    responses={200: {"description": "Per-service reachability report"}},
    response_model=HealthCheckResponse,
)
async def health_check():
    comanage_probe = CoManageRegistryClient()
    identity_probe = IdentityServiceClient()
    cilogon_probe = CILogonClient()

    comanage_result, cilogon_result, identity_result, aws_ses_result = await gather(
        _check_service_health(comanage_probe.ping),
        _check_service_health(cilogon_probe.ping),
        _check_service_health(identity_probe.ping),
        _check_service_health(ses_ping),
    )
    return {
        "comanage_registry": comanage_result,
        "cilogon": cilogon_result,
        "identity_service": identity_result,
        "aws_ses": aws_ses_result,
    }


# Auth Routes
@router.post(
    "/auth/send-otp",
    tags=["Authentication"],
    summary="Send OTP to email",
    description="Send a one-time password (OTP) to the specified email, if it exists. "
    "In order to avoid revealing whether the email has an associated account, "
    "we send the OTP regardless of whether the domain is allowed by ACCESS. "
    "Prohibited domains will be flagged after the user enters the OTP.",
    responses={
        200: {"description": "The OTP was sent"},
        400: {
            "description": "The OTP could not be sent (e.g., due to a malformed email address)"
        },
        429: {"description": "Rate limit exceeded (by IP address or by email)"},
    },
)
@limiter.limit("1000/day")  # by IP address
@limiter.limit("4/hour", key_func=get_email_from_body)  # by email
async def send_otp(request: Request, body: SendOTPRequest):
    email = body.email.lower().strip()
    # Unauthenticated route: the user is named by the request body, not a token.
    set_request_user(None, email)

    if not is_valid_email(email):
        # obfuscate_email() assumes a well-formed address, so mask the whole string.
        logger.warning(
            f"Rejected OTP request due to invalid email format: {obfuscate_string(email)}"
        )
        raise ExpectedHTTPException(400, "Invalid email")

    otp = generate_otp()
    store_otp(email, otp)

    if DEBUG:
        logger.info(f"OTP for {obfuscate_email(email)}: {otp}")
    else:
        try:
            resp = send_verification_email(email, otp)
            message_id = resp.get("MessageId")

        except ses.exceptions.MessageRejected:
            logger.error(f"SES MessageRejected for email={obfuscate_email(email)}")
            raise HTTPException(400, "Email was rejected by SES")

        except ses.exceptions.MailFromDomainNotVerifiedException:
            logger.error(
                f"SES MailFromDomainNotVerifiedException for email={obfuscate_email(email)}"
            )
            raise HTTPException(400, "Sender domain is not verified in SES")

        except ses.exceptions.ConfigurationSetDoesNotExistException:
            logger.error(
                f"SES ConfigurationSetDoesNotExistException for email={obfuscate_email(email)}"
            )
            raise HTTPException(400, "SES configuration set does not exist")

        except ses.exceptions.ConfigurationSetSendingPausedException:
            logger.error(
                f"SES ConfigurationSetSendingPausedException for email={obfuscate_email(email)}"
            )
            raise HTTPException(400, "SES configuration set sending is paused")

        except ses.exceptions.AccountSendingPausedException:
            logger.error(
                f"SES AccountSendingPausedException for email={obfuscate_email(email)}"
            )
            raise HTTPException(400, "SES account sending is paused")

        except ClientError as e:
            code = e.response["Error"]["Code"]
            # SES has no modeled exception class for this code, so it can only
            # be told apart by the code. It's how SES rejects an address it
            # can't parse ("Illegal address").
            if code == "InvalidParameterValue":
                logger.error(
                    f"SES InvalidParameterValue for email={obfuscate_email(email)}"
                )
                raise HTTPException(400, "Invalid email or SES parameter value")
            record_exception(
                f"Unexpected SES error for email={obfuscate_email(email)}: {code}"
            )
            raise HTTPException(400, f"Email send failed: {code}")

        logger.info(
            f"Verification email sent successfully: {obfuscate_email(email)}, Message ID: {message_id}"
        )

    return {"success": True}


@router.post(
    "/auth/verify-otp",
    response_model=JWTResponse,
    tags=["Authentication"],
    summary="Verify OTP",
    description="Verify an OTP provided by the user.",
    responses={
        200: {"description": "The OTP is valid. Returns a JWT of type 'otp'"},
        400: {"description": "The request body is malformed"},
        403: {"description": "The OTP is invalid"},
    },
)
async def verify_otp(request: VerifyOTPRequest):
    """Verify an OTP provided by the user."""
    # Validate format
    email = request.email.lower().strip()
    otp = request.otp.strip().upper()
    # Unauthenticated route: the user is named by the request body, not a token.
    set_request_user(None, email)

    if not is_valid_email(email):
        # obfuscate_email() assumes a well-formed address, so mask the whole string.
        logger.warning(
            f"Rejected OTP verification due to invalid email format: {obfuscate_string(email)}"
        )
        raise ExpectedHTTPException(400, "Invalid email")

    if len(otp) != 6 or not all(
        c in (string.ascii_uppercase + string.digits) for c in otp
    ):
        logger.warning(
            f"Rejected OTP verification due to invalid OTP format: {otp} for email: {obfuscate_email(email)}"
        )
        raise ExpectedHTTPException(400, "Invalid OTP format")

    # Verify against stored OTP
    verify_stored_otp(email, otp)

    # Look up the email address to see if it has an existing account.
    username = await comanage_client.get_access_id_for_email(email)
    set_request_user(username)

    # Create a JWT token of type "otp"
    token = create_access_token(sub=email, token_type="otp", username=username)

    logger.info(f"OTP verified successfully for email={obfuscate_email(email)}")
    return JWTResponse(jwt=token)


@router.get(
    "/auth/info",
    tags=["Authentication"],
    summary="Get CILogon OIDC information",
    description="Get the CILogon OIDC client IDs and authorization URL.",
    responses={
        200: {"description": "Return the OIDC client IDs and authorization URL"}
    },
    response_model=OidcInfoResponse,
)
async def get_oidc_info():
    """Get the CILogon OIDC client IDs and authorization URL."""
    return {
        "authorization_url": CILOGON_AUTHORIZATION_URL,
        "client_ids": {
            "link": CILOGON_LINK_CLIENT_ID,
            "login": CILOGON_LOGIN_CLIENT_ID,
        },
    }


# OAuth errors caused by the token or code the client sent. CILogon reports
# them as a JSON body or as `error="..."` pairs, depending on the error.
_ROUTINE_OAUTH_ERROR = re.compile(r'\berror"?\s*[:=]\s*"(invalid_token|invalid_grant)"')


# Enough of a code or refresh token to show its shape. CILogon issues them as
# base32 of a "https://cilogon.org/oauth2/..." URI (prefix "NB2HI4DT"), and
# also accepts the URI itself, so the prefix shows mangling such as double
# encoding ("https%3A") and the length shows truncation. Never log more than
# this: the rest is the secret.
_GRANT_PREFIX_LENGTH = 8


def _describe_grant(name: str, value: str | None) -> str:
    if value is None:
        return f"no {name}"
    if not value:
        return f"empty {name}"
    return (
        f"{name} length={len(value)} prefix={value[:_GRANT_PREFIX_LENGTH]!r} "
        f"percent_encoded={'%' in value} "
        f"whitespace={any(c.isspace() for c in value)}"
    )


def _client_name(client_id: str) -> str:
    """Name a CILogon client ID as the frontend does, or flag it as unknown."""
    names = {CILOGON_LINK_CLIENT_ID: "link", CILOGON_LOGIN_CLIENT_ID: "login"}
    return names.get(client_id, f"unknown ({client_id!r})")


@router.post(
    "/auth/oauth2/token",
    tags=["Authentication"],
    summary="Get CILogon OIDC tokens",
    description="Receive the CILogon token after a successful authentication.",
    responses={
        200: {"description": "Return the OIDC tokens"},
        400: {
            "description": "CILogon redirected back with an error, or there was "
            "no code or refresh token to exchange"
        },
    },
    response_model=OidcTokenResponse,
)
async def get_oidc_token(token_request: OidcTokenRequest, request: Request):
    """Receive the CILogon token after successful authentication."""
    context = (
        f"client={_client_name(token_request.client_id)} "
        f"redirect_uri={token_request.redirect_uri!r} "
        f"user_agent={request.headers.get('user-agent')!r}"
    )
    if token_request.grant_type == OidcGrantType.refresh_token:
        grant_name, grant = "refresh token", token_request.refresh_token
    else:
        grant_name, grant = "code", token_request.code

    # CILogon reports a failed login (e.g. the user cancelled, or the IdP
    # failed) by redirecting back with `error` instead of a code. Log it here,
    # since CILogon itself only answers a missing code with an opaque 500.
    if token_request.error:
        logger.warning(
            f"CILogon callback returned an error {context}: "
            f"error={token_request.error!r} "
            f"error_description={token_request.error_description!r}"
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Authentication failed: "
            f"{token_request.error_description or token_request.error}",
        )
    if not grant:
        logger.warning(
            f"Token request for grant_type={token_request.grant_type.value} "
            f"{context}: {_describe_grant(grant_name, grant)}"
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Authentication failed: no {grant_name} was received.",
        )

    cilogon_client = CILogonClient(propagate_errors=True)
    try:
        response = await cilogon_client.get_token(
            **{
                k: v.value if isinstance(v, Enum) else v
                for k, v in token_request.model_dump(
                    exclude={"error", "error_description"}
                ).items()
                if v is not None
            }
        )
    except HTTPException as exc:
        # A refresh token that expired or was revoked, or an authorization code
        # that was already used, is routine: the frontend just logs the user in
        # again. Other errors, like invalid_client, mean our config is wrong.
        if exc.status_code < 500 and _ROUTINE_OAUTH_ERROR.search(str(exc.detail)):
            raise ExpectedHTTPException.from_exception(exc) from exc
        # CILogon has answered some codes with 500 "could not create the
        # authorization grant". Log the shape of what we sent, so a code
        # mangled on the way to our callback can be told from a CILogon fault,
        # plus the client and browser to send CILogon support.
        if exc.status_code >= 500:
            logger.warning(
                f"CILogon token request failed for grant_type="
                f"{token_request.grant_type.value} {context}: "
                f"{_describe_grant(grant_name, grant)}"
            )
        raise

    # For login, check whether the user is an admin.
    if token_request.client_id == CILOGON_LOGIN_CLIENT_ID:
        user_info = await cilogon_client.get_user_info(response["access_token"])
        username = user_info["sub"].replace("@access-ci.org", "")
        response["is_admin"] = username in ADMIN_USERNAMES

    return response


@router.post(
    "/auth/password-reset",
    tags=["Authentication"],
    summary="Request password reset for unauthenticated users",
)
async def request_password_reset(
    request: UpdatePasswordRequest,
    token: Annotated[TokenPayload, Depends(require_otp)],
):
    # Pull email from OTP token
    email = token.sub.lower().strip()

    # Verify that password meets policy requirements
    policy_result = validate_access_password(request.password)
    if not policy_result.valid:
        raise ExpectedHTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The password does not conform to the ACCESS password policy.",
        )

    # Look up CoPerson ID directly from email
    coperson_id = await comanage_client.get_co_person_id_for_email(email)
    if not coperson_id:
        raise ExpectedHTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No account found for the provided email address.",
        )

    # Update the password for the account
    await comanage_client.update_password_for_user(coperson_id, request.password)

    return {"success": True}


# Account Routes
@router.post(
    "/account",
    tags=["Account"],
    summary="Create new account",
    description="Create a new account.",
    responses={
        200: {"description": "The account was created"},
        400: {
            "description": "The input failed validation (e.g., the organization does not match "
            "the e-mail domain, an account for that email address already exists, or "
            "the CILogon login is already linked to an account)"
        },
        403: {"description": "The JWT is invalid"},
    },
)
async def create_account(
    account_request: CreateAccountRequest,
    token: Annotated[TokenPayload, Depends(require_otp)],
):
    """Create a new ACCESS account."""
    email = token.sub.lower().strip()
    try:
        domain = email.split("@")[1]
    except ValueError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid email address",
        )

    # Perform preliminary checks in parallel
    [
        _existing_access_id,
        active_tandc,
        organization_name,
        _academic_status_check,
        _identifiers_check,
    ] = await gather(
        comanage_client.check_account_does_not_exist(email),
        comanage_client.check_active_tandc_exists(),
        identity_client.check_organization_matches_domain(
            account_request.organization_id, domain
        ),
        identity_client.check_valid_academic_status_id(
            account_request.academic_status_id
        ),
        comanage_client.check_cilogon_identifiers_available(
            account_request.cilogon_token
        ),
    )

    # Create a new CoPerson record
    co_person_response = await comanage_client.create_new_user(
        firstname=account_request.first_name,
        lastname=account_request.last_name,
        organization=organization_name,
        email=email,
    )

    # Extract the ACCESS ID from the response
    if (
        len(co_person_response) == 1
        and co_person_response[0].get("type", None) == "accessid"
    ):
        access_id = co_person_response[0]["identifier"]
    else:
        logger.error(
            f"Could not retrieve ACCESS ID for newly created user {obfuscate_email(email)}"
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to retrieve ACCESS ID",
        )

    # Get the CoPerson ID for the new user
    co_person_id = await comanage_client.get_co_person_id_for_email(email)
    if co_person_id is None:
        logger.error(
            f"Could not retrieve CoPerson ID for newly created user {obfuscate_email(email)}"
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Failed to retrieve CoPerson ID",
        )

    # Create an OrgIdentity record for the ACCESS IdP
    linked_identities = []
    linked_identities.append(
        comanage_client.create_linked_identity(co_person_id, access_id)
    )

    # If the user has a CILogon token from another IdP, create another OrgIdentity
    # record for that IdP
    if account_request.cilogon_token:
        linked_identities.append(
            comanage_client.create_linked_identity(
                co_person_id, access_id, account_request.cilogon_token
            )
        )

    # Create a terms and conditions agreement
    tandc_agreement = comanage_client.create_new_tandc_agreement(
        co_tandc_id=active_tandc["Id"],
        co_person_id=int(co_person_id),
    )

    # Create or update the person record in the identity service
    identity_data = dict(account_request)
    identity_data.pop("cilogon_token", None)

    identity_person = identity_client.create_person(
        access_id, **identity_data, email=email, update_if_exists=True
    )

    # Await parallel updates. `gather_all` lets every step finish before
    # raising, so no records are still being created after the error
    # response goes out, and every call shows up in the request's log record.
    await gather_all(*linked_identities, tandc_agreement, identity_person)

    return {"success": True, "access_id": access_id}


@router.get(
    "/account/{username}",
    tags=["Account"],
    summary="Get account profile",
    description="Get the profile for the given account.",
    responses={
        200: {"description": "Return the profile information for the user"},
        403: {
            "description": "The JWT is invalid or the user does not have permission to access the account"
        },
        404: {"description": "The requested user does not exist"},
    },
    response_model=AccountResponse,
)
async def get_account(
    username: str,
    token: Annotated[TokenPayload, Depends(require_username_access)],
):
    try:
        [comanage_user, identity_person] = await get_account_data(username)
    except HTTPException as exc:
        # An admin looking up an ACCESS ID that doesn't exist, e.g. a typo when
        # impersonating, is routine. A user's own account missing is not.
        if exc.status_code == status.HTTP_404_NOT_FOUND and token.uid != username:
            raise ExpectedHTTPException.from_exception(exc) from exc
        raise

    # Comanage (preferred) values
    primary_name = comanage_user.get_primary_name()
    if primary_name is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"User {username} does not have a primary name",
        )
    comanage_first = primary_name.get("given")
    comanage_last = primary_name.get("family")
    comanage_tz = safe_get(comanage_user, "CoPerson", "timezone")
    primary_email = comanage_user.get_primary_email()
    emails = [{"email": primary_email, "primary": True}] + [
        {"email": e["mail"], "primary": False}
        for e in comanage_user.get_recovery_emails()
    ]

    # Identity Service values
    organization_id = identity_person.get("organizationId")
    academic_status_id = identity_person.get("nsfStatusCodeId")
    residence_country_id = identity_person.get("countryId")
    citizenship_country_ids = [
        c["countryId"]
        for c in (identity_person.get("citizenships") or [])
        if isinstance(c, dict) and "countryId" in c
    ]
    degrees = [
        {
            "degree_id": d["degreeId"],
            "degree_field": d["degreeField"],
        }
        for d in (identity_person.get("academicDegrees") or [])
    ]
    department = identity_person.get("department")

    return {
        "username": username,
        "first_name": comanage_first,
        "last_name": comanage_last,
        "emails": emails,
        "time_zone": comanage_tz,
        "organization_id": organization_id,
        "academic_status_id": academic_status_id,
        "residence_country_id": residence_country_id,
        "citizenship_country_ids": citizenship_country_ids,
        "degrees": degrees,
        "department": department,
    }


@router.post(
    "/account/{username}",
    tags=["Account"],
    summary="Update account profile",
    description="Update the profile information for an account. "
    "If an 'emails' list is provided it fully replaces the account's email "
    "addresses (exactly one must be marked primary). Any address that is new to "
    "the account must include a valid OTP token (type 'otp') proving ownership; "
    "recovery addresses are exempt from the primary-email eligibility check.",
    responses={
        200: {"description": "The account profile was updated"},
        400: {
            "description": "The input failed validation (e.g., the organization does not match the e-mail domain)"
        },
        403: {
            "description": "The JWT is invalid or the user does not have permission to update the account"
        },
    },
)
async def update_account(
    username: str,
    account_request: UpdateAccountRequest,
    _token: Annotated[TokenPayload, Depends(require_username_access)],
):
    [comanage_user, identity_person] = await get_account_data(username)

    prev_email = comanage_user.get_primary_email()
    prev_organization_id = identity_person["organizationId"]

    organization_id = account_request.organization_id or prev_organization_id

    # Resolve the desired set of email addresses (with exactly one primary). If no
    # emails were supplied, the account's addresses are left unchanged.
    desired_emails = None
    primary_email = prev_email
    if account_request.emails is not None:
        if sum(1 for e in account_request.emails if e.primary) != 1:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Exactly one email address must be marked as primary.",
            )
        desired_emails = [
            {
                "mail": e.email.strip().lower(),
                "primary": e.primary,
                "otp_token": e.otp_token,
            }
            for e in account_request.emails
        ]
        primary_email = next(e["mail"] for e in desired_emails if e["primary"])

        # Addresses already on the record (any type). Recovery emails are exempt from
        # eligibility, but any address that is NEW to the record must be proven with
        # a valid OTP token, primary or not.
        existing_addresses = {
            e["mail"].lower()
            for e in comanage_user.get("EmailAddress", [])
            if not e["meta"]["deleted"]
        }
        for entry in desired_emails:
            if entry["mail"] in existing_addresses:
                continue
            error_message = "Invalid email OTP token"
            error_status = status.HTTP_400_BAD_REQUEST
            if not entry["otp_token"]:
                raise HTTPException(status_code=error_status, detail=error_message)
            try:
                email_token = decode_otp_token(entry["otp_token"])
            except (jwt.InvalidTokenError, jwt.DecodeError, jwt.ExpiredSignatureError):
                raise HTTPException(status_code=error_status, detail=error_message)
            if email_token.typ != "otp" or email_token.sub != entry["mail"]:
                raise HTTPException(status_code=error_status, detail=error_message)

    # Check that the PRIMARY email matches the organization. We perform this check
    # even if neither the organization nor email has changed because some profiles
    # already have invalid combinations. Recovery emails are not subject to this check.
    if primary_email is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The account has no primary email address; one must be provided.",
        )
    domain = primary_email.strip().split("@")[1]
    organization_name = await identity_client.check_organization_matches_domain(
        organization_id, domain
    )

    registry_update = comanage_client.update_user(
        username,
        first_name=account_request.first_name,
        last_name=account_request.last_name,
        emails=[{"mail": e["mail"], "primary": e["primary"]} for e in desired_emails]
        if desired_emails is not None
        else None,
        organization=organization_name,
        time_zone=account_request.time_zone,
        user=comanage_user,
    )

    degrees_payload: list[IdentityDegree] | None = (
        [
            {"degree_id": d.degree_id, "degree_field": d.degree_field}
            for d in account_request.degrees
        ]
        if account_request.degrees is not None
        else None
    )

    await identity_client.check_valid_academic_status_id(
        account_request.academic_status_id
    )

    identity_update = identity_client.update_person(
        username,
        first_name=account_request.first_name,
        last_name=account_request.last_name,
        # The identity service stores only the primary email; leave it unchanged
        # when no email set was supplied.
        email=primary_email if account_request.emails is not None else None,
        organization_id=organization_id,
        academic_status_id=account_request.academic_status_id,
        residence_country_id=account_request.residence_country_id,
        citizenship_country_ids=account_request.citizenship_country_ids,
        degrees=degrees_payload,
        department=account_request.department,
    )

    await gather(registry_update, identity_update)
    return {"success": True}


@router.post(
    "/account/{username}/password",
    tags=["Account"],
    summary="Set or update password",
    description="Set or update the password for the account in the ACCESS IDP.",
    responses={
        200: {"description": "The password was updated"},
        400: {
            "description": "The password does not conform to the ACCESS password policy"
        },
        403: {
            "description": "The JWT is invalid or the user does not have permission to update the password"
        },
        404: {"description": "The account or password record was not found"},
        502: {"description": "The password update failed in CoManage Registry"},
    },
)
async def update_password(
    username: str,
    request: UpdatePasswordRequest,
    _token: Annotated[TokenPayload, Depends(require_own_username_access)],
):
    # Validate the new password against the policy
    policy_result = validate_access_password(request.password)
    if not policy_result.valid:
        raise ExpectedHTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="The password does not conform to the ACCESS password policy.",
        )
    # Get the CoPerson ID for the user
    coperson_id = await comanage_client.get_co_person_id_for_accessid(username)

    # Update the password for the user in CoManage Registry
    await comanage_client.update_password_for_user(coperson_id, request.password)

    return {"success": True}


# Identity Routes
@router.get(
    "/account/{username}/identity",
    tags=["Identity"],
    summary="Get linked identities",
    description="Get a list of identities associated with this account.",
    responses={
        200: {
            "description": "Return the list of linked identities and associated IDPs"
        },
        403: {
            "description": "The JWT is invalid or the user does not have permission to access the account"
        },
        404: {"description": "The requested user does not exist"},
    },
)
async def get_identities(
    username: str,
    _token: Annotated[TokenPayload, Depends(require_username_access)],
) -> IdentitiesResponse:
    comanage_user = await comanage_client.get_user_info(username)

    # Pass all Identifier records with {type, identifier}
    identities: list[Identity] = []

    # Extract identities from OrgIdentity records
    for org_identity in comanage_user.get("OrgIdentity", []):
        identifiers_records = org_identity.get("Identifier") or []

        identifiers = []
        for identity in identifiers_records:
            identifiers.append(
                {
                    "type": identity.get("type"),
                    "identifier": identity.get("identifier"),
                    "login": identity.get("login"),
                }
            )

        # Append the Identity object
        identities.append(
            Identity(
                identity_id=org_identity["meta"]["id"],
                organization=org_identity.get("o"),
                identifiers=identifiers,
            )
        )

    return IdentitiesResponse(identities=identities)


@router.post(
    "/account/{username}/identity",
    tags=["Identity"],
    summary="Link new identity",
    description="Link a new identity using a CILogon access token from the link client.",
    responses={
        307: {
            "description": "Redirect to CILogon to start the linking flow. "
            "At the end of the flow, CILogon redirects back to /auth/login with the OIDC token"
        },
        400: {"description": "The CILogon login is already linked to an account"},
        403: {
            "description": "The JWT is invalid or the user does not have permission to modify the account"
        },
    },
)
async def link_identity(
    username: str,
    link_request: LinkIdentityRequest,
    _token: Annotated[TokenPayload, Depends(require_own_username_access)],
):
    co_person_id = await comanage_client.get_co_person_id_for_accessid(username)

    await comanage_client.check_cilogon_identifiers_available(
        link_request.cilogon_token, co_person_id
    )
    await comanage_client.create_linked_identity(
        co_person_id, username, link_request.cilogon_token
    )

    return {"success": True}


@router.post(
    "/identity/check",
    tags=["Identity"],
    summary="Check that an identity can be used to register",
    description="Check that the login behind a CILogon access token from the link "
    "client is not already linked to an account. Account creation repeats this "
    "check; this lets registration report a conflict right after the user logs in.",
    responses={
        200: {"description": "The login is not linked to any account"},
        400: {"description": "The CILogon login is already linked to an account"},
        403: {"description": "The JWT is invalid"},
    },
)
async def check_identity(
    link_request: LinkIdentityRequest,
    _token: Annotated[TokenPayload, Depends(require_otp)],
):
    await comanage_client.check_cilogon_identifiers_available(
        link_request.cilogon_token
    )
    return {"success": True}


@router.delete(
    "/account/{username}/identity/{identity_id}",
    tags=["Identity"],
    summary="Delete linked identity",
    description="Delete a linked identity.",
    responses={
        200: {"description": "The linked identity was deleted"},
        400: {
            "description": "The specified identity cannot be deleted "
            "(e.g., it is the last one associated with this account)"
        },
        403: {
            "description": "The JWT is invalid or the user does not have permission to modify the account"
        },
        404: {"description": "The requested identity does not exist"},
    },
)
async def delete_identity(
    username: str,
    identity_id: int,
    _token: Annotated[TokenPayload, Depends(require_own_username_access)],
):
    # Get the user's full CoManage record so we can confirm the identity belongs
    # to this user and access the identity's Identifier records.
    # Finding matching OrgIdentity
    comanage_user = await comanage_client.get_user_info(username)
    org_identity = None
    for identity in comanage_user.get("OrgIdentity", []):
        if identity.get("meta", {}).get("id") == identity_id:
            org_identity = identity
            break

    if org_identity is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="The requested identity does not exist",
        )

    identifiers = org_identity.get("Identifier") or []

    # Do not allow the ACCESS IdP identity to be deleted.
    for identifier in identifiers:
        identifier_type = identifier.get("type")
        identifier_value = identifier.get("identifier") or ""

        if identifier_type == "eppn" and identifier_value.endswith("@access-ci.org"):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="The ACCESS identity cannot be deleted",
            )

    # Delete each Identifier record on the OrgIdentity and any matching
    # Identifier records on the parent CoPerson.
    for identifier in identifiers:
        identifier_type = identifier.get("type")
        identifier_value = identifier.get("identifier")
        identifier_id = identifier.get("meta", {}).get("id")

        # Remove identifiers from the OrgIdentity
        if identifier_id is not None:
            await comanage_client.delete_identifier(identifier_id)

        # Checks for matching identifiers on CoPerson and deletes
        # them if there is a match in OrgIdentity & CoPerson Identifer.
        if identifier_type and identifier_value:
            # Remove matching identifiers from the linked CoPerson
            for co_person_identifier in comanage_user.get("Identifier", []):
                co_person_identifier_type = co_person_identifier.get("type")
                co_person_identifier_value = co_person_identifier.get("identifier")

                if (
                    co_person_identifier_type == identifier_type
                    and co_person_identifier_value == identifier_value
                ):
                    co_person_identifier_id = co_person_identifier.get("meta", {}).get(
                        "id"
                    )

                    if co_person_identifier_id is not None:
                        await comanage_client.delete_identifier(co_person_identifier_id)

    # Unlink the OrgIdentity from the CoPerson before the OrgIdentity
    org_identity_links = await comanage_client.get_org_identity_links(identity_id)

    for org_identity_link in org_identity_links:
        org_identity_link_id = org_identity_link.get("Id") or org_identity_link.get(
            "meta", {}
        ).get("id")
        if org_identity_link_id is not None:
            await comanage_client.delete_org_identity_link(org_identity_link_id)
    # Delete the OrgIdentity record after it has been unlinked
    await comanage_client.delete_org_identity(identity_id)
    return {"success": True}


# SSH Key Routes
@router.get(
    "/account/{username}/ssh-key",
    tags=["SSH Keys / Resource Usernames"],
    summary="Get SSH keys",
    description="Get a list of SSH keys associated with this account.",
    responses={
        200: {"description": "Return the list of linked SSH keys"},
        403: {
            "description": "The JWT is invalid or the user does not have permission to access the account"
        },
        404: {"description": "The requested user does not exist"},
    },
)
async def get_ssh_keys(
    username: str,
    _token: Annotated[TokenPayload, Depends(require_username_access)],
) -> SSHKeysResponse:
    comanage_user = await comanage_client.get_user_info(username)

    ssh_keys = []
    for ssh_key in comanage_user.get("SshKey", []):
        # Skip deleted keys
        if ssh_key.get("meta", {}).get("deleted"):
            continue

        ssh_keys.append(
            SSHKey(
                key_id=ssh_key["meta"]["id"],
                hash=calculate_ssh_fingerprint_sha256(ssh_key.get("skey")),
                created=ssh_key["meta"]["created"],
            )
        )

    return SSHKeysResponse(ssh_keys=ssh_keys)


@router.post(
    "/account/{username}/ssh-key",
    tags=["SSH Keys / Resource Usernames"],
    summary="Add SSH key",
    description="Add an SSH key to the account.",
    responses={
        200: {"description": "The key was added successfully"},
        400: {
            "description": "The provided key is not valid or is already associated with another account"
        },
        403: {
            "description": "The JWT is invalid or the user does not have permission to modify the account"
        },
    },
)
async def add_ssh_key(
    username: str,
    request: AddSSHKeyRequest,
    _token: Annotated[TokenPayload, Depends(require_own_username_access)],
):
    # Get public key
    public_key = request.public_key.strip()
    if not public_key:
        raise HTTPException(
            400,
            "The provided key is not valid.",
        )

    # Call the CoManage API to add the key
    await comanage_client.add_ssh_key_for_user(username, public_key)
    return {"success": True}


@router.delete(
    "/account/{username}/ssh-key/{key_id}",
    tags=["SSH Keys / Resource Usernames"],
    summary="Delete SSH key",
    description="Delete an SSH key.",
    responses={
        200: {"description": "The linked SSH key was deleted"},
        403: {
            "description": "The JWT is invalid or the user does not have permission to modify the account"
        },
        404: {"description": "The requested key does not exist"},
    },
)
async def delete_ssh_key(
    username: str,
    key_id: int,
    _token: Annotated[TokenPayload, Depends(require_own_username_access)],
):
    # Call the CoManage API to delete the key
    await comanage_client.delete_ssh_key_for_user(username, key_id)
    return {"success": True}


@router.get(
    "/account/{username}/resource-usernames",
    tags=["SSH Keys / Resource Usernames"],
    summary="Get resource usernames",
    description="Get the usernames assigned to this account on ACCESS resources, grouped by organization.",
    responses={
        200: {"description": "Return the list of resource usernames"},
        403: {
            "description": "The JWT is invalid or the user does not have permission to access the account"
        },
    },
)
async def get_resource_usernames(
    username: str,
    _token: Annotated[TokenPayload, Depends(require_username_access)],
) -> ResourceUsernamesResponse:
    try:
        site_logins = await identity_client.get_site_logins(username)
    except HTTPException as exc:
        # A user without an XRAS person record has no resource usernames
        if exc.status_code == status.HTTP_404_NOT_FOUND:
            site_logins = []
        else:
            raise

    return ResourceUsernamesResponse(
        organizations=visible_resource_usernames(site_logins)
    )


@router.get(
    "/academic-status",
    response_model=AcademicStatusResponse,
    tags=["Reference Data"],
    summary="Get academic statuses",
    description="Get a list of all possible academic statuses.",
    responses={
        200: {"description": "Return a list of possible academic statuses"},
        403: {"description": "The JWT is invalid"},
    },
)
async def get_academic_statuses(
    _token: Annotated[TokenPayload, Depends(require_otp_or_login)],
) -> AcademicStatusResponse:
    raw = await identity_client.get_academic_statuses()

    transformed = [
        AcademicStatus(
            academic_status_id=item["nsfStatusCodeId"],
            name=item["nsfStatusCodeName"],
        )
        for item in raw
        if identity_client.is_valid_academic_status(item)
    ]

    return AcademicStatusResponse(academic_statuses=transformed)


@router.get(
    "/country",
    tags=["Reference Data"],
    summary="Get countries",
    description="Get a list of all possible countries.",
    response_model=CountriesResponse,
    responses={
        200: {"description": "Return a list of possible countries"},
        403: {"description": "The JWT is invalid"},
    },
)
async def get_countries(
    _token: Annotated[TokenPayload, Depends(require_otp_or_login)],
):
    # Call the Identity Service client to get the countries
    data = await identity_client.get_countries()

    # Convert the raw data from the service into Country model objects
    return {
        "countries": [
            {
                "countryId": item["countryId"],
                "name": item["countryName"],
            }
            for item in data
        ]
    }


@router.get(
    "/degree",
    tags=["Reference Data"],
    summary="Get degrees",
    description="Get a list of all possible academic degrees.",
    response_model=DegreesResponse,
    responses={
        200: {"description": "Return a list of possible degrees"},
        403: {"description": "The JWT is invalid"},
    },
)
async def get_degrees(
    _token: Annotated[TokenPayload, Depends(require_otp_or_login)],
):
    degrees = await identity_client.get_degrees()
    return {
        "degrees": [
            {
                "degree_id": item["degreeId"],
                "name": item["description"],
            }
            for item in degrees
        ]
    }


@router.get(
    "/domain/{domain}",
    tags=["Reference Data"],
    summary="Get domain information",
    description="Get information about an email domain, including whether it meets ACCESS eligibility criteria, "
    "and associated organizations and IDPs, if any.",
    response_model=DomainResponse,
    responses={
        200: {
            "description": "Return lists of associated organizations and IDPs for the domain"
        },
        403: {"description": "The JWT is invalid"},
        404: {"description": "The domain is not known to ACCESS/CILogon"},
    },
)
async def get_domain_info(
    domain: str,
    _token: Annotated[TokenPayload, Depends(require_otp_or_login)],
):
    domain_clean = domain.strip().lower()
    # Call the Identity Service client to get the domain information
    organizations = await identity_client.get_organizations_by_domain(domain_clean)

    idps = []
    if not any(org["ignore_idp"] for org in organizations):
        idps.extend(IDP_BY_DOMAIN.get(domain_clean, []))
    # Include the full organization dictionaries from XRAS
    return {
        "domain": domain_clean,
        "organizations": organizations,
        "idps": idps,
    }


@router.get(
    "/terms-and-conditions",
    tags=["Reference Data"],
    summary="Get active terms and conditions",
    description="Get the active terms and conditions for ACCESS.",
    response_model=TermsAndConditionsResponse,
    responses={
        200: {"description": "Return the active terms and conditions"},
        403: {"description": "The JWT is invalid"},
        404: {"description": "No active terms and conditions found"},
    },
)
async def get_terms_and_conditions(
    _token: Annotated[TokenPayload, Depends(require_otp_or_login)],
) -> TermsAndConditionsResponse:
    # Call the CoManage Registry client to get active terms and conditions
    tandc = await comanage_client.get_active_tandc()

    if not tandc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active terms and conditions found",
        )

    return TermsAndConditionsResponse(
        id=tandc["Id"],
        description=tandc["Description"],
        url=tandc["Url"],
        body=tandc["Body"],
    )


@router.get(
    "/time-zone",
    tags=["Reference Data"],
    summary="Get time zones",
    description="Get a list of all selectable IANA time zone identifiers.",
    response_model=TimeZonesResponse,
    responses={
        200: {"description": "Return a list of time zone identifiers"},
        403: {"description": "The JWT is invalid"},
    },
)
async def get_time_zone_list(
    _token: Annotated[TokenPayload, Depends(require_otp_or_login)],
) -> TimeZonesResponse:
    return TimeZonesResponse(time_zones=get_time_zones())


# Email Routes
@router.post(
    "/email/callback",
    tags=["Email"],
    summary="Receive SES delivery status events",
    description="Receive Amazon SES delivery events (send, delivery, bounce, "
    "complaint, ...) relayed by Amazon SNS, and log the message ID and status. "
    "Also confirms the SNS subscription when SNS first subscribes this endpoint. "
    "Only signed messages from the configured SNS topic are accepted.",
    responses={
        200: {"description": "The message was logged (or the subscription confirmed)"},
        400: {"description": "The request body is not a valid SNS message"},
        403: {
            "description": "The message is not from the configured SNS topic, "
            "or its signature is invalid"
        },
        429: {"description": "Rate limit exceeded (by IP address)"},
    },
)
@limiter.limit("1000/hour")  # by IP address
async def email_callback(request: Request):
    # SNS sends its JSON with a text/plain content type, so parse the raw body
    # rather than declaring a body model.
    try:
        message = json.loads(await request.body())
    except ValueError:
        raise HTTPException(400, "Invalid SNS message")
    if not isinstance(message, dict):
        raise HTTPException(400, "Invalid SNS message")

    if not AWS_SNS_TOPIC_ARN or message.get("TopicArn") != AWS_SNS_TOPIC_ARN:
        logger.warning(
            f"Rejected email callback from unexpected SNS topic: {message.get('TopicArn')}"
        )
        raise HTTPException(403, "Unrecognized SNS topic")

    # Checked after the topic so that stray requests can't make the server
    # fetch signing certificates.
    try:
        await verify_sns_message(message)
    except (ValueError, httpx.HTTPError):
        record_exception("Rejected email callback with an invalid SNS signature")
        raise HTTPException(403, "Invalid SNS signature")

    match message.get("Type"):
        case "Notification":
            try:
                event = json.loads(message["Message"])
            except (KeyError, TypeError, ValueError):
                raise HTTPException(400, "Invalid SNS notification")
            if not isinstance(event, dict):
                raise HTTPException(400, "Invalid SNS notification")
            log_ses_event(event)

        case "SubscriptionConfirmation":
            try:
                await confirm_sns_subscription(str(message.get("SubscribeURL")))
            except (ValueError, httpx.HTTPError):
                record_exception("Failed to confirm SNS subscription")
                raise HTTPException(400, "Could not confirm SNS subscription")
            logger.info(f"Confirmed SNS subscription to {AWS_SNS_TOPIC_ARN}")

        case "UnsubscribeConfirmation":
            logger.warning(f"Email callback unsubscribed from {AWS_SNS_TOPIC_ARN}")

    return {"success": True}


# Include router in the app
app.include_router(router)


def main():
    import uvicorn

    uvicorn.run(app, host="0.0.0.0", port=8000)


if __name__ == "__main__":
    main()
