"""DishFinder API: account-first authentication, sync and subscriptions."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from html import escape
from pathlib import Path
from urllib.parse import quote
from typing import Literal, Optional
import asyncio
import hmac
from contextlib import suppress
import logging
import re
import os
import secrets
import uuid

import httpx
from dotenv import load_dotenv
from fastapi import APIRouter, Depends, FastAPI, HTTPException, UploadFile, File, Header, Request
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError, jwt
from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorGridFSBucket
import gridfs
from bson import ObjectId
from bson.errors import InvalidId
from passlib.context import CryptContext
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator
from pymongo import ReturnDocument
from pymongo.errors import DuplicateKeyError

try:
    from .legal_pages import PRIVACY_POLICY_HTML, TERMS_OF_USE_HTML
    from .email_service import EmailConfigurationError, EmailDeliveryError, send_verification_email, send_password_reset_email
except ImportError:  # Supports `cd backend && uvicorn server:app`.
    from legal_pages import PRIVACY_POLICY_HTML, TERMS_OF_USE_HTML
    from email_service import EmailConfigurationError, EmailDeliveryError, send_verification_email, send_password_reset_email

ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / ".env")

mongo_url = os.environ["MONGO_URL"]
database_name = os.environ["DB_NAME"]
# Vercel imports this module before creating the ASGI lifespan's event loop.
# GridFS binds Motor to a loop during construction, so create these at startup.
client = None
db = None
fs = None

JWT_SECRET = os.environ.get("JWT_SECRET", "")
JWT_ALGORITHM = os.environ.get("JWT_ALGORITHM", "HS256")
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.environ.get("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.environ.get("REFRESH_TOKEN_EXPIRE_DAYS", "30"))
REVENUECAT_SECRET_API_KEY = os.environ.get("REVENUECAT_SECRET_API_KEY", "")
REVENUECAT_ALLOW_SANDBOX = os.environ.get("REVENUECAT_ALLOW_SANDBOX", "false").lower() == "true"
GOOGLE_MAPS_API_KEY = os.environ.get("GOOGLE_MAPS_API_KEY", "")
EMAIL_VERIFICATION_EXPIRE_MINUTES = max(
    15, int(os.environ.get("EMAIL_VERIFICATION_EXPIRE_MINUTES", "60"))
)
EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS = max(
    30, int(os.environ.get("EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS", "60"))
)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")
security = HTTPBearer(auto_error=False)
users_collection = None
favourites_collection = None
search_history_collection = None
subscriptions_collection = None
sessions_collection = None
devices_collection = None
device_quotas_collection = None
FREE_SEARCH_LIMIT = 3
ACCOUNT_DELETION_SCAN_SECONDS = 60
logger = logging.getLogger(__name__)

app = FastAPI(title="DishFinder API")
app.add_middleware(
    CORSMiddleware,
    # Set CORS_ORIGINS to the production web origin(s); native apps do not use CORS.
    allow_origins=[origin for origin in os.environ.get("CORS_ORIGINS", "").split(",") if origin],
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["Authorization", "Content-Type", "X-Device-Token", "X-Guest-ID", "X-Store-User"],
)
api_router = APIRouter(prefix="/api")
auth_router = APIRouter(prefix="/api/auth")


class UserCreate(BaseModel):
    """Legacy guest payload, retained only to return an upgrade error."""
    model_config = ConfigDict(extra="forbid")


class DeviceRegistration(BaseModel):
    platform: Literal["android", "ios", "web"]
    guest: bool = False
    android_id: Optional[str] = Field(default=None, pattern=r"^[0-9a-fA-F]{16}$")
    # Compatibility metadata only; never used to grant or reset account credits.
    legacy_search_count: int = Field(default=0, ge=0, le=FREE_SEARCH_LIMIT)


class AuthRegister(BaseModel):
    email: EmailStr
    password: str = Field(min_length=8, max_length=128)


class AuthLogin(AuthRegister):
    pass


class TokenRefreshRequest(BaseModel):
    refresh_token: str


class AccountDeletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    password: str = Field(min_length=8, max_length=128)
    grace_period_days: Literal[0, 15] = 15

    @field_validator("grace_period_days", mode="before")
    @classmethod
    def validate_grace_period(cls, value):
        if type(value) is not int:
            raise ValueError("grace_period_days must be an integer: 0 or 15")
        return value


class EmailVerificationRequest(BaseModel):
    email: EmailStr


class PasswordResetRequest(AuthRegister):
    otp: str = Field(pattern=r"^[0-9]{6}$")


class SearchRequest(BaseModel):
    country_code: Optional[str] = Field(default=None, pattern=r"^[A-Z]{2}$")
    dish_name: str = Field(min_length=1, max_length=160)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    radius_miles: float = Field(gt=0, le=50)


class FavoriteCreate(BaseModel):
    place_id: str = Field(min_length=1, max_length=300)
    name: str = Field(min_length=1, max_length=300)
    address: str = Field(min_length=1, max_length=600)
    latitude: float = Field(ge=-90, le=90)
    longitude: float = Field(ge=-180, le=180)
    rating: Optional[float] = Field(default=None, ge=0, le=5)


class SubscriptionSync(BaseModel):
    """Subscription state supplied by the RevenueCat mobile SDK after a purchase, restore, or refresh."""

    entitlement_identifier: Literal["dishfinder_pro"]
    active: bool
    plan: Literal["free", "monthly", "annual"]
    product_identifier: Optional[str] = Field(default=None, max_length=255)
    product_plan_identifier: Optional[str] = Field(default=None, max_length=255)
    active_product_identifiers: list[str] = Field(default_factory=list, max_length=20)
    price_amount: Optional[float] = Field(default=None, ge=0)
    price_currency: Optional[str] = Field(default=None, min_length=3, max_length=12)
    price_display: Optional[str] = Field(default=None, max_length=64)
    expires_at: Optional[datetime] = None
    will_renew: Optional[bool] = None
    store: Optional[str] = Field(default=None, max_length=64)
    ownership_type: Optional[str] = Field(default=None, max_length=64)
    period_type: Optional[str] = Field(default=None, max_length=64)
    subscription_status: Optional[str] = Field(default=None, max_length=64)
    pending_plan: Optional[Literal["monthly", "annual"]] = None
    pending_product_identifier: Optional[str] = Field(default=None, max_length=255)
    pending_activation_at: Optional[datetime] = None
    preserve_pending_change: bool = False


def utcnow() -> datetime:
    # Motor returns naïve UTC datetimes by default, so use the same representation everywhere.
    return datetime.utcnow()


def as_utc_naive(value: Optional[datetime]) -> Optional[datetime]:
    """Mongo's default codec uses naïve UTC datetimes; normalize SDK ISO timestamps before comparing/storing."""
    if value and value.tzinfo:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def serialize(doc):
    if doc is None:
        return None
    if isinstance(doc, list):
        return [serialize(item) for item in doc]
    if isinstance(doc, dict):
        return {key: (str(value) if key == "_id" else serialize(value)) for key, value in doc.items()}
    if isinstance(doc, ObjectId):
        return str(doc)
    if isinstance(doc, datetime):
        # Mongo stores UTC timestamps without tzinfo. Include the UTC offset in
        # API responses so mobile clients do not reinterpret renewal dates as
        # device-local wall-clock values after an app restart.
        utc_value = doc if doc.tzinfo else doc.replace(tzinfo=timezone.utc)
        return utc_value.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    return doc


def safe_user(user: dict) -> dict:
    result = serialize(user)
    for private_field in (
        "_quota_id", "guest_debits", "guest_store", "revenuecat_app_user_id",
        "account_quota_version",
        "legacy_quota_migrated",
        "legacy_quota_id",
        "password_hash",
        "password_reset",
        "email_verification_token",
        "email_verification_expires",
        "email_verification_sent_at",
        "email_verification_request_id",
        "deletion_status",
        "deletion_requested_at",
        "delete_after",
        "deletion_grace_period_days",
    ):
        result.pop(private_field, None)
    # Accounts created before email verification was introduced remain valid.
    result.setdefault("is_email_verified", True)
    result.update(access_status(user))
    return result


def token_hash(token: str) -> str:
    return sha256(token.encode("utf-8")).hexdigest()


def account_deletion_blocks_access(user: dict) -> bool:
    return user.get("deletion_status") in ("pending", "deleting")


async def purge_account(user: dict) -> None:
    """Idempotent cleanup; keep the deleting account until every step succeeds."""
    user_id = user["id"]
    await sessions_collection.delete_many({"user_id": user_id})
    await favourites_collection.delete_many({"user_id": user_id})
    await search_history_collection.delete_many({"user_id": user_id})
    await subscriptions_collection.delete_many({"user_id": user_id})
    await subscriptions_collection.update_many({"owner": user_id}, {"$set": {"owner": "deleted"}})
    image_id = user.get("profileImageId")
    if image_id and ObjectId.is_valid(image_id):
        try:
            await fs.delete(ObjectId(image_id))
        except gridfs.errors.NoFile:
            pass
    # Retain legacy installation records separately; account quotas live on users.
    await users_collection.delete_one({"id": user_id, "deletion_status": "deleting"})


async def process_due_account_deletions() -> None:
    """Claim due accounts atomically against login cancellation; retry failures."""
    now = utcnow()
    eligible = {
        "$or": [
            {"deletion_status": "pending", "delete_after": {"$lte": now}},
            {"deletion_status": "deleting"},
        ]
    }
    async for candidate in users_collection.find(eligible):
        try:
            user = await users_collection.find_one_and_update(
                {"id": candidate["id"], **eligible},
                {"$set": {"deletion_status": "deleting", "updated_at": utcnow()}},
                return_document=ReturnDocument.AFTER,
            )
            if user:
                await purge_account(user)
        except Exception:
            # Avoid logging account identifiers or provider errors containing PII.
            logger.error("Account deletion cleanup failed; will retry on the next scan")


async def account_deletion_worker() -> None:
    while True:
        try:
            await process_due_account_deletions()
        except Exception:
            logger.error("Account deletion scan failed; will retry on the next scan")
        await asyncio.sleep(ACCOUNT_DELETION_SCAN_SECONDS)


async def restore_account_for_login(account: dict) -> tuple[dict, bool]:
    """Only a password-authenticated login before the deadline may restore data."""
    now = utcnow()
    restored = await users_collection.find_one_and_update(
        {
            "id": account["id"],
            "deletion_status": "pending",
            "delete_after": {"$gt": now},
        },
        {
            "$unset": {
                "deletion_status": "",
                "deletion_requested_at": "",
                "delete_after": "",
                "deletion_grace_period_days": "",
            },
            "$set": {"updated_at": now},
        },
        return_document=ReturnDocument.AFTER,
    )
    if restored:
        return restored, True
    current = await users_collection.find_one({"id": account["id"]})
    if not current or account_deletion_blocks_access(current):
        raise HTTPException(status_code=401, detail="Account deletion is final; create a new account")
    return current, False


def new_email_verification(user_id: str) -> tuple[str, str, datetime]:
    """Return a 256-bit raw token, its digest, and its UTC expiry."""
    raw_token = f"{user_id}.{secrets.token_urlsafe(32)}"
    return (
        raw_token,
        token_hash(raw_token),
        utcnow() + timedelta(minutes=EMAIL_VERIFICATION_EXPIRE_MINUTES),
    )


async def deliver_verification_email(email: str, raw_token: str) -> None:
    try:
        await asyncio.to_thread(send_verification_email, email, raw_token)
    except (EmailConfigurationError, EmailDeliveryError):
        # Details can contain provider/account data, so return a stable message only.
        raise HTTPException(
            status_code=503,
            detail={
                "code": "EMAIL_DELIVERY_FAILED",
                "message": "We could not send the verification email. Please try again shortly.",
            },
        )


def verification_result_page(
    title: str,
    message: str,
    successful: bool,
    status_code: int = 200,
) -> HTMLResponse:
    accent = "#2f855a" if successful else "#c53030"
    icon = "✓" if successful else "!"
    content = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>{escape(title)}</title>
  </head>
  <body style="margin:0;background:#303743;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;color:#fff;">
    <main style="min-height:100vh;display:flex;align-items:center;justify-content:center;padding:24px;box-sizing:border-box;">
      <section style="width:100%;max-width:480px;background:#3d4451;border-radius:18px;padding:36px 28px;text-align:center;box-sizing:border-box;">
        <div style="width:58px;height:58px;line-height:58px;margin:0 auto 20px;border-radius:50%;background:{accent};font-size:30px;font-weight:700;">{icon}</div>
        <h1 style="margin:0 0 14px;color:#D6C5AB;font-size:27px;">{escape(title)}</h1>
        <p style="margin:0;color:#e5e7eb;font-size:16px;line-height:1.6;">{escape(message)}</p>
      </section>
    </main>
  </body>
</html>"""
    return HTMLResponse(content=content, status_code=status_code)


def create_access_token(user: dict, session_id: str) -> str:
    now = utcnow()
    expires_at = now + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    return jwt.encode(
        {"sub": user["id"], "sid": session_id, "typ": "access", "jti": str(uuid.uuid4()), "iat": now, "exp": expires_at},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


def session_expire_days(user: dict) -> int:
    return REFRESH_TOKEN_EXPIRE_DAYS


def create_refresh_token(user: dict, session_id: str) -> str:
    now = utcnow()
    return jwt.encode(
        {"sub": user["id"], "sid": session_id, "typ": "refresh", "jti": str(uuid.uuid4()), "iat": now, "exp": now + timedelta(days=session_expire_days(user))},
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )


async def account_usage(user: dict) -> dict:
    """Migrate only attributable usage; ambiguous device budgets require review."""
    if not user.get("account_quota_version") or "search_count" not in user:
        history_count = min(FREE_SEARCH_LIMIT, await search_history_collection.count_documents({"user_id": user["id"]}))
        legacy_session = await sessions_collection.find_one({"user_id": user["id"], "quota_id": {"$exists": True}})
        device_era = bool(user.get("legacy_quota_migrated") or user.get("legacy_quota_id") or legacy_session)
        # Existing account-era counters are authoritative. Old device-era
        # counters can predate searches, so preserve the attributable history floor.
        count = user.get("search_count", history_count)
        if device_era:
            count = max(count, history_count)
        review = device_era and count < FREE_SEARCH_LIMIT
        await users_collection.update_one(
            {"id": user["id"], "$or": [{"account_quota_version": {"$exists": False}}, {"search_count": {"$exists": False}}]},
            {"$max": {"search_count": count}, "$set": {
                "account_quota_version": 1, "quota_migration_review_required": review,
            }},
        )
        user = await users_collection.find_one({"id": user["id"]})
        if not user or account_deletion_blocks_access(user):
            raise HTTPException(status_code=401, detail="Account unavailable")
    return user


def device_error(code: str, message: str) -> HTTPException:
    return HTTPException(status_code=401, detail={"code": code, "message": message})


async def optional_device(x_device_token: Optional[str] = Header(default=None)) -> Optional[dict]:
    return await require_device(x_device_token) if x_device_token is not None else None


async def require_device(x_device_token: Optional[str] = Header(default=None)) -> dict:
    if x_device_token is None:
        raise device_error("DEVICE_CREDENTIAL_REQUIRED", "Device registration required")
    if not 32 <= len(x_device_token) <= 200:
        raise device_error("DEVICE_CREDENTIAL_INVALID", "Invalid device credential")
    device = await devices_collection.find_one({"_id": token_hash(x_device_token)})
    if not device:
        raise device_error("DEVICE_CREDENTIAL_INVALID", "Invalid device credential")
    return device


async def bind_session_device(session: dict, device: Optional[dict]) -> dict:
    """Independent sessions may use different devices; one session cannot move."""
    if session.get("device_id"):
        if device is None:
            raise device_error("DEVICE_CREDENTIAL_REQUIRED", "Device registration required")
        if session["device_id"] != device["_id"]:
            raise device_error("DEVICE_SESSION_MISMATCH", "Session belongs to another device; sign in again")
    elif device is not None:
        bound = await sessions_collection.find_one_and_update(
            {"id": session["id"], "revoked_at": None,
             "$or": [{"device_id": {"$exists": False}}, {"device_id": None}]},
            {"$set": {"device_id": device["_id"]}},
            return_document=ReturnDocument.AFTER,
        )
        session = bound or await sessions_collection.find_one({"id": session["id"]})
        if not session or session.get("revoked_at"):
            raise HTTPException(status_code=401, detail="Session has ended")
        if session.get("device_id") != device["_id"]:
            raise device_error("DEVICE_SESSION_MISMATCH", "Session belongs to another device; sign in again")
    return session


@auth_router.post("/device")
async def register_device(
    data: DeviceRegistration,
    request: Request,
    x_device_token: Optional[str] = Header(default=None),
):
    if x_device_token is not None:
        device = await require_device(x_device_token)
        raw_token = x_device_token
    else:
        # Bound new identities per network per hour without storing IP addresses.
        address = request.client.host if request.client else "unknown"
        hour = utcnow().strftime("%Y%m%d%H")
        bucket = "enroll:" + token_hash(JWT_SECRET + hour + address)
        try:
            rate = await device_quotas_collection.find_one_and_update(
                {"_id": bucket}, {"$inc": {"attempts": 1}, "$set": {"expires_at": utcnow() + timedelta(hours=2)}},
                upsert=True, return_document=ReturnDocument.AFTER)
        except DuplicateKeyError:
            raise HTTPException(429, "Please retry registration later")
        if rate["attempts"] > 30:
            raise HTTPException(429, "Please retry registration later")
        if not data.guest and data.platform == "android" and not data.android_id:
            raise HTTPException(status_code=422, detail="Android device identifier required")
        raw_token = secrets.token_urlsafe(32)
        device_id = token_hash(raw_token)
        quota_id = token_hash(f"android:{data.android_id.lower()}") if data.platform == "android" and not data.guest else device_id
        # Keep compatibility with existing installation credentials.
        try:
            await device_quotas_collection.update_one(
                {"_id": quota_id},
                {"$setOnInsert": {"search_count": 0, "created_at": utcnow()}},
                upsert=True,
            )
        except DuplicateKeyError:
            pass
        device = {"_id": device_id, "quota_id": quota_id, "guest_user_id": str(uuid.uuid4()), "created_at": utcnow()}
        await devices_collection.insert_one(device)
    if data.legacy_search_count:
        await device_quotas_collection.update_one(
            {"_id": device["quota_id"]},
            {"$max": {"search_count": data.legacy_search_count}},
        )
    if data.guest:
        if not device.get("guest_user_id"):
            device = await devices_collection.find_one_and_update(
                {"_id": device["_id"], "guest_user_id": None},
                {"$set": {"guest_user_id": str(uuid.uuid4())}}, return_document=ReturnDocument.AFTER
            ) or await require_device(raw_token)
        await devices_collection.update_one({"_id": device["_id"], "guest_count": {"$exists": False}},
                                            {"$set": {"guest_count": 0, "recent": []}})
    return {"device_token": raw_token, "guest_id": device.get("guest_user_id")}


async def reconcile_guest(user: dict, device: Optional[dict], *, signing_in: bool = False) -> dict:
    if not device or "guest_count" not in device:
        return user
    claimant = token_hash(user["id"])
    # Claim each completed guest search once. Retrying after a partial write
    # is safe because the debit and its receipt share one account update.
    entries = {entry["id"]: entry for entry in device.get("recent", [])}
    # A long Pro session may evict free searches from the recent list.
    for key in device.get("free_receipts", []):
        entries[key] = {"id": key, "free": True}
    for entry in entries.values():
        key = entry["id"]
        owner = "claims." + key
        previous = device.get("claims", {}).get(key)
        if previous is None:
            claimed = await devices_collection.find_one_and_update(
                {"_id": device["_id"], owner: {"$exists": False}},
                {"$set": {owner: claimant}}, return_document=ReturnDocument.AFTER)
            if not claimed:
                claimed = await devices_collection.find_one({"_id": device["_id"]})
            previous = (claimed or {}).get("claims", {}).get(key)
        if previous != claimant or key in user.get("guest_debits", []):
            continue
        if entry["free"]:
            await users_collection.update_one(
                {"id": user["id"], "guest_debits": {"$ne": key}, "search_count": {"$lt": FREE_SEARCH_LIMIT}},
                {"$inc": {"search_count": 1}, "$addToSet": {"guest_debits": key}})
    user = await users_collection.find_one({"id": user["id"]})
    if not user or account_deletion_blocks_access(user):
        raise HTTPException(401, "Account unavailable")
    if signing_in and device["guest_count"] > user["search_count"] and not is_pro(user):
        user = await users_collection.find_one_and_update(
            {"id": user["id"]}, {"$max": {"search_count": min(FREE_SEARCH_LIMIT, device["guest_count"])}},
            return_document=ReturnDocument.AFTER)
    if device["guest_count"] < user["search_count"]:
        await devices_collection.update_one({"_id": device["_id"]}, {"$max": {"guest_count": user["search_count"]}})
    return user


async def discovery_user(request: Request, credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
                         device: Optional[dict] = Depends(optional_device),
                         x_guest_id: Optional[str] = Header(None), x_store_user: Optional[str] = Header(None)):
    if credentials or "authorization" in request.headers:
        user = await require_auth(credentials, request.headers.get("x-device-token"))
        if device and "guest_count" in device:
            user = await reconcile_guest(user, device)
            user["_device"] = device["_id"]
            user["_guest_count"] = max(device["guest_count"], user["search_count"])
        return user
    if not device or "guest_count" not in device or not x_guest_id:
        raise HTTPException(401, "Guest registration or sign-in required")
    if x_guest_id != device.get("guest_user_id") or not re.fullmatch(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}", x_guest_id):
        raise HTTPException(401, "Invalid guest identifier")
    if x_store_user:
        if not re.fullmatch(r"\$RCAnonymousID:[0-9a-fA-F]{32}", x_store_user):
            raise HTTPException(400, "Invalid store identity")
        try:
            # Reserve anonymous store IDs independently of reinstalls and account logouts.
            binding = await subscriptions_collection.find_one_and_update(
                {"_id": "anonymous:" + token_hash(x_store_user)},
                {"$setOnInsert": {"device": device["_id"]}}, upsert=True, return_document=ReturnDocument.AFTER)
            if binding["device"] != device["_id"] or binding.get("owner"):
                raise HTTPException(409, "Store identity already linked. Refresh or restore purchases.")
            if device.get("store_id") != x_store_user:
                await devices_collection.update_one({"_id": device["_id"]}, {"$set": {"store_id": x_store_user}})
        except DuplicateKeyError:
            raise HTTPException(409, "Store identity already in use")
    elif device.get("store_id"):
        # During a transient SDK failure retain the last bound anonymous ID.
        x_store_user = device["store_id"]
    return {"id": x_guest_id, "is_anonymous": True, "_device": device["_id"],
            "store_id": x_store_user, "search_count": device["guest_count"]}


async def issue_session(user: dict, device: Optional[dict] = None, session_id: Optional[str] = None) -> dict:
    """Issue a session; optional legacy device credentials do not affect usage."""
    user = await reconcile_guest(await account_usage(user), device, signing_in=True)
    if device and device.get("store_id") and not user.get("is_anonymous"):
        store_id = device["store_id"]
        binding = await subscriptions_collection.find_one_and_update(
            {"_id": "anonymous:" + token_hash(store_id), "device": device["_id"],
             "$or": [{"owner": {"$exists": False}}, {"owner": user["id"]}]},
            {"$set": {"owner": user["id"]}}, return_document=ReturnDocument.AFTER)
        # RevenueCat may decline to merge an existing customer with a previous alias.
        # Keep a server-verified fallback only for the first account that claimed it.
        if binding and binding.get("paid"):
            await users_collection.update_one({"id": user["id"]}, {"$set": {"guest_store": store_id}})
        await devices_collection.update_one({"_id": device["_id"], "store_id": store_id}, {"$unset": {"store_id": ""}})
    session_id = session_id or str(uuid.uuid4())
    refresh_token = create_refresh_token(user, session_id)
    expires_at = utcnow() + timedelta(days=session_expire_days(user))
    await sessions_collection.update_one(
        {"id": session_id},
        {"$set": {"user_id": user["id"], **({"device_id": device["_id"]} if device else {}), "refresh_token_hash": token_hash(refresh_token), "expires_at": expires_at, "revoked_at": None, "updated_at": utcnow()}, "$setOnInsert": {"id": session_id, "created_at": utcnow()}},
        upsert=True,
    )
    return {"access_token": create_access_token(user, session_id), "refresh_token": refresh_token, "token_type": "bearer", "user": safe_user(await account_usage(user))}


async def decode_credentials(credentials: Optional[HTTPAuthorizationCredentials], device: Optional[dict] = None) -> tuple[dict, dict]:
    if credentials is None:
        raise HTTPException(status_code=401, detail="Authentication required")
    try:
        payload = jwt.decode(credentials.credentials, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if payload.get("typ") != "access" or not payload.get("sub") or not payload.get("sid"):
            raise JWTError("wrong token type")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired access token")
    session = await sessions_collection.find_one({"id": payload["sid"], "user_id": payload["sub"], "revoked_at": None})
    if not session:
        raise HTTPException(status_code=401, detail="Session has ended")
    session = await bind_session_device(session, device)
    user = await users_collection.find_one({"id": payload["sub"]})
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if user.get("is_anonymous"):
        raise HTTPException(status_code=403, detail={"code": "ACCOUNT_REQUIRED", "message": "Register or log in to continue."})
    if account_deletion_blocks_access(user):
        raise HTTPException(status_code=401, detail="Account deletion requested; sign in again before the deadline to cancel")
    if session.get("expires_at", utcnow()) <= utcnow():
        raise HTTPException(status_code=401, detail="Session has expired")
    user = await account_usage(user)
    return user, payload


async def require_auth(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security), x_device_token: Optional[str] = Header(default=None)) -> dict:
    device = await require_device(x_device_token) if x_device_token is not None else None
    user, _ = await decode_credentials(credentials, device)
    if not user.get("is_anonymous") and user.get("is_email_verified") is False:
        raise HTTPException(
            status_code=403,
            detail={
                "code": "EMAIL_NOT_VERIFIED",
                "message": "Please verify your email address before continuing.",
            },
        )
    return user


async def require_session_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(security),
    x_device_token: Optional[str] = Header(default=None),
) -> dict:
    """Allow an unverified account to inspect its state or request deletion."""
    device = await require_device(x_device_token) if x_device_token is not None else None
    user, _ = await decode_credentials(credentials, device)
    return user


async def require_registered_account(user: dict = Depends(require_auth)) -> dict:
    """Subscriptions belong to verified registered accounts."""
    if user.get("is_anonymous"):
        raise HTTPException(status_code=403, detail="Sign in to a DishFinder account before managing subscriptions")
    return user


async def auth_context(credentials: Optional[HTTPAuthorizationCredentials] = Depends(security), device: Optional[dict] = Depends(optional_device)) -> tuple[dict, dict]:
    return await decode_credentials(credentials, device)


def assert_identity(path_user_id: str, user: dict) -> None:
    if path_user_id != user["id"]:
        raise HTTPException(status_code=403, detail="You cannot access another user's data")


# Only consult the authenticated database record. Legacy accounts without
# explicit email verification do not qualify by email alone.
LIFETIME_PREMIUM_EMAILS = frozenset({
    "vickara42@outlook.com",
    "vickara23@outlook.com",
    "bordasflorin@icloud.com",
    "abdulghafoor1525@gmail.com",
})


def has_lifetime_access(user: dict) -> bool:
    return (user.get("is_anonymous") is False and user.get("is_email_verified") is True
            and (user.get("email") or "").strip().lower() in LIFETIME_PREMIUM_EMAILS)


def is_pro(user: dict) -> bool:
    if has_lifetime_access(user):
        return True
    if user.get("is_anonymous") and not user.get("store_id"):
        return False
    expiry = user.get("pro_expires_at")
    return bool(user.get("pro")) and bool(user.get("subscription_verified_at")) and expiry is not None and expiry > utcnow()


def subscription_plan(data: SubscriptionSync, pro: bool) -> str:
    """Resolve a plan from the purchased product, not only a client-side label."""
    if not pro:
        return "free"
    primary_plan_id = data.product_plan_identifier.lower() if data.product_plan_identifier else ""
    if any(token in primary_plan_id for token in ("anual", "annual", "year", "p1y")):
        return "annual"
    if any(token in primary_plan_id for token in ("month", "p1m")):
        return "monthly"

    primary_product_id = data.product_identifier.lower() if data.product_identifier else ""
    # The configured Apple annual product is `dishfinder_anually_premium`.
    # `anual` intentionally accepts that spelling and the standard `annual`.
    if any(token in primary_product_id for token in ("anual", "annual", "year")):
        return "annual"
    if "month" in primary_product_id:
        return "monthly"

    # Fall back to the active-product list only for older clients that did not
    # send the entitlement's current product identifier.
    normalized_product_ids = [product_id.lower() for product_id in data.active_product_identifiers if product_id]
    if any(any(token in product_id for token in ("anual", "annual", "year")) for product_id in normalized_product_ids):
        return "annual"
    if any("month" in product_id for product_id in normalized_product_ids):
        return "monthly"
    return data.plan


def pending_subscription_change(
    data: SubscriptionSync,
    pro: bool,
    current_plan: str,
    pending_activation_at: Optional[datetime],
    existing_record: Optional[dict],
    now: Optional[datetime] = None,
) -> tuple[Optional[str], Optional[str], Optional[datetime]]:
    """Resolve an asserted or previously confirmed deferred Play plan change."""
    pending_plan = data.pending_plan if pro and data.pending_plan != current_plan else None
    pending_product_identifier = data.pending_product_identifier if pending_plan else None
    comparison_time = now or utcnow()
    if (
        pro
        and data.preserve_pending_change
        and not pending_plan
        and existing_record
    ):
        existing_pending_plan = existing_record.get("pending_plan")
        existing_pending_activation = existing_record.get("pending_activation_at")
        if (
            existing_pending_plan in ("monthly", "annual")
            and existing_pending_plan != current_plan
            and (
                existing_pending_activation is None
                or existing_pending_activation > comparison_time
            )
        ):
            return (
                existing_pending_plan,
                existing_record.get("pending_product_identifier"),
                existing_pending_activation,
            )
    if not pending_plan:
        pending_activation_at = None
    return pending_plan, pending_product_identifier, pending_activation_at


def access_status(user: dict) -> dict:
    pro = is_pro(user)
    count = user.get("search_count", 0)
    status = {
        "user_id": user["id"], "search_count": count,
        "quota_migration_review_required": user.get("quota_migration_review_required", False),
        "free_searches_remaining": max(0, FREE_SEARCH_LIMIT - count),
        "searches_remaining": "unlimited" if pro else max(0, FREE_SEARCH_LIMIT - count),
        "pro": pro, "subscription_type": user.get("subscription_type", "free") if pro else "free",
        "pro_expires_at": serialize(user.get("pro_expires_at")) if pro else None,
    }

    if has_lifetime_access(user):
        status.update(subscription_type="lifetime", pro_expires_at=None,
                      subscription_status="lifetime", will_renew=False,
                      pending_plan=None, pending_product_identifier=None, pending_activation_at=None,
                      subscription_price_amount=None, subscription_price_currency=None,
                      subscription_price_display=None)
    return status


def search_limit_error(user: dict):
    return HTTPException(status_code=403, detail={
        "code": "SEARCH_LIMIT_REACHED", "message": "Your three free searches are used. Upgrade to Pro to continue.",
        **access_status(user),
    })


def assert_quota_migrated(user: dict) -> None:
    if not is_pro(user) and user.get("quota_migration_review_required"):
        raise HTTPException(status_code=409, detail={"code": "ACCOUNT_QUOTA_MIGRATION_REQUIRED", "message": "Your previous search allowance needs review. Please contact support.", **access_status(user)})


async def consume_search_quota(user: dict) -> int:
    """The conditional Mongo update allows exactly three free results across all sessions."""
    if is_pro(user):
        return user["search_count"]
    assert_quota_migrated(user)
    account = await users_collection.find_one_and_update(
        {"id": user["id"], "quota_migration_review_required": {"$ne": True}, "search_count": {"$lt": FREE_SEARCH_LIMIT},
         "deletion_status": {"$nin": ["pending", "deleting"]}},
        {"$inc": {"search_count": 1}, "$set": {"updated_at": utcnow()}},
        return_document=ReturnDocument.AFTER,
    )
    if not account:
        current = await users_collection.find_one({"id": user["id"]})
        if not current or account_deletion_blocks_access(current):
            raise HTTPException(status_code=401, detail="Account unavailable")
        raise search_limit_error(current)
    return account["search_count"]


def calculate_distance_miles(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    import math
    a = math.sin(math.radians(lat2 - lat1) / 2) ** 2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(math.radians(lon2 - lon1) / 2) ** 2
    return 3959 * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))


@auth_router.post("/anonymous")
@api_router.post("/users")
async def create_anonymous_user(_: UserCreate):
    raise HTTPException(status_code=403, detail={"code": "ACCOUNT_REQUIRED", "message": "Register or log in to continue."})


@auth_router.post("/register", status_code=201)
async def auth_register(data: AuthRegister, credentials: Optional[HTTPAuthorizationCredentials] = Depends(security), device: Optional[dict] = Depends(optional_device)):
    email = str(data.email).strip().lower()
    if await users_collection.find_one({"email": email, "is_anonymous": False}):
        raise HTTPException(status_code=409, detail="Email already registered")
    user_id = str(uuid.uuid4())
    raw_token, verification_token_hash, verification_expires = new_email_verification(user_id)

    # Deliver before changing the account. An SMTP failure therefore leaves the
    # anonymous session or database exactly as it was and can be retried safely.
    await deliver_verification_email(email, raw_token)
    now = utcnow()
    verification_fields = {
        "email": email,
        "password_hash": pwd_context.hash(data.password),
        "is_anonymous": False,
        "auth_provider": "email",
        "is_email_verified": False,
        "email_verification_token": verification_token_hash,
        "email_verification_expires": verification_expires,
        "email_verification_sent_at": now,
        "updated_at": now,
    }
    # Session creation reconciles installation usage before returning the allowance.
    user = {
        "id": user_id, **verification_fields, "search_count": 0, "account_quota_version": 1,
        "subscription_type": "free", "pro": False,
        "revenuecat_app_user_id": None, "created_at": now,
    }
    try:
        await users_collection.insert_one(user)
    except DuplicateKeyError:
        raise HTTPException(status_code=409, detail="Email already registered")
    session = await issue_session(user, device)
    return {
        **session,
        "success": True,
        "code": "VERIFICATION_REQUIRED",
        "message": "Account created. Please verify your email address to continue.",
        "resend_cooldown_seconds": EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS,
    }


def reset_digest(request_id: str, code: str) -> str:
    message = f"password-reset:{request_id}:{code}".encode()
    return hmac.digest(JWT_SECRET.encode(), message, "sha256").hex()


@auth_router.post("/forgot-password")
async def forgot_password(data: EmailVerificationRequest):
    email = str(data.email).strip().lower()
    registered = {"email": email, "is_anonymous": False, "password_hash": {"$type": "string"}}
    now = utcnow()
    request_id = uuid.uuid4().hex
    code = f"{secrets.randbelow(1_000_000):06d}"
    result = await users_collection.update_one(
        {**registered,
         "$or": [{"password_reset": {"$exists": False}},
                 {"password_reset.sent_at": {"$lte": now - timedelta(minutes=1)}}]},
        {"$set": {"password_reset": {
            "id": request_id, "digest": reset_digest(request_id, code), "attempts": 0,
            "sent_at": now, "expires": now + timedelta(minutes=10),
        }}},
    )
    if result.modified_count:
        try:
            await asyncio.to_thread(send_password_reset_email, email, code, request_id)
        except (EmailConfigurationError, EmailDeliveryError):
            await users_collection.update_one(
                {"email": email, "password_reset.id": request_id}, {"$unset": {"password_reset": ""}},
            )
            raise HTTPException(status_code=503, detail="Email delivery failed. Please try again.")
    elif not await users_collection.find_one(registered, {"_id": 1}):
        raise HTTPException(status_code=404, detail="We couldn’t find a DishFinder account with this email address. Check the spelling or try another address.")
    return {"message": "Check your email for your six-digit reset code."}


@auth_router.post("/reset-password")
async def reset_password(data: PasswordResetRequest):
    email = str(data.email).strip().lower()
    active = {"email": email, "is_anonymous": False, "password_reset.expires": {"$gt": utcnow()},
              "password_reset.attempts": {"$lt": 5}}
    account = await users_collection.find_one_and_update(active, {"$inc": {"password_reset.attempts": 1}})
    invalid = HTTPException(status_code=400, detail="The verification code you entered is incorrect. Please check and try again.")
    expired = HTTPException(status_code=400, detail="Your verification code has expired. Please request a new code to continue.")
    if not account:
        challenge = await users_collection.find_one(
            {"email": email, "is_anonymous": False}, {"password_reset": 1},
        )
        reset = (challenge or {}).get("password_reset", {})
        if reset.get("expires") and reset["expires"] <= utcnow():
            raise expired
        if reset.get("attempts", 0) >= 5:
            raise HTTPException(status_code=400, detail="Too many attempts. Please request a new code to continue.")
        raise invalid
    challenge = account["password_reset"]
    if not hmac.compare_digest(challenge["digest"], reset_digest(challenge["id"], data.otp)):
        raise invalid
    password_hash = await asyncio.to_thread(pwd_context.hash, data.password)
    now = utcnow()
    if challenge["expires"] <= now:
        raise expired
    result = await users_collection.update_one(
        {"id": account["id"], "password_reset.id": challenge["id"], "password_reset.expires": {"$gt": now}},
        {"$set": {"password_hash": password_hash}, "$unset": {"password_reset": ""}},
    )
    if not result.modified_count:
        raise invalid
    await sessions_collection.delete_many({"user_id": account["id"]})
    return {"message": "Password updated. You can now sign in."}


@auth_router.post("/login")
async def auth_login(data: AuthLogin, credentials: Optional[HTTPAuthorizationCredentials] = Depends(security), device: Optional[dict] = Depends(optional_device)):
    account = await users_collection.find_one({"email": str(data.email).strip().lower(), "is_anonymous": False})
    if not account or not account.get("password_hash") or not pwd_context.verify(data.password, account["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    account, deletion_cancelled = await restore_account_for_login(account)
    if account.get("is_email_verified") is False:
        session = await issue_session(account, device)
        if deletion_cancelled:
            session["account_deletion_cancelled"] = True
        return JSONResponse(
            status_code=403,
            content={
                **session,
                "success": False,
                "code": "EMAIL_NOT_VERIFIED",
                "message": "Please verify your email address before continuing.",
                "resend_cooldown_seconds": EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS,
            },
        )
    session = await issue_session(account, device)
    if deletion_cancelled:
        session["account_deletion_cancelled"] = True
    return session


@auth_router.get("/verify-email", response_class=HTMLResponse)
async def verify_email(token: Optional[str] = None):
    if not token or not 20 <= len(token) <= 300:
        return verification_result_page(
            "Missing verification link",
            "No verification token was provided. Request a new email from the app.",
            False,
            400,
        )
    try:
        user_id, _ = token.split(".", 1)
    except ValueError:
        return verification_result_page(
            "Invalid verification link",
            "This verification link is invalid. Request a new email from the app.",
            False,
            400,
        )

    hashed_token = token_hash(token)
    account = await users_collection.find_one(
        {"id": user_id, "email_verification_token": hashed_token, "is_anonymous": False}
    )
    if not account:
        existing_account = await users_collection.find_one({"id": user_id, "is_anonymous": False})
        if existing_account and existing_account.get("is_email_verified") is not False:
            return verification_result_page(
                "Email already verified",
                "Your email is already verified. You can return to DishFinder.",
                True,
            )
        return verification_result_page(
            "Invalid verification link",
            "This verification link is invalid. Request a new email from the app.",
            False,
            400,
        )
    if account.get("email_verification_expires", utcnow()) <= utcnow():
        return verification_result_page(
            "Verification link expired",
            "This link has expired. Request a new verification email from the app.",
            False,
            410,
        )

    verified = await users_collection.update_one(
        {
            "id": user_id,
            "email_verification_token": hashed_token,
            "email_verification_expires": {"$gt": utcnow()},
            "is_email_verified": False,
        },
        {
            "$set": {"is_email_verified": True, "updated_at": utcnow()},
            "$unset": {
                "email_verification_token": "",
                "email_verification_expires": "",
                "email_verification_sent_at": "",
                "email_verification_request_id": "",
            },
        },
    )
    if not verified.modified_count:
        return verification_result_page(
            "Verification link unavailable",
            "This link could not be used. Request a new verification email from the app.",
            False,
            400,
        )
    return verification_result_page(
        "Email verified successfully",
        "You can now return to the DishFinder app and continue.",
        True,
    )


@auth_router.post("/resend-verification")
async def resend_verification(data: EmailVerificationRequest):
    email = str(data.email).strip().lower()
    account = await users_collection.find_one({"email": email, "is_anonymous": False})
    # Use the same successful response for unknown addresses to reduce account enumeration.
    if not account:
        return {
            "success": True,
            "message": "If an unverified account exists, a verification email will be sent.",
            "resend_cooldown_seconds": EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS,
        }
    if account.get("is_email_verified") is not False:
        return JSONResponse(
            status_code=409,
            content={
                "success": False,
                "code": "EMAIL_ALREADY_VERIFIED",
                "message": "This email address is already verified. You can sign in.",
            },
        )

    now = utcnow()
    last_sent = account.get("email_verification_sent_at")
    if last_sent and (now - last_sent).total_seconds() < EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS:
        retry_after = max(
            1,
            EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS - int((now - last_sent).total_seconds()),
        )
        return JSONResponse(
            status_code=429,
            content={
                "success": False,
                "code": "RESEND_COOLDOWN",
                "message": f"Please wait {retry_after} seconds before requesting another email.",
                "retry_after_seconds": retry_after,
            },
            headers={"Retry-After": str(retry_after)},
        )

    raw_token, verification_token_hash, verification_expires = new_email_verification(account["id"])
    request_id = str(uuid.uuid4())
    reserved = await users_collection.find_one_and_update(
        {
            "id": account["id"],
            "is_email_verified": False,
            "$or": [
                {"email_verification_sent_at": {"$exists": False}},
                {
                    "email_verification_sent_at": {
                        "$lte": now - timedelta(seconds=EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS)
                    }
                },
            ],
        },
        {
            "$set": {
                "email_verification_token": verification_token_hash,
                "email_verification_expires": verification_expires,
                "email_verification_sent_at": now,
                "email_verification_request_id": request_id,
                "updated_at": now,
            }
        },
        return_document=ReturnDocument.BEFORE,
    )
    if not reserved:
        return JSONResponse(
            status_code=429,
            content={
                "success": False,
                "code": "RESEND_COOLDOWN",
                "message": "Please wait before requesting another verification email.",
                "retry_after_seconds": EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS,
            },
            headers={"Retry-After": str(EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS)},
        )

    try:
        await deliver_verification_email(email, raw_token)
    except HTTPException:
        restore_set = {"updated_at": utcnow()}
        restore_unset = {"email_verification_request_id": ""}
        for field in (
            "email_verification_token",
            "email_verification_expires",
            "email_verification_sent_at",
        ):
            if field in reserved:
                restore_set[field] = reserved[field]
            else:
                restore_unset[field] = ""
        await users_collection.update_one(
            {"id": account["id"], "email_verification_request_id": request_id},
            {"$set": restore_set, "$unset": restore_unset},
        )
        raise

    await users_collection.update_one(
        {"id": account["id"], "email_verification_request_id": request_id},
        {"$unset": {"email_verification_request_id": ""}},
    )
    return {
        "success": True,
        "message": "A new verification email has been sent.",
        "resend_cooldown_seconds": EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS,
    }


@auth_router.post("/refresh")
async def auth_refresh(data: TokenRefreshRequest, device: Optional[dict] = Depends(optional_device)):
    try:
        payload = jwt.decode(data.refresh_token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if payload.get("typ") != "refresh" or not payload.get("sub") or not payload.get("sid"):
            raise JWTError("wrong token type")
    except JWTError:
        raise HTTPException(status_code=401, detail="Invalid or expired refresh token")
    session = await sessions_collection.find_one({"id": payload["sid"], "user_id": payload["sub"]})
    if not session or session.get("revoked_at") or session.get("expires_at", utcnow()) <= utcnow() or session.get("refresh_token_hash") != token_hash(data.refresh_token):
        if session:
            await sessions_collection.update_one({"id": payload["sid"]}, {"$set": {"revoked_at": utcnow()}})
        raise HTTPException(status_code=401, detail="Refresh session is invalid")
    session = await bind_session_device(session, device)
    user = await users_collection.find_one({"id": payload["sub"]})
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if user.get("is_anonymous"):
        raise HTTPException(status_code=403, detail={"code": "ACCOUNT_REQUIRED", "message": "Register or log in to continue."})
    if account_deletion_blocks_access(user):
        raise HTTPException(status_code=401, detail="Account deletion requested; sign in again before the deadline to cancel")
    # Compare-and-swap makes refresh rotation single-use even if two requests race.
    next_refresh_token = create_refresh_token(user, payload["sid"])
    updated = await sessions_collection.update_one(
        {"id": payload["sid"], "refresh_token_hash": token_hash(data.refresh_token), "revoked_at": None},
        {"$set": {"refresh_token_hash": token_hash(next_refresh_token), "expires_at": utcnow() + timedelta(days=session_expire_days(user)), "updated_at": utcnow()}},
    )
    if not updated.modified_count:
        await sessions_collection.update_one({"id": payload["sid"]}, {"$set": {"revoked_at": utcnow()}})
        raise HTTPException(status_code=401, detail="Refresh session is invalid")
    return {"access_token": create_access_token(user, payload["sid"]), "refresh_token": next_refresh_token, "token_type": "bearer", "user": safe_user(await account_usage(user))}


@auth_router.post("/logout")
async def auth_logout(context: tuple[dict, dict] = Depends(auth_context)):
    _, claims = context
    await sessions_collection.update_one({"id": claims["sid"]}, {"$set": {"revoked_at": utcnow()}})
    return {"message": "Logged out"}


@auth_router.get("/me")
async def auth_me(user: dict = Depends(require_session_user)):
    return safe_user(user)


@auth_router.post("/delete-account")
async def delete_account(data: AccountDeletionRequest, user: dict = Depends(require_session_user)):
    """Delete this account immediately or retain it for a 15-day login window."""
    if user.get("is_anonymous"):
        raise HTTPException(status_code=403, detail="Sign in to a DishFinder account before deleting an account")
    if not user.get("password_hash") or not pwd_context.verify(data.password, user["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid password")

    now = utcnow()
    delete_after = now + timedelta(days=data.grace_period_days)
    account = await users_collection.find_one_and_update(
        {"id": user["id"], "deletion_status": {"$nin": ["pending", "deleting"]}},
        {"$set": {
            "deletion_status": "pending" if data.grace_period_days else "deleting",
            "deletion_requested_at": now,
            "delete_after": delete_after,
            "deletion_grace_period_days": data.grace_period_days,
            "updated_at": now,
        }},
        return_document=ReturnDocument.AFTER,
    )
    if not account:
        raise HTTPException(status_code=409, detail="Account deletion already requested or account no longer exists")
    try:
        await sessions_collection.update_many({"user_id": user["id"]}, {"$set": {"revoked_at": now}})
        if not data.grace_period_days:
            await purge_account(account)
    except Exception:
        logger.error("Account deletion request saved but cleanup failed; background cleanup will retry")
        raise HTTPException(status_code=503, detail={
            "code": "ACCOUNT_DELETION_REQUEST_SAVED",
            "message": "Your deletion request is saved and access is blocked. Cleanup will retry automatically.",
        })
    return {
        "success": True,
        "message": "Account deletion scheduled. Sign in before the deadline to cancel." if data.grace_period_days else "Account deleted successfully.",
        "status": "scheduled" if data.grace_period_days else "deleted",
        "grace_period_days": data.grace_period_days,
        "deletion_requested_at": serialize(now),
        "delete_after": serialize(delete_after),
        "can_cancel": bool(data.grace_period_days),
    }


@api_router.get("/users/me")
async def get_me(user: dict = Depends(require_auth)):
    return safe_user(user)


@api_router.get("/users/{user_id}")
async def get_user(user_id: str, user: dict = Depends(require_auth)):
    assert_identity(user_id, user)
    return safe_user(user)


@api_router.post("/users/profile-picture")
async def upload_profile_picture(file: UploadFile = File(...), user: dict = Depends(require_auth)):
    if file.content_type not in ["image/jpeg", "image/png", "image/webp"]:
        raise HTTPException(status_code=400, detail="Invalid image type. Only JPEG, PNG, and WebP are supported.")
    
    file_bytes = await file.read()
    if len(file_bytes) > 5 * 1024 * 1024:
        raise HTTPException(status_code=400, detail="Image exceeds 5MB size limit.")
        
    grid_in = fs.open_upload_stream(
        file.filename, metadata={"contentType": file.content_type}
    )
    await grid_in.write(file_bytes)
    await grid_in.close()
    
    new_image_id = str(grid_in._id)
    
    # Check if there is an existing image to delete later
    old_image_id = user.get("profileImageId")
    
    # Update the user
    await users_collection.update_one(
        {"id": user["id"]},
        {"$set": {"profileImageId": new_image_id, "updated_at": utcnow()}}
    )
    
    # Delete old image if it exists
    if old_image_id:
        try:
            await fs.delete(ObjectId(old_image_id))
        except gridfs.errors.NoFile:
            pass
            
    return {"message": "Profile picture updated successfully", "profileImageId": new_image_id}


@api_router.get("/users/profile-picture/{image_id}")
async def get_profile_picture(image_id: str, user: dict = Depends(require_auth)):
    if not ObjectId.is_valid(image_id):
        raise HTTPException(status_code=400, detail="Invalid image ID")
        
    if user.get("profileImageId") != image_id:
        raise HTTPException(status_code=404, detail="Profile picture not found")
    try:
        grid_out = await fs.open_download_stream(ObjectId(image_id))
    except gridfs.errors.NoFile:
        raise HTTPException(status_code=404, detail="Profile picture not found")
        
    async def read_stream():
        while True:
            chunk = await grid_out.readchunk()
            if not chunk:
                break
            yield chunk
            
    content_type = grid_out.metadata.get("contentType", "image/jpeg") if grid_out.metadata else "image/jpeg"
    return StreamingResponse(read_stream(), media_type=content_type, headers={"Cache-Control": "private, no-store"})


@api_router.delete("/users/profile-picture")
async def delete_profile_picture(user: dict = Depends(require_auth)):
    image_id = user.get("profileImageId")
    if not image_id:
        raise HTTPException(status_code=400, detail="No profile picture to delete")
        
    try:
        await fs.delete(ObjectId(image_id))
    except gridfs.errors.NoFile:
        pass
        
    await users_collection.update_one(
        {"id": user["id"]},
        {"$unset": {"profileImageId": ""}, "$set": {"updated_at": utcnow()}}
    )
    
    return {"message": "Profile picture deleted successfully"}



@api_router.post("/search")
async def search_restaurants(search_req: SearchRequest, user: dict = Depends(discovery_user)):
    user = await verify_subscription(user)
    assert_quota_migrated(user)
    if not is_pro(user) and user["search_count"] >= FREE_SEARCH_LIMIT:
        raise search_limit_error(user)
    if not GOOGLE_MAPS_API_KEY:
        raise HTTPException(status_code=503, detail="Search service is not configured")
    try:
        async with httpx.AsyncClient(timeout=30) as http_client:
            response = await http_client.get("https://maps.googleapis.com/maps/api/place/textsearch/json", params={"query": f"{search_req.dish_name} restaurant", "location": f"{search_req.latitude},{search_req.longitude}", "radius": int(max(search_req.radius_miles * 1609.34, 8046.72)), "type": "restaurant", "key": GOOGLE_MAPS_API_KEY})
            response.raise_for_status()
            payload = response.json()
    except httpx.HTTPError:
        raise HTTPException(status_code=502, detail="Restaurant search is temporarily unavailable")
    if payload.get("status") not in {"OK", "ZERO_RESULTS"}:
        raise HTTPException(status_code=502, detail="Restaurant search is temporarily unavailable")
    within, beyond = [], []
    for place in payload.get("results", [])[:20]:
        coords = place.get("geometry", {}).get("location", {})
        latitude, longitude = coords.get("lat"), coords.get("lng")
        if latitude is None or longitude is None:
            continue
        distance = round(calculate_distance_miles(search_req.latitude, search_req.longitude, latitude, longitude), 1)
        result = {"place_id": place.get("place_id", ""), "name": place.get("name", ""), "address": place.get("formatted_address", ""), "latitude": latitude, "longitude": longitude, "rating": place.get("rating"), "total_ratings": place.get("user_ratings_total"), "photo_reference": (place.get("photos") or [{}])[0].get("photo_reference"), "distance_miles": distance}
        (within if distance <= search_req.radius_miles else beyond).append(result)
    within.sort(key=lambda item: item["distance_miles"])
    beyond.sort(key=lambda item: item["distance_miles"])
    # Reserve only a completed search. This is atomic, so results beyond the free limit are never returned.
    item = {"id": str(uuid.uuid4()), **search_req.model_dump(), "results_count": len(within), "timestamp": utcnow()}
    if user.get("is_anonymous"):
        free = not is_pro(user)
        selector = {"_id": user["_device"]}
        if free:
            selector["guest_count"] = {"$lt": FREE_SEARCH_LIMIT}
        receipt = {"id": item["id"], "free": free}
        changes = {
            "$inc": {"guest_count": int(free)}, "$set": {"updated_at": utcnow()},
            "$push": {"recent": {"$each": [receipt], "$slice": -20}},
        }
        if free:
            changes["$push"]["free_receipts"] = item["id"]
        device = await devices_collection.find_one_and_update(selector, changes, return_document=ReturnDocument.AFTER)
        if not device:
            raise search_limit_error({**user, "search_count": FREE_SEARCH_LIMIT})
        search_count = device["guest_count"]
    else:
        if user.get("_device") and not is_pro(user) and user["_guest_count"] < FREE_SEARCH_LIMIT:
            # Compare-and-swap the shared installation slot after provider success.
            # A simultaneous guest search can never spend this same last slot.
            slot = await devices_collection.update_one(
                {"_id": user["_device"], "guest_count": user["_guest_count"]},
                {"$inc": {"guest_count": 1}})
            if not slot.modified_count:
                raise HTTPException(409, "Search allowance changed. Please retry.")
        search_count = await consume_search_quota(user)
        if user.get("_device"):
            await devices_collection.update_one({"_id": user["_device"]}, {"$max": {"guest_count": search_count}})
        await search_history_collection.insert_one({**item, "user_id": user["id"]})
    return {"results": within, "results_beyond_radius": beyond, "radius_miles": search_req.radius_miles,
            "message": "success", "history_item": serialize(item), **access_status({**user, "search_count": search_count})}


class GuestRecent(SearchRequest):
    id: uuid.UUID
    results_count: int = Field(ge=0, le=20)
    timestamp: datetime


@api_router.post("/search-history/me")
async def import_recents(items: list[GuestRecent], user: dict = Depends(require_auth), device: dict = Depends(require_device)):
    if len(items) > 20:
        raise HTTPException(422, "Import up to 20 recent searches")
    user = await reconcile_guest(user, device)
    current = await devices_collection.find_one({"_id": device["_id"]})
    if not current:
        raise device_error("DEVICE_CREDENTIAL_INVALID", "Please sign in again")
    for item in items:
        key = str(item.id)
        if current.get("claims", {}).get(key) != token_hash(user["id"]):
            continue
        await search_history_collection.update_one(
            {"_id": "guest:" + key},
            {"$setOnInsert": {**item.model_dump(), "id": key, "user_id": user["id"]}}, upsert=True)
    return await history_for(user)


async def history_for(user: dict):
    history = await search_history_collection.find({"user_id": user["id"]}).sort("timestamp", -1).limit(20).to_list(20)
    return {"history": serialize(history), **access_status(user)}


@api_router.get("/search-history/me")
async def get_my_search_history(user: dict = Depends(require_auth)):
    return await history_for(user)


@api_router.get("/search-history/{user_id}")
async def get_search_history(user_id: str, user: dict = Depends(require_auth)):
    assert_identity(user_id, user)
    return await history_for(user)


@api_router.delete("/search-history/me")
async def clear_my_search_history(user: dict = Depends(require_auth)):
    await search_history_collection.delete_many({"user_id": user["id"]})
    return {"message": "Search history cleared", **access_status(user)}


@api_router.delete("/search-history/me/{history_id}")
async def delete_my_search_history(history_id: str, user: dict = Depends(require_auth)):
    result = await search_history_collection.delete_one({"id": history_id, "user_id": user["id"]})
    if not result.deleted_count:
        raise HTTPException(status_code=404, detail="Search history not found")
    return {"message": "Search history removed", **access_status(user)}


@api_router.post("/favourites")
async def add_favourite(favourite: FavoriteCreate, user: dict = Depends(require_auth)):
    item = {**favourite.model_dump(), "user_id": user["id"], "created_at": utcnow()}
    try:
        result = await favourites_collection.update_one({"user_id": user["id"], "place_id": favourite.place_id}, {"$setOnInsert": item}, upsert=True)
        inserted = bool(result.upserted_id)
    except DuplicateKeyError:
        inserted = False  # Concurrent saves resolve to the same account/place pair.
    if not inserted:
        # A duplicate save is harmless. Returning success prevents stale local
        # favourites state from displaying a false error to the user.
        existing = await favourites_collection.find_one({"user_id": user["id"], "place_id": favourite.place_id})
        return {"message": "Already in favourites", "favourite": serialize(existing), "already_saved": True, **access_status(user)}
    return {"message": "Added to favourites", "favourite": serialize(item), "already_saved": False, **access_status(user)}


async def favourites_for(user: dict):
    favourites = await favourites_collection.find({"user_id": user["id"]}).sort("created_at", -1).to_list(100)
    return {"favourites": serialize(favourites), **access_status(user)}


@api_router.get("/favourites/me")
async def get_my_favourites(user: dict = Depends(require_auth)):
    return await favourites_for(user)


@api_router.get("/favourites/{user_id}")
async def get_favourites(user_id: str, user: dict = Depends(require_auth)):
    assert_identity(user_id, user)
    return await favourites_for(user)


@api_router.delete("/favourites/me/{place_id}")
async def remove_my_favourite(place_id: str, user: dict = Depends(require_auth)):
    result = await favourites_collection.delete_one({"user_id": user["id"], "place_id": place_id})
    if not result.deleted_count:
        raise HTTPException(status_code=404, detail="Favourite not found")
    return {"message": "Removed from favourites", **access_status(user)}


@api_router.delete("/favourites/{user_id}/{place_id}")
async def remove_favourite(user_id: str, place_id: str, user: dict = Depends(require_auth)):
    assert_identity(user_id, user)
    return await remove_my_favourite(place_id, user)


async def subscription_status(user: dict) -> dict:
    """Return a server-verified subscription snapshot."""
    if has_lifetime_access(user):
        return access_status(user)
    pro = is_pro(user)
    record = await subscriptions_collection.find_one({"user_id": user["id"]})
    product_identifier = user.get("subscription_product_identifier") or (record or {}).get("product_identifier")
    product_plan_identifier = user.get("subscription_product_plan_identifier") or (record or {}).get("product_plan_identifier")
    plan = user.get("subscription_type", "free") if pro else "free"
    # Correct subscriptions written before annual-product detection handled the
    # configured `dishfinder_anually_premium` identifier.
    if pro and product_identifier:
        derived_plan = subscription_plan(
            SubscriptionSync(
                entitlement_identifier="dishfinder_pro",
                active=True,
                plan=plan if plan in ("monthly", "annual") else "monthly",
                product_identifier=product_identifier,
                product_plan_identifier=product_plan_identifier,
                active_product_identifiers=(record or {}).get("active_product_identifiers", []),
            ),
            pro=True,
        )
        if derived_plan != plan:
            plan = derived_plan
            await users_collection.update_one(
                {"id": user["id"]},
                {"$set": {"subscription_type": plan, "updated_at": utcnow()}},
            )
            user["subscription_type"] = plan

    price_amount = user.get("subscription_price_amount")
    price_currency = user.get("subscription_price_currency")
    price_display = user.get("subscription_price_display")
    if record:
        price_amount = price_amount if price_amount is not None else record.get("price_amount")
        price_currency = price_currency or record.get("price_currency")
        price_display = price_display or record.get("price_display")
    # will_renew only lives on the subscriptions record (not mirrored onto the
    # user doc), so it's only known once we have a record to read it from.
    will_renew = record.get("will_renew") if record else None
    pending_plan = record.get("pending_plan") if record else None
    pending_activation_at = record.get("pending_activation_at") if record else None
    if pending_plan == plan or (pending_activation_at and pending_activation_at <= utcnow()):
        pending_plan, pending_activation_at = None, None
    return {
        "subscription_type": plan,
        "pro": pro,
        "pro_expires_at": serialize(user.get("pro_expires_at")) if pro else None,
        "will_renew": will_renew if pro else None,
        "subscription_status": record.get("subscription_status") if record else "free",
        "pending_plan": pending_plan if pro else None,
        "pending_product_identifier": record.get("pending_product_identifier") if record and pro and pending_plan else None,
        "pending_activation_at": serialize(pending_activation_at) if pro else None,
        "subscription_price_amount": price_amount if pro else None,
        "subscription_price_currency": price_currency if pro else None,
        "subscription_price_display": price_display if pro else None,
        **access_status(user),
    }


@api_router.get("/subscriptions/status/me")
async def get_my_subscription_status(user: dict = Depends(discovery_user)):
    return await subscription_status(await verify_subscription(user))


@api_router.get("/subscriptions/status/{user_id}")
async def get_subscription_status(user_id: str, user: dict = Depends(require_auth)):
    assert_identity(user_id, user)
    return await subscription_status(await verify_subscription(user))


def provider_date(value) -> Optional[datetime]:
    return as_utc_naive(datetime.fromisoformat(value.replace("Z", "+00:00"))) if value else None


async def verify_subscription(user: dict, required: bool = False, fallback: bool = False) -> dict:
    """Verify the account or bound anonymous store identity against RevenueCat.

    Re-read for every search/status/sync so refunds and transfers cannot use a
    locally cached grant. Provider outages fail closed without spending credits.
    """
    if has_lifetime_access(user):
        return user
    guest = user.get("is_anonymous")
    store_id = user.get("store_id") if guest else user["id"]
    if fallback:
        store_id = user["guest_store"]
    if guest and not store_id:
        if required:
            raise HTTPException(409, "Initialize your store before syncing")
        return user
    if not REVENUECAT_SECRET_API_KEY:
        if required or user.get("pro"):
            raise HTTPException(status_code=503, detail={"code": "SUBSCRIPTION_VERIFICATION_UNAVAILABLE", "message": "Subscription verification is not configured."})
        return user
    try:
        async with httpx.AsyncClient(timeout=15) as http_client:
            response = await http_client.get(
                f"https://api.revenuecat.com/v1/subscribers/{quote(store_id, safe='')}",
                headers={"Authorization": f"Bearer {REVENUECAT_SECRET_API_KEY}"},
            )
            response.raise_for_status()
            subscriber = response.json()["subscriber"]
        entitlement = subscriber["entitlements"].get("dishfinder_pro")
        product = entitlement.get("product_identifier") if entitlement else None
        purchase = subscriber.get("subscriptions", {}).get(product, {})
        expires = provider_date(entitlement.get("expires_date")) if entitlement else None
        grace = provider_date(entitlement.get("grace_period_expires_date")) if entitlement else None
        if expires and grace:
            expires = max(expires, grace)
        pro = bool(entitlement) and (expires is None or expires > utcnow())
        pro = pro and not purchase.get("refunded_at")
        pro = pro and (REVENUECAT_ALLOW_SANDBOX or purchase.get("is_sandbox") is False)
        # An entitlement without a corresponding subscription cannot grant paid access.
        pro = bool(pro and purchase and expires is not None)
        plan = subscription_plan(SubscriptionSync(
            entitlement_identifier="dishfinder_pro", active=pro, plan="monthly",
            product_identifier=product, product_plan_identifier=purchase.get("product_plan_identifier"),
        ), pro)
    except (httpx.HTTPError, ValueError, KeyError, TypeError, AttributeError):
        raise HTTPException(status_code=503, detail={"code": "SUBSCRIPTION_VERIFICATION_UNAVAILABLE", "message": "Unable to verify subscription. Please try again."})
    if not pro and not guest and not fallback and user.get("guest_store"):
        return await verify_subscription(user, required=True, fallback=True)
    if guest and pro:
        result = await subscriptions_collection.update_one(
            {"_id": "anonymous:" + token_hash(store_id), "device": user["_device"], "owner": {"$exists": False}},
            {"$set": {"paid": True}})
        if not result.matched_count:
            raise HTTPException(409, "Store identity changed. Please refresh.")
    now = utcnow()
    fields = {
        "pro": pro, "subscription_type": plan, "pro_expires_at": expires,
        "subscription_verified_at": now, "revenuecat_app_user_id": store_id,
        "subscription_product_identifier": product,
        "subscription_product_plan_identifier": purchase.get("product_plan_identifier"),
        "updated_at": now,
    }
    record = {
        "user_id": user["id"], **fields, "product_identifier": product,
        "entitlement_identifier": "dishfinder_pro",
        "active_product_identifiers": [product] if pro else [],
        "product_plan_identifier": purchase.get("product_plan_identifier"),
        "will_renew": bool(pro and not purchase.get("unsubscribe_detected_at")),
        "store": purchase.get("store"), "ownership_type": purchase.get("ownership_type"),
        "period_type": purchase.get("period_type"),
        "subscription_status": ("cancelled" if purchase.get("unsubscribe_detected_at") else "active") if pro else "expired" if entitlement else "free",
        "last_synced_at": now,
    }
    try:
        await subscriptions_collection.update_one({"user_id": user["id"]}, {"$set": record, "$setOnInsert": {"created_at": now}}, upsert=True)
    except DuplicateKeyError:
        # Concurrent first verifications can race on the unique user_id index.
        await subscriptions_collection.update_one({"user_id": user["id"]}, {"$set": record})
    if not guest:
        await users_collection.update_one({"id": user["id"]}, {"$set": fields})
    return {**user, **fields}


@api_router.post("/subscriptions/sync")
async def sync_subscription(data: SubscriptionSync, user: dict = Depends(discovery_user)):
    """Legacy SDK payload remains accepted; only RevenueCat's server response grants access."""
    if has_lifetime_access(user):
        return access_status(user)
    user = await verify_subscription(user, required=True)
    # Preserve SDK display metadata only. None of these fields grants access.
    existing = await subscriptions_collection.find_one({"user_id": user["id"]})
    pending_plan, pending_product, pending_at = pending_subscription_change(
        data, is_pro(user), user["subscription_type"], as_utc_naive(data.pending_activation_at), existing,
    )
    metadata = {
        "price_amount": data.price_amount, "price_currency": data.price_currency.upper() if data.price_currency else None,
        "price_display": data.price_display, "pending_plan": pending_plan,
        "pending_product_identifier": pending_product, "pending_activation_at": pending_at,
    }
    await subscriptions_collection.update_one({"user_id": user["id"]}, {"$set": metadata})
    # Older SDK sync versions mirrored display prices onto users; retire those
    # fields so the subscription record is the single source of display prices.
    if not user.get("is_anonymous"):
        await users_collection.update_one({"id": user["id"]}, {"$unset": {
            "subscription_price_amount": "", "subscription_price_currency": "", "subscription_price_display": "",
        }})
    for field in ("subscription_price_amount", "subscription_price_currency", "subscription_price_display"):
        user.pop(field, None)
    return await subscription_status(user)


@api_router.get("/health")
async def health_check():
    return {"status": "healthy", "timestamp": utcnow().isoformat()}


@app.get("/terms-of-service", response_class=HTMLResponse, include_in_schema=False)
@app.get("/terms-of-use", response_class=HTMLResponse, include_in_schema=False)
@api_router.get("/terms-of-service", response_class=HTMLResponse, include_in_schema=False)
@api_router.get(
    "/terms-of-use",
    response_class=HTMLResponse,
    summary="View the DishFinder Terms of Use (EULA)",
)
async def terms_of_service():
    return HTMLResponse(content=TERMS_OF_USE_HTML)


@app.get("/privacy-policy", response_class=HTMLResponse, include_in_schema=False)
@api_router.get(
    "/privacy-policy",
    response_class=HTMLResponse,
    summary="View the DishFinder Privacy Policy",
)
async def privacy_policy():
    return HTMLResponse(content=PRIVACY_POLICY_HTML)


@app.get("/")
async def root():
    db_status = "connected"
    try:
        await db.command("ping")
    except Exception as e:
        db_status = f"disconnected: {str(e)}"
    return {
        "status": "success",
        "message": "Backend is running successfully",
        "database": db_status,
        "database_name": db.name
    }


app.include_router(auth_router)
app.include_router(api_router)


def _connect_database():
    """Bind every Motor handle to the loop that will serve requests."""
    global client, db, fs
    global users_collection, favourites_collection, search_history_collection
    global subscriptions_collection, sessions_collection, devices_collection, device_quotas_collection

    client = AsyncIOMotorClient(mongo_url, io_loop=asyncio.get_running_loop())
    db = client[database_name]
    fs = AsyncIOMotorGridFSBucket(db)
    users_collection = db.get_collection("users")
    favourites_collection = db.get_collection("favourites")
    search_history_collection = db.get_collection("search_history")
    subscriptions_collection = db.get_collection("subscriptions")
    sessions_collection = db.get_collection("sessions")
    devices_collection = db.get_collection("devices")
    device_quotas_collection = db.get_collection("device_quotas")


async def _create_database_indexes():
    await devices_collection.create_index("guest_user_id", unique=True, sparse=True)
    await device_quotas_collection.create_index("expires_at", expireAfterSeconds=0)
    await users_collection.create_index("id", unique=True)
    await sessions_collection.create_index("id", unique=True)
    await users_collection.create_index("email", unique=True, partialFilterExpression={"is_anonymous": False})
    await users_collection.create_index(
        "email_verification_token",
        unique=True,
        partialFilterExpression={"email_verification_token": {"$type": "string"}},
    )
    await favourites_collection.create_index([("user_id", 1), ("place_id", 1)], unique=True)
    await search_history_collection.create_index([("user_id", 1), ("timestamp", -1)])
    await sessions_collection.create_index("expires_at", expireAfterSeconds=0)
    await subscriptions_collection.create_index("user_id", unique=True, partialFilterExpression={"user_id": {"$exists": True}})
    # No TTL on users: cascading cleanup must finish before removing the account.
    await users_collection.create_index([("deletion_status", 1), ("delete_after", 1)])


@app.on_event("startup")
async def initialise_database():
    global client
    if len(JWT_SECRET) < 32:
        raise RuntimeError("JWT_SECRET must be set to a random value of at least 32 characters")
    try:
        _connect_database()
        await _create_database_indexes()
        app.state.account_deletion_task = asyncio.create_task(account_deletion_worker())
    except BaseException:
        # ASGI does not run shutdown handlers after a failed startup.
        if client is not None:
            client.close()
            client = None
        raise


@app.on_event("shutdown")
async def shutdown_db_client():
    global client
    task = getattr(app.state, "account_deletion_task", None)
    if task:
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task
    if client is not None:
        client.close()
        client = None
