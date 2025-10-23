import secrets
from jose import jwt, JWTError
from datetime import datetime, timedelta, timezone
from passlib.context import CryptContext
from pydantic import EmailStr
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload
import logging
from fastapi import (
    APIRouter,
    HTTPException,
    status,
    Response,
    Request,
    Depends,
)
from fastapi.security.utils import get_authorization_scheme_param
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import delete, select, or_
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import selectinload
from app.schemas import (
    SUserRegister,
    SUserAuth,
    SUserUpdate,
    SUserResponse,
)
from app.config import Settings
from app.models import User, RefreshToken
from app.database import get_async_db_session
from app.services.user_service import UserService, UserError

app_config = Settings()

logger = logging.getLogger(__name__)

if app_config.DEBUG:
    logger.setLevel(logging.INFO)
else:
    logger.setLevel(logging.ERROR)


handler = logging.StreamHandler()
formatter = logging.Formatter("%(levelname)s:     %(message)s")
handler.setFormatter(formatter)
logger.addHandler(handler)


def get_token(request: Request):
    auth = request.headers.get("Authorization")
    scheme, param = get_authorization_scheme_param(auth)

    token = None
    if scheme.lower() == "bearer" and param:
        token = param
    else:
        token = request.cookies.get("users_access_token")

    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token not found"
        )
    return token


async def get_current_user(
    token: str = Depends(get_token),
    db=Depends(get_async_db_session)
):
    try:
        auth_data = app_config.get_auth_data()
        payload = jwt.decode(
            token, auth_data["secret_key"], algorithms=[auth_data["algorithm"]]
        )
    except JWTError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token invalid"
        )

    expire = payload.get("exp")
    expire_time = datetime.fromtimestamp(int(expire), tz=timezone.utc)
    if (not expire) or (expire_time < datetime.now(timezone.utc)):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired"
        )

    user_id = payload.get("sub")
    if not user_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User ID not found",
        )

    q = select(User).where(User.id == int(user_id))
    result = await db.execute(q)
    user = result.scalar_one_or_none()
    if not user or user.is_active is False:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="User ID not found",
        )

    return user

def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(
        minutes=app_config.access_token_expire_minutes
    )
    to_encode.update({"exp": expire})
    auth_data = app_config.get_auth_data()
    encode_jwt = jwt.encode(
        to_encode, auth_data["secret_key"], algorithm=auth_data["algorithm"]
    )
    return encode_jwt


def create_refresh_token():
    return secrets.token_urlsafe(64)


async def save_refresh_token(user_id: int, token: str, db: AsyncSession):
    expires_at = datetime.now(timezone.utc) + timedelta(
        days=app_config.refresh_token_expire_days
    )
    db_token = RefreshToken(user_id=user_id, token=token, expires_at=expires_at)
    db.add(db_token)
    await db.commit()
    await db.refresh(db_token)

    return db_token


async def get_user_by_refresh_token(token: str, db: AsyncSession):
    result = await db.execute(
        select(RefreshToken)
        .where(
            RefreshToken.token == token,
            RefreshToken.expires_at > datetime.now(timezone.utc),
        )
        .options(selectinload(RefreshToken.user))
    )
    token_record = result.scalar_one_or_none()
    return token_record.user if token_record else None




# -------------- ENDPOINTS --------------


router = APIRouter(prefix="", tags=["Auth"])


@router.post("/register/", response_model=SUserResponse)
async def register_user(
    user_data: SUserRegister,
    db: AsyncSession = Depends(get_async_db_session),
) -> dict:
    user, error = await UserService.create_user(user_data, db)
    
    if error == UserError.USER_EXISTS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User already exists",
        )
    
    return user


@router.post("/login/")
async def login_user(
    request: Request,
    response: Response,
    user_data: SUserAuth,
    db: AsyncSession = Depends(get_async_db_session),
):
    try:
        user, error = await UserService.authenticate_user(
            username=user_data.username, password=user_data.password, db=db
        )
        if error == UserError.INVALID_CREDENTIALS:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid username or password",
            )

        old_refresh_token = request.cookies.get("users_refresh_token")

        if not old_refresh_token:
            try:
                body = await request.json()
                old_refresh_token = body.get("refresh_token")
            except Exception as e:
                logger.error(
                    f"JSON parse error in login_user: {type(e).__name__}: {e}"
                )
                old_refresh_token = None
        if old_refresh_token:
            await db.execute(
                delete(RefreshToken).where(
                    RefreshToken.token == old_refresh_token
                )
            )
            await db.commit()

        access_token = create_access_token({"sub": str(user.id)})
        refresh_token = create_refresh_token()

        await save_refresh_token(user.id, refresh_token, db)
        logger.info(f"User logged in successfully: {user.email}")

        response.set_cookie(
            key="users_access_token",
            value=access_token,
            httponly=True,
            max_age=app_config.access_token_expire_minutes * 60,
            # secure=True  --- для https в проде
        )

        response.set_cookie(
            key="users_refresh_token",
            value=refresh_token,
            httponly=True,
            max_age=app_config.refresh_token_expire_days * 24 * 60 * 60,
            # secure=True  --- для https в проде
        )

        return {"access_token": access_token, "refresh_token": refresh_token}

    except SQLAlchemyError as e:
        await db.rollback()
        logger.error(f"Database error in login_user: {type(e).__name__}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="A database error occurred.",
        )

    except HTTPException as e:
        await db.rollback()
        raise e

    except Exception as e:
        await db.rollback()
        logger.error(f"Unexpected error in login_user: {type(e).__name__}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal server error occurred.",
        )


@router.post("/refresh/")
async def refresh_token(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_async_db_session),
):
    try:
        refresh_token = request.cookies.get("users_refresh_token")

        if not refresh_token:
            try:
                body = await request.json()
                refresh_token = body.get("refresh_token")
            except Exception as e:
                logger.error(
                    f"JSON parse error in refresh_token: {type(e).__name__}: {e}"
                )
                refresh_token = None

        if not refresh_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Refresh token not found",
            )

        user = await get_user_by_refresh_token(refresh_token, db)
        if not user:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid refresh token",
            )

        new_access_token = create_access_token({"sub": str(user.id)})
        new_refresh_token = create_refresh_token()

        await save_refresh_token(user.id, new_refresh_token, db)

        await db.execute(
            delete(RefreshToken).where(RefreshToken.token == refresh_token)
        )
        await db.commit()
        logger.info(f"Token refreshed successfully for user: {user.id}")

        response.set_cookie(
            key="users_access_token",
            value=new_access_token,
            httponly=True,
            max_age=app_config.access_token_expire_minutes * 60,
            # secure=True для прода
        )

        response.set_cookie(
            key="users_refresh_token",
            value=new_refresh_token,
            httponly=True,
            max_age=app_config.refresh_token_expire_days * 24 * 60 * 60,
            # secure=True для прода
        )

        return {
            "access_token": new_access_token,
            "refresh_token": new_refresh_token,
        }

    except SQLAlchemyError as e:
        await db.rollback()
        logger.error(
            f"Database error in refresh_token: {type(e).__name__}: {e}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="A database error occurred.",
        )

    except HTTPException as e:
        await db.rollback()
        raise e

    except Exception as e:
        await db.rollback()
        logger.error(
            f"Unexpected error in refresh_token: {type(e).__name__}: {e}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal server error occurred.",
        )


@router.get("/me/", response_model=SUserResponse)
async def get_me(user_data: User = Depends(get_current_user)):
    return user_data


@router.post("/logout/")
async def logout_user(
    request: Request,
    response: Response,
    db: AsyncSession = Depends(get_async_db_session),
    user: User = Depends(get_current_user),
):
    try:
        refresh_token = request.cookies.get("users_refresh_token")
        if refresh_token:
            await db.execute(
                delete(RefreshToken).where(RefreshToken.token == refresh_token)
            )
            await db.commit()
        logger.info(f"User logged out successfully for user: {user.id}")

        response.delete_cookie("users_access_token")
        response.delete_cookie("users_refresh_token")

        return {"message": "Logged out successfully"}

    except SQLAlchemyError as e:
        await db.rollback()
        logger.error(f"Database error in logout_user: {type(e).__name__}: {e}")
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="A database error occurred.",
        )

    except HTTPException as e:
        await db.rollback()
        raise e

    except Exception as e:
        await db.rollback()
        logger.error(
            f"Unexpected error in logout_user: {type(e).__name__}: {e}"
        )
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="An internal server error occurred.",
        )


@router.patch("/{user_id}", response_model=SUserResponse)
async def update_user(
    user_id: int,
    user_update: SUserUpdate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_async_db_session),
):
    user, error = await UserService.update_user(user_id, user_update, current_user, db)
    
    if error == UserError.USER_NOT_FOUND:
        raise HTTPException(status_code=404, detail="User not found")
    elif error == UserError.PERMISSION_DENIED:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only update your own profile"
        )
    elif error == UserError.USERNAME_TAKEN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="User with this username already exists",
        )
    elif error == UserError.EMAIL_TAKEN:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail="User with this email already exists",
        )
    
    return user

