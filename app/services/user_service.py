from typing import Optional, Tuple
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, or_
from sqlalchemy.exc import SQLAlchemyError
import logging
from passlib.context import CryptContext

from app.models import User
from app.schemas import SUserRegister, SUserUpdate

logger = logging.getLogger(__name__)

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

class ServiceError(Exception):
    pass

class DatabaseError(ServiceError):
    pass


class UserError:
    USER_EXISTS = "user_exists"
    USER_NOT_FOUND = "user_not_found"
    PERMISSION_DENIED = "permission_denied"
    USERNAME_TAKEN = "username_taken"
    EMAIL_TAKEN = "email_taken"
    INVALID_CREDENTIALS = "invalid_credentials"


def get_password_hash(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(plain_pwd: str, hashed_pwd: str) -> bool:
    return pwd_context.verify(plain_pwd, hashed_pwd)


class UserService:
    @staticmethod
    async def create_user(user_data: SUserRegister, db: AsyncSession) -> Tuple[Optional[User], Optional[str]]:
        try:
            if await UserService._user_exists(user_data.email, user_data.username, db):
                return None, UserError.USER_EXISTS
            
            user_dict = user_data.model_dump()
            user_dict["hashed_password"] = get_password_hash(user_data.password)
            user_dict.pop("password")
            
            user = User(**user_dict)
            db.add(user)
            
            try:
                await db.commit()
                await db.refresh(user)
                logger.info(f"User created successfully: {user.username}")
                return user, None
            except SQLAlchemyError as e:
                await db.rollback()
                logger.error(f"Database error during user creation: {type(e).__name__}: {e}")
                raise DatabaseError("A database error occurred during user creation.")
                
        except SQLAlchemyError as e:
            logger.error(f"Database error in create_user: {type(e).__name__}: {e}")
            raise DatabaseError("A database error occurred.")
        except Exception as e:
            logger.error(f"Unexpected error in create_user: {type(e).__name__}: {e}")
            raise ServiceError("An internal server error occurred.")

    @staticmethod
    async def update_user(
        user_id: int, 
        user_update: SUserUpdate, 
        current_user: User, 
        db: AsyncSession
    ) -> Tuple[Optional[User], Optional[str]]:
        try:
            user = await UserService.get_user_by_id(user_id, db)
            if not user:
                return None, UserError.USER_NOT_FOUND

            if current_user.id != user_id:
                return None, UserError.PERMISSION_DENIED

            update_data = user_update.model_dump(exclude_unset=True)

            if update_data.get("username") is not None:
                if await UserService._username_taken(update_data["username"], user_id, db):
                    return None, UserError.USERNAME_TAKEN

            if update_data.get("email") is not None:
                if await UserService._email_taken(update_data["email"], user_id, db):
                    return None, UserError.EMAIL_TAKEN

            for field, value in update_data.items():
                if value is None:
                    continue
                if field == "password" and value is not None:
                    setattr(user, "hashed_password", get_password_hash(value))
                else:
                    setattr(user, field, value)

            db.add(user)
            await db.commit()
            await db.refresh(user)
            logger.info(f"User {user_id} updated successfully.")
            return user, None

        except SQLAlchemyError as e:
            await db.rollback()
            logger.error(f"Database error in update_user: {type(e).__name__}: {e}")
            raise DatabaseError("A database error occurred.")
        except Exception as e:
            await db.rollback()
            logger.error(f"Unexpected error in update_user: {type(e).__name__}: {e}")
            raise ServiceError("An internal server error occurred.")

    @staticmethod
    async def get_user_by_id(user_id: int, db: AsyncSession) -> Optional[User]:
        result = await db.execute(select(User).where(User.id == user_id))
        return result.scalar_one_or_none()

    @staticmethod
    async def get_user_by_username(username: str, db: AsyncSession) -> Optional[User]:
        result = await db.execute(select(User).where(User.username == username))
        return result.scalar_one_or_none()

    @staticmethod
    async def authenticate_user(username: str, password: str, db: AsyncSession) -> Tuple[Optional[User], Optional[str]]:
        user = await UserService.get_user_by_username(username, db)
        if (
            not user
            or not user.is_active
            or verify_password(password, user.hashed_password) is False
        ):
            return None, UserError.INVALID_CREDENTIALS
        return user, None

    @staticmethod
    async def _user_exists(email: str, username: str, db: AsyncSession) -> bool:
        q = select(User).where(
            or_(
                User.email == email,
                User.username == username,
            )
        )
        result = await db.execute(q)
        return result.scalar_one_or_none() is not None

    @staticmethod
    async def _username_taken(username: str, exclude_user_id: int, db: AsyncSession) -> bool:
        result = await db.execute(
            select(User).where(
                User.username == username,
                User.id != exclude_user_id
            )
        )
        return result.scalar_one_or_none() is not None

    @staticmethod
    async def _email_taken(email: str, exclude_user_id: int, db: AsyncSession) -> bool:
        result = await db.execute(
            select(User).where(
                User.email == email,
                User.id != exclude_user_id
            )
        )
        return result.scalar_one_or_none() is not None
