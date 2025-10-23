import strawberry
from typing import Optional
from strawberry.exceptions import GraphQLError

from app.graphql.schema import UserType, UserRegisterInput, UserUpdateInput
from app.services.user_service import UserService, UserError
from app.database import async_session_maker
from app.auth import create_access_token, create_refresh_token, save_refresh_token, get_user_by_refresh_token
from app.models import RefreshToken
from sqlalchemy import delete


@strawberry.type
class AuthResponse:
    access_token: str
    refresh_token: str
    user: UserType


@strawberry.type
class RefreshResponse:
    access_token: str
    refresh_token: str


@strawberry.type
class UserQuery:
    @strawberry.field
    def current_user(self, info) -> Optional[UserType]:
        user = info.context.get("current_user")
        if user is None:
            return None
        return UserType(
            id=user.id,
            username=user.username,
            email=user.email,
            is_active=user.is_active,
        )


@strawberry.type
class UserMutation:
    @strawberry.field
    async def register_user(self, info, user_data: UserRegisterInput) -> UserType:
        user_data_pd = user_data.to_pydantic()
        async with async_session_maker() as db:
            user, error = await UserService.create_user(user_data_pd, db)
            
            if error == UserError.USER_EXISTS:
                raise GraphQLError(
                    message="User already exists",
                    extensions={
                        "code": "USER_EXISTS",
                        "field": "email"
                    }
                )
            
            return UserType(
                id=user.id,
                username=user.username,
                email=user.email,
                is_active=user.is_active,
            )

    @strawberry.field
    async def update_user(self, info, user_data: UserUpdateInput) -> UserType:
        user_data_pd = user_data.to_pydantic()
        current_user = info.context.get("current_user")
        if not current_user:
            raise GraphQLError(
                message="Authentication required",
                extensions={
                    "code": "UNAUTHENTICATED"
                }
            )
        
        async with async_session_maker() as db:
            print(current_user.id)
            user, error = await UserService.update_user(current_user.id, user_data_pd, current_user, db)
            
            if error == UserError.USER_NOT_FOUND:
                raise GraphQLError(
                    message="User not found",
                    extensions={
                        "code": "USER_NOT_FOUND"
                    }
                )
            elif error == UserError.PERMISSION_DENIED:
                raise GraphQLError(
                    message="You can only update your own profile",
                    extensions={
                        "code": "PERMISSION_DENIED"
                    }
                )
            elif error == UserError.USERNAME_TAKEN:
                raise GraphQLError(
                    message="User with this username already exists",
                    extensions={
                        "code": "USERNAME_TAKEN",
                        "field": "username"
                    }
                )
            elif error == UserError.EMAIL_TAKEN:
                raise GraphQLError(
                    message="User with this email already exists",
                    extensions={
                        "code": "EMAIL_TAKEN",
                        "field": "email"
                    }
                )
            
            return UserType(
                id=user.id,
                username=user.username,
                email=user.email,
                is_active=user.is_active,
            )

    @strawberry.field
    async def login(self, info, username: str, password: str) -> AuthResponse:
        async with async_session_maker() as db:
            user, error = await UserService.authenticate_user(username, password, db)
            
            if error == UserError.INVALID_CREDENTIALS:
                raise GraphQLError(
                    message="Invalid username or password",
                    extensions={
                        "code": "INVALID_CREDENTIALS"
                    }
                )
            
            access_token = create_access_token({"sub": str(user.id)})
            refresh_token = create_refresh_token()
            
            await save_refresh_token(user.id, refresh_token, db)
            
            return AuthResponse(
                access_token=access_token,
                refresh_token=refresh_token,
                user=UserType(
                    id=user.id,
                    username=user.username,
                    email=user.email,
                    is_active=user.is_active,
                )
            )

    @strawberry.field
    async def refresh_token(self, info, refresh_token: str) -> RefreshResponse:
        async with async_session_maker() as db:
            user = await get_user_by_refresh_token(refresh_token, db)
            
            if not user:
                raise GraphQLError(
                    message="Invalid refresh token",
                    extensions={
                        "code": "INVALID_REFRESH_TOKEN"
                    }
                )
            
            new_access_token = create_access_token({"sub": str(user.id)})
            new_refresh_token = create_refresh_token()
            
            await save_refresh_token(user.id, new_refresh_token, db)
            await db.execute(
                delete(RefreshToken).where(RefreshToken.token == refresh_token)
            )
            await db.commit()
            
            return RefreshResponse(
                access_token=new_access_token,
                refresh_token=new_refresh_token
            )
