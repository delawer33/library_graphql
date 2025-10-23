import strawberry

from fastapi import Request
from typing import Optional
from strawberry.fastapi import GraphQLRouter
from app.auth import get_token, get_current_user
from app.database import async_session_maker
from app.graphql.resolvers import UserQuery, UserMutation


async def get_context(request: Request):
    current_user = None
    
    try:
        token = get_token(request)
        if token:
            try:
                async with async_session_maker() as session:
                    current_user = await get_current_user(token, session)
            except Exception:
                current_user = None
    except Exception:
        current_user = None
    
    return {"request": request, "current_user": current_user}


@strawberry.type
class Query(UserQuery):
    @strawberry.field
    def hello(self) -> str:
        return "Hello, GraphQL with FastAPI!"


@strawberry.type
class Mutation(UserMutation):
    pass


schema = strawberry.Schema(query=Query, mutation=Mutation)
router = GraphQLRouter(schema, context_getter=get_context)
