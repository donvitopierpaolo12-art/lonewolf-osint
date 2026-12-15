from fastapi import APIRouter

from app.api.v1 import (
    assistant,
    auth,
    collections,
    health,
    investigations,
    jobs,
    tools,
    tracer,
    users,
    workspace,
)

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(jobs.router)
api_router.include_router(collections.router)
api_router.include_router(tracer.router)
api_router.include_router(assistant.router)
api_router.include_router(workspace.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(investigations.router)
api_router.include_router(tools.router)
