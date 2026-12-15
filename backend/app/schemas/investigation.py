from pydantic import BaseModel, ConfigDict, Field


class InvestigationCreateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str = Field(min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    objective: str | None = Field(default=None, max_length=5000)


class InvestigationUpdateIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=3, max_length=255)
    description: str | None = Field(default=None, max_length=5000)
    objective: str | None = Field(default=None, max_length=5000)
    status: str | None = Field(default=None, pattern="^(active|suspended|closed)$")


class InvestigationOut(BaseModel):
    id: str
    title: str
    description: str | None
    objective: str | None
    status: str


class ToolOut(BaseModel):
    id: str
    name: str
    category: str
    provider: str
    status: str
    enabled: bool


class PageOfInvestigationsOut(BaseModel):
    items: list[InvestigationOut]
    next_cursor: str | None = None


class JobOut(BaseModel):
    id: str
    status: str
    attempts: int
    max_retries: int
    error: str | None
    error_class: str | None
    job_key: str | None
    created_at: str | None
    finished_at: str | None


class PageOfJobsOut(BaseModel):
    items: list[JobOut]
    next_cursor: str | None = None


class JobStatsOut(BaseModel):
    queued: int
    running: int
    done: int
    error: int
    dead: int
    stuck: int
    cancelled: int
