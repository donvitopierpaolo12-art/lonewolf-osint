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
