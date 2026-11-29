"""
API Key and Tool schemas.
"""

from typing import Optional
from datetime import datetime
from pydantic import BaseModel, Field, ConfigDict


class APIKeyCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=100)
    service: str = Field(..., min_length=1, max_length=50)
    key: str = Field(..., min_length=1)


class APIKeyOut(BaseModel):
    id: int
    name: str
    service: str
    masked_key: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class ToolOut(BaseModel):
    id: int
    name: str
    description: Optional[str] = None
    is_active: bool

    model_config = ConfigDict(from_attributes=True)
