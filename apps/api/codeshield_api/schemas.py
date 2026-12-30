"""Pydantic request schemas (validation layer for all write endpoints)."""

from __future__ import annotations

import re
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

RoleName = Literal["owner", "admin", "developer"]
InvitableRole = Literal["admin", "developer"]
FindingStatus = Literal["open", "in_review", "resolved", "accepted_risk", "false_positive"]
ReportType = Literal["scan_summary", "project_report", "finding_report"]
ReportFormat = Literal["json", "pdf"]

_GITHUB_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_NAME_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


def _clean_single_line(value: str) -> str:
    return " ".join(value.replace("\u0000", "").split())


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)
    full_name: str = Field(min_length=2, max_length=120)

    @field_validator("full_name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = _clean_single_line(value)
        if len(cleaned) < 2 or _NAME_CTRL_RE.search(value):
            raise ValueError("Full name contains invalid characters.")
        return cleaned


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    password: str = Field(min_length=1, max_length=200)


class PasswordResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr


class PasswordResetConfirm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=300)
    new_password: str = Field(min_length=1, max_length=200)


class OrganizationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = _clean_single_line(value)
        if len(cleaned) < 2 or _NAME_CTRL_RE.search(value):
            raise ValueError("Organization name contains invalid characters.")
        return cleaned


class OrganizationUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=2, max_length=120)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = _clean_single_line(value)
        if len(cleaned) < 2 or _NAME_CTRL_RE.search(value):
            raise ValueError("Organization name contains invalid characters.")
        return cleaned


class MemberRoleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    role: RoleName


class InvitationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: EmailStr
    role: InvitableRole = "developer"


class InvitationAccept(BaseModel):
    model_config = ConfigDict(extra="forbid")
    token: str = Field(min_length=20, max_length=300)


class ProjectCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=2000)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        cleaned = _clean_single_line(value)
        if not cleaned or _NAME_CTRL_RE.search(value):
            raise ValueError("Project name is invalid.")
        return cleaned


class ProjectUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str | None = Field(default=None, min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=2000)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = _clean_single_line(value)
        if not cleaned or _NAME_CTRL_RE.search(value):
            raise ValueError("Project name is invalid.")
        return cleaned


class ScanCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    repository_id: uuid.UUID


class FindingStatusUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    status: FindingStatus


class RemediationDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    note: str = Field(default="", max_length=500)


class PullRequestRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    title: str | None = Field(default=None, max_length=160)
    body: str | None = Field(default=None, max_length=4000)
    branch_name: str | None = Field(default=None, max_length=80)

    @field_validator("branch_name")
    @classmethod
    def _validate_branch(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not re.fullmatch(r"[A-Za-z0-9._/-]{1,80}", value) or ".." in value or value.startswith(("/", "-")):
            raise ValueError("Invalid branch name.")
        return value


class ReportCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: ReportType
    format: ReportFormat = "json"
    project_id: uuid.UUID | None = None
    scan_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None


class AnalystQuery(BaseModel):
    model_config = ConfigDict(extra="forbid")
    question: str = Field(min_length=3, max_length=500)
    project_id: uuid.UUID | None = None
    finding_id: uuid.UUID | None = None


class GitHubInstallationUpsert(BaseModel):
    model_config = ConfigDict(extra="forbid")
    installation_id: str = Field(min_length=1, max_length=120)
    account_login: str = Field(min_length=1, max_length=120)
    access_token: str = Field(min_length=8, max_length=500)
    token_expires_at: datetime | None = None


class GitHubRepoImport(BaseModel):
    model_config = ConfigDict(extra="forbid")
    project_id: uuid.UUID
    name: str = Field(min_length=1, max_length=140)
    full_name: str = Field(min_length=3, max_length=200)

    @field_validator("full_name")
    @classmethod
    def _validate_full_name(cls, value: str) -> str:
        if not _GITHUB_REPO_RE.fullmatch(value) or ".." in value:
            raise ValueError("full_name must look like owner/repository.")
        return value
