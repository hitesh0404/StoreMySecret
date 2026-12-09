from pydantic import BaseModel, Field


NAME_PATTERN = r"^[a-zA-Z0-9_-]+$"


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=128)


class RegisterRequest(Credentials):
    password: str = Field(min_length=8, max_length=128)


class CreateData(Credentials):
    name: str = Field(
        min_length=1,
        max_length=100,
        pattern=NAME_PATTERN
    )
    data: str


class UpdateData(Credentials):
    data: str