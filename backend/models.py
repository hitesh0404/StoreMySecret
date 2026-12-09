import re
from pydantic import BaseModel, Field, field_validator

NAME_PATTERN = r'^[a-zA-Z0-9_-]+$'
TOKEN_PATTERN = re.compile(r'[A-Za-z0-9._~+/=\-]+', re.ASCII)
MAX_SECRETS = 2
MAX_SECRET_LENGTH = 200

# Exam tokens are single-line strings, not arbitrary text or source code.
def valid_token(value):
    return isinstance(value, str) and 1 <= len(value) <= MAX_SECRET_LENGTH and TOKEN_PATTERN.fullmatch(value) is not None

class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=50)
    password: str = Field(min_length=1, max_length=128)

class RegisterRequest(Credentials):
    password: str = Field(min_length=8, max_length=128)

class TokenPayload(Credentials):
    data: str

    @field_validator('data')
    @classmethod
    def token_only(cls, value):
        if not valid_token(value):
            raise ValueError('Enter a single token of 1–200 characters. Spaces, line breaks and code syntax are not allowed.')
        return value

class CreateData(TokenPayload):
    name: str = Field(min_length=1, max_length=100, pattern=NAME_PATTERN)

    @field_validator('name')
    @classmethod
    def not_reserved(cls, value):
        if value == 'list':
            raise ValueError('The name list is reserved.')
        return value

class UpdateData(TokenPayload):
    pass
