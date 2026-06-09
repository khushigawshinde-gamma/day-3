from fastapi import FastAPI, HTTPException, Header
from pydantic import BaseModel, EmailStr
from pwdlib import PasswordHash
from datetime import datetime, timedelta, timezone
import jwt

app = FastAPI()

# ==================================================
# JWT CONFIG
# ==================================================

SECRET_KEY = "my_super_secret_key_12345678901234567890"
ALGORITHM = "HS256"
TOKEN_EXPIRE_MINUTES = 30

# ==================================================
# PASSWORD HASHER
# ==================================================

password_hash = PasswordHash.recommended()

# ==================================================
# LOCAL DATABASE
# ==================================================

users_db = {}

# ==================================================
# PYDANTIC MODELS
# ==================================================

class RegisterRequest(BaseModel):
    email: EmailStr
    password: str


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class TokenRequest(BaseModel):
    token: str


# ==================================================
# PASSWORD FUNCTIONS
# ==================================================

def hash_password(password: str):
    return password_hash.hash(password)


def verify_password(password: str, hashed_password: str):
    return password_hash.verify(password, hashed_password)


# ==================================================
# JWT FUNCTIONS
# ==================================================

def create_token(email: str):

    payload = {
        "email": email,
        "exp": datetime.now(timezone.utc)
        + timedelta(minutes=TOKEN_EXPIRE_MINUTES)
    }

    token = jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM
    )

    return token


def verify_token(token: str):

    try:

        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM]
        )

        return payload

    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=401,
            detail="Token expired"
        )

    except jwt.InvalidTokenError:
        raise HTTPException(
            status_code=401,
            detail="Invalid token"
        )


# ==================================================
# REGISTER
# ==================================================

@app.post("/register")
def register(user: RegisterRequest):

    if user.email in users_db:
        raise HTTPException(
            status_code=400,
            detail="Email already exists"
        )

    users_db[user.email] = {
        "email": user.email,
        "hashed_password": hash_password(
            user.password
        )
    }

    return {
        "message": "User registered successfully"
    }


# ==================================================
# LOGIN
# ==================================================

@app.post("/login")
def login(user: LoginRequest):

    db_user = users_db.get(user.email)

    if not db_user:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    if not verify_password(
        user.password,
        db_user["hashed_password"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    token = create_token(user.email)

    return {
        "access_token": token
    }


# ==================================================
# VERIFY TOKEN
# ==================================================

@app.post("/verify-token")
def verify_user(token_data: TokenRequest):

    payload = verify_token(
        token_data.token
    )

    email = payload["email"]

    user = users_db.get(email)

    if not user:
        raise HTTPException(
            status_code=404,
            detail="User not found"
        )

    return {
        "authenticated": True,
        "email": email
    }