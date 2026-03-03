from fastapi import FastAPI, HTTPException, Depends
from fastapi.security import OAuth2PasswordRequestForm, OAuth2PasswordBearer
from jose import jwt, JWTError
from passlib.context import CryptContext
from pydantic import BaseModel
from typing import Annotated, Dict
from datetime import datetime, timedelta

app = FastAPI()

db = {}

#configuration
SECRET_KEY = "mykey"
ALGORITHM = "HS256"
token_access_time = 30

#password hashing
password_hasshed_code = CryptContext(schemes=["bcrypt"], deprecated = "auto")

def hash_password(password: str):
    return password_hasshed_code.hash(password)

def verify_password(plain_password : str, hash_password : str):
    return password_hasshed_code.verify(plain_password, hash_password)

#create jwt token
def create_token(data : dict):

    to_encode = data.copy()

    exp = datetime.utcnow() + timedelta(minutes=token_access_time)
    to_encode.update({"exp" : exp})

    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

    return encoded_jwt

#register route
@app.post("/register")
def register(email: str, password: str):

    if email in db:
        raise HTTPException(status_code=400, detail="user Already exists")

    hashed_password = hash_password(password)

    db[email] = {
        "email" : email,
        "password" : hashed_password
    }
     
    return {"message" : "user rgistered sucessfull"}

#login route
@app.post("/login")
def login(form_data : OAuth2PasswordRequestForm = Depends()):

    user = db.get(form_data.username)

    if not user:
        raise HTTPException(status_code=404, detail="user doesn't exists")

    if not verify_password(form_data.password, user["password"]):
        raise HTTPException(status_code=404, detail="invalid password")

    access_token = create_token({"sub" : user["email"]})

    return {
        "access_token" : access_token,
        "token type" : "bearer"
    }

#token verification
oauth_scheme = OAuth2PasswordBearer(tokenUrl="login")

def get_current_user(token : str = Depends(oauth_scheme)):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=ALGORITHM)
        email = payload.get("sub")

        if email is None:
            raise HTTPException(status_code=401, detail="invalid token")

        return email

    except JWTError:
        raise HTTPException(status_code=401, detail="invalid or token expired")

#protected route
@app.get("/profile")
def profile(current_user : str = Depends(get_current_user)):

    return{
        "message" : f"welcome {current_user}",
        "status" : "authorized"
    }