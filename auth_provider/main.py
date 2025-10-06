from fastapi import FastAPI, HTTPException, Depends, status, Form, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.cors import CORSMiddleware
from typing import Optional
from datetime import datetime, timedelta
import sys
import os

# Добавляем корневую директорию в путь
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from auth_utils import (
    authenticate_user, get_password_hash, create_tokens_for_user,
    refresh_access_token, verify_token, generate_authorization_code,
    cleanup_expired_tokens, cleanup_expired_authorization_codes
)
from database.db_manager import db

app = FastAPI(
    title="OAuth 2.0 Provider",
)

# Добавляем CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:8001", "http://localhost:8000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Настройка шаблонов
templates = Jinja2Templates(directory="auth_provider/templates")

# Настройка статических файлов
app.mount("/static", StaticFiles(directory="auth_provider/static"), name="static")

# Схема безопасности
security = HTTPBearer()

# Временное хранилище для кодов авторизации
authorization_codes = {}

# OAuth клиенты (в реальном проекте должны храниться в БД)
OAUTH_CLIENTS = {
    "test_client": {
        "client_secret": "test_secret",
        "redirect_uris": ["http://localhost:8001/callback"],
        "name": "Test Client Application"
    }
}

# === ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ===

def validate_client(client_id: str, client_secret: str = None, redirect_uri: str = None):
    """Проверяет валидность OAuth клиента"""
    if client_id not in OAUTH_CLIENTS:
        raise HTTPException(status_code=400, detail="Неверный client_id")
    
    client = OAUTH_CLIENTS[client_id]
    
    if client_secret and client["client_secret"] != client_secret:
        raise HTTPException(status_code=401, detail="Неверные данные клиента")
    
    if redirect_uri and redirect_uri not in client["redirect_uris"]:
        raise HTTPException(status_code=400, detail="Неверный redirect_uri")
    
    return client

def create_error_response(error: str, description: str = None):
    """Создает стандартный ответ с ошибкой"""
    response = {"error": error}
    if description:
        response["error_description"] = description
    return response

def validate_authorization_code(code: str, client_id: str, redirect_uri: str):
    """Проверяет код авторизации"""
    if not code or code not in authorization_codes:
        raise HTTPException(status_code=400, detail="Неверный код авторизации")
    
    code_data = authorization_codes[code]
    
    # Проверяем срок действия
    expires_at = datetime.fromisoformat(code_data["expires_at"].replace("Z", ""))
    if expires_at <= datetime.utcnow():
        del authorization_codes[code]
        raise HTTPException(status_code=400, detail="Код авторизации истек")
    
    # Проверяем соответствие параметров
    if (code_data["client_id"] != client_id or code_data["redirect_uri"] != redirect_uri):
        raise HTTPException(status_code=400, detail="Неверные параметры запроса")
    
    return code_data

def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)):
    """Получает текущего пользователя из токена"""
    # Проверяем токен
    token_data = verify_token(credentials.credentials)
    if not token_data:
        raise HTTPException(status_code=401, detail="Неверный токен")
    
    # Ищем пользователя в базе данных
    user_data = db.get_user_by_username(token_data['username'])
    if not user_data:
        raise HTTPException(status_code=401, detail="Пользователь не найден")
    
    return user_data

@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    """Главная страница провайдера"""
    return templates.TemplateResponse("index.html", {"request": request})

@app.post("/register")
async def register(user: dict):
    """Регистрация нового пользователя"""
    # Проверяем, не занято ли имя пользователя
    if db.get_user_by_username(user['username']):
        raise HTTPException(status_code=400, detail="Имя пользователя уже занято")
    
    # Создаем данные нового пользователя
    user_data = {
        "username": user['username'],
        "email": user['email'],
        "full_name": user['full_name'],
        "hashed_password": get_password_hash(user['password']),
        "is_active": True
    }
    
    return db.create_user(user_data)

@app.post("/login")
async def login(user_credentials: dict):
    """Вход пользователя"""
    # Проверяем логин и пароль
    user = authenticate_user(user_credentials['username'], user_credentials['password'])
    if not user:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    # Создаем токены для пользователя
    return create_tokens_for_user(user)

@app.post("/refresh")
async def refresh_token(refresh_request: dict):
    """Обновление токена доступа"""
    # Обновляем токен
    tokens = refresh_access_token(refresh_request['refresh_token'])
    if not tokens:
        raise HTTPException(status_code=401, detail="Неверный refresh токен")
    
    return tokens

@app.get("/me")
async def get_current_user_info(current_user: dict = Depends(get_current_user)):
    """Получение информации о текущем пользователе"""
    return current_user

# OAuth 2.0 эндпоинты

@app.get("/oauth/authorize", response_class=HTMLResponse)
async def oauth_authorize(
    request: Request,
    client_id: str,
    redirect_uri: str,
    response_type: str = "code",
    scope: str = "read",
    state: Optional[str] = None
):
    """Страница авторизации OAuth"""
    # Проверяем клиента и redirect_uri
    client = validate_client(client_id, redirect_uri=redirect_uri)
    
    # Показываем страницу авторизации
    return templates.TemplateResponse("authorize.html", {
        "request": request,
        "client_id": client_id,
        "client_name": client["name"],
        "redirect_uri": redirect_uri,
        "scope": scope,
        "state": state
    })

@app.post("/oauth/authorize")
async def oauth_authorize_post(
    client_id: str = Form(...),
    redirect_uri: str = Form(...),
    scope: str = Form(...),
    state: Optional[str] = Form(None),
    username: str = Form(...),
    password: str = Form(...),
    action: str = Form(None)
):
    """Обработка формы авторизации OAuth"""
    if action == "deny":
        error_params = "error=access_denied"
        if state:
            error_params += f"&state={state}"
        return RedirectResponse(url=f"{redirect_uri}?{error_params}")
    
    # Проверяем клиента
    validate_client(client_id, redirect_uri=redirect_uri)
    
    # Аутентификация пользователя
    user = authenticate_user(username, password)
    if not user:
        raise HTTPException(status_code=401, detail="Неверный логин или пароль")
    
    # Генерируем код авторизации
    from datetime import datetime, timedelta
    auth_code = generate_authorization_code()
    authorization_codes[auth_code] = {
        "client_id": client_id,
        "redirect_uri": redirect_uri,
        "scope": scope,
        "user_id": user['id'],
        "expires_at": (datetime.utcnow() + timedelta(minutes=10)).isoformat() + "Z"
    }
    
    # Перенаправляем с кодом
    params = f"code={auth_code}"
    if state:
        params += f"&state={state}"
    
    return RedirectResponse(url=f"{redirect_uri}?{params}", status_code=302)

@app.post("/oauth/token")
async def oauth_token(token_request: dict):
    """Обмен кода авторизации на токены"""
    # Проверяем клиента
    client = validate_client(token_request['client_id'], client_secret=token_request['client_secret'])
    
    grant_type = token_request['grant_type']
    
    if grant_type == "authorization_code":
        # Обмениваем код на токены
        code = token_request['code']
        
        # Проверяем код авторизации
        auth_code_data = validate_authorization_code(code, token_request['client_id'], token_request['redirect_uri'])
        
        # Получаем пользователя и создаем токены
        user = db.get_user_by_id(auth_code_data["user_id"])
        if not user:
            raise HTTPException(status_code=400, detail="Пользователь не найден")
        
        # Удаляем использованный код и возвращаем токены
        del authorization_codes[code]
        tokens = create_tokens_for_user(user)
        
        return {
            "access_token": tokens["access_token"],
            "token_type": "Bearer",
            "expires_in": tokens["expires_in"],
            "refresh_token": tokens["refresh_token"],
            "scope": "read"
        }
    
    elif grant_type == "refresh_token":
        # Обновляем токен
        tokens = refresh_access_token(token_request['refresh_token'])
        if not tokens:
            raise HTTPException(status_code=401, detail="Неверный refresh токен")
        
        return {
            "access_token": tokens["access_token"],
            "token_type": "Bearer",
            "expires_in": tokens["expires_in"],
            "refresh_token": tokens["refresh_token"],
            "scope": "read"
        }
    
    else:
        raise HTTPException(status_code=400, detail="Неподдерживаемый тип авторизации")

@app.get("/oauth/userinfo")
async def oauth_userinfo(current_user: dict = Depends(get_current_user)):
    """Получение информации о текущем пользователе"""
    return {
        "sub": str(current_user["id"]),
        "username": current_user["username"],
        "email": current_user["email"],
        "full_name": current_user["full_name"],
        "is_active": current_user["is_active"]
    }

@app.on_event("startup")
async def startup_event():
    """Событие запуска приложения"""
    cleanup_expired_tokens()
    cleanup_expired_authorization_codes(authorization_codes)
    print("OAuth Authorization Provider запущен")
    print("Доступен по адресу: http://localhost:8000")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)