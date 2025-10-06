from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
import secrets
import sys
import os
import time
from urllib.parse import urlencode
from typing import Optional

# Добавляем корневую директорию в путь
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

app = FastAPI(
    title="Target Site - OAuth Client",
    description="Целевой сайт, использующий OAuth авторизацию",
    version="1.0.0"
)

# Настройка шаблонов
templates = Jinja2Templates(directory="target_site/templates")

# Настройка статических файлов
app.mount("/static", StaticFiles(directory="target_site/static"), name="static")

# Конфигурация OAuth клиента
OAUTH_CONFIG = {
    "client_id": "test_client",
    "client_secret": "test_secret",
    "authorization_url": "http://localhost:8000/oauth/authorize",
    "token_url": "http://localhost:8000/oauth/token",
    "userinfo_url": "http://localhost:8000/oauth/userinfo",
    "redirect_uri": "http://localhost:8001/callback",
    "scope": "read write"
}

# Временное хранилище для состояний OAuth и сессий
oauth_states = {}
user_sessions = {}

# === ВСПОМОГАТЕЛЬНЫЕ ФУНКЦИИ ===

def generate_state() -> str:
    """Генерирует случайное состояние для OAuth"""
    return secrets.token_urlsafe(32)

def get_current_user(request: Request) -> Optional[dict]:
    """Получает текущего пользователя из сессии"""
    session_id = request.cookies.get("session_id")
    if session_id and session_id in user_sessions:
        return user_sessions[session_id].get("user")
    return None

def render_error(request: Request, error: str, description: str = None):
    """Создает страницу с ошибкой"""
    return templates.TemplateResponse("error.html", {
        "request": request,
        "error": error,
        "error_description": description or "Неизвестная ошибка"
    })

def calculate_token_remaining_time(user: dict) -> dict:
    """Вычисляет оставшееся время жизни токена"""
    if not user or "tokens" not in user:
        return user
    
    current_time = time.time()
    token_created_at = user.get("token_created_at", current_time)
    original_expires_in = user.get("tokens", {}).get("expires_in", 1800)
    elapsed_time = current_time - token_created_at
    remaining_time = max(0, original_expires_in - int(elapsed_time))
    
    # Создаем копию пользователя с обновленным expires_in
    user_copy = user.copy()
    user_copy["tokens"] = user_copy["tokens"].copy()
    user_copy["tokens"]["expires_in"] = remaining_time
    return user_copy

async def make_oauth_request(request: Request, grant_type: str, code: str = None, refresh_token: str = None) -> Optional[dict]:
    """Выполняет OAuth запрос с обработкой ошибок"""
    # Формируем данные запроса в зависимости от типа
    if grant_type == "authorization_code":
        token_data = {
            "grant_type": "authorization_code",
            "code": code,
            "redirect_uri": OAUTH_CONFIG["redirect_uri"],
            "client_id": OAUTH_CONFIG["client_id"],
            "client_secret": OAUTH_CONFIG["client_secret"]
        }
    elif grant_type == "refresh_token":
        token_data = {
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
            "client_id": OAUTH_CONFIG["client_id"],
            "client_secret": OAUTH_CONFIG["client_secret"]
        }
    else:
        return None
    
    try:
        import httpx
        async with httpx.AsyncClient() as client:
            response = await client.post(
                OAUTH_CONFIG["token_url"],
                json=token_data,
                headers={"Content-Type": "application/json"}
            )
            
            if response.status_code != 200:
                return None
            
            return response.json()
    except Exception:
        return None

@app.get("/", response_class=HTMLResponse)
async def home(request: Request):
    """Главная страница целевого сайта"""
    user = get_current_user(request)
    
    # Обновляем время жизни токена если пользователь авторизован
    user = calculate_token_remaining_time(user)
    
    return templates.TemplateResponse("index.html", {
        "request": request,
        "user": user
    })

@app.get("/login")
async def login():
    """Начинает процесс OAuth авторизации"""
    # Генерируем уникальное состояние для защиты от CSRF
    state = generate_state()
    oauth_states[state] = True
    
    # Формируем параметры для авторизации
    params = {
        "client_id": OAUTH_CONFIG["client_id"],
        "redirect_uri": OAUTH_CONFIG["redirect_uri"],
        "response_type": "code",
        "scope": OAUTH_CONFIG["scope"],
        "state": state
    }
    
    # Перенаправляем пользователя на страницу авторизации
    authorization_url = f"{OAUTH_CONFIG['authorization_url']}?{urlencode(params)}"
    return RedirectResponse(url=authorization_url)

@app.get("/callback")
async def oauth_callback(request: Request, code: Optional[str] = None, state: Optional[str] = None, error: Optional[str] = None):
    """Обработка ответа от OAuth провайдера"""
    # Проверяем на ошибки авторизации
    if error:
        return render_error(request, "Авторизация отклонена", f"Ошибка: {error}")
    
    if not code or not state:
        return render_error(request, "Неверные параметры", "Отсутствует код авторизации или состояние")
    
    # Проверяем состояние для защиты от CSRF
    if state not in oauth_states:
        return render_error(request, "Неверное состояние", "Состояние OAuth не совпадает")
    
    # Удаляем использованное состояние
    del oauth_states[state]
    
    # Обмениваем код авторизации на токен доступа
    tokens = await make_oauth_request(request, "authorization_code", code=code)
    if not tokens:
        return render_error(request, "Ошибка получения токена", "Не удалось обменять код авторизации на токен")
        
    # Получаем информацию о пользователе
    try:
        import httpx
        async with httpx.AsyncClient() as client:
            user_response = await client.get(
                OAUTH_CONFIG["userinfo_url"],
                headers={"Authorization": f"Bearer {tokens['access_token']}"}
            )
            
            if user_response.status_code != 200:
                return render_error(request, "Ошибка получения данных пользователя", "Не удалось получить информацию о пользователе")
            
            user_data = user_response.json()
    except Exception as e:
        return render_error(request, "Ошибка авторизации", f"Произошла ошибка: {str(e)}")
    
    # Сохраняем данные пользователя в сессии
    user_data["tokens"] = tokens
    user_data["token_created_at"] = time.time()
    
    # Создаем сессию
    session_id = secrets.token_urlsafe(32)
    user_sessions[session_id] = {"user": user_data}
    
    # Создаем ответ с установкой cookie
    response = RedirectResponse(url="/", status_code=302)
    response.set_cookie(key="session_id", value=session_id, httponly=True)
    return response

@app.get("/profile", response_class=HTMLResponse)
async def profile(request: Request):
    """Страница профиля пользователя"""
    user = get_current_user(request)
    
    # Перенаправляем на авторизацию если пользователь не авторизован
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    
    # Обновляем время жизни токена
    user = calculate_token_remaining_time(user)
    
    return templates.TemplateResponse("profile.html", {
        "request": request,
        "user": user
    })

@app.post("/refresh-token")
async def refresh_token(request: Request):
    """Обновление токена доступа"""
    user = get_current_user(request)
    
    # Проверяем наличие refresh токена
    if not user or "tokens" not in user or "refresh_token" not in user["tokens"]:
        raise HTTPException(status_code=401, detail="Refresh token не найден")
    
    # Обновляем токен через OAuth провайдер
    new_tokens = await make_oauth_request(request, "refresh_token", refresh_token=user["tokens"]["refresh_token"])
    if not new_tokens:
        raise HTTPException(status_code=400, detail="Ошибка обновления токена")
    
    # Обновляем токены в сессии пользователя
    user["tokens"].update(new_tokens)
    user["token_created_at"] = time.time()
    
    # Обновляем данные в сессии
    session_id = request.cookies.get("session_id")
    if session_id and session_id in user_sessions:
        user_sessions[session_id]["user"] = user
    
    return {"message": "Токен успешно обновлен"}

@app.get("/logout")
async def logout(request: Request):
    """Выход пользователя из системы"""
    # Очищаем данные пользователя из сессии
    session_id = request.cookies.get("session_id")
    if session_id and session_id in user_sessions:
        del user_sessions[session_id]
    
    # Создаем ответ с удалением cookie
    response = RedirectResponse(url="/", status_code=302)
    response.delete_cookie(key="session_id")
    return response

@app.get("/api/user-info")
async def get_user_info(request: Request):
    """API для получения информации о текущем пользователе"""
    user = get_current_user(request)
    
    # Проверяем авторизацию пользователя
    if not user:
        raise HTTPException(status_code=401, detail="Не авторизован")
    
    # Обновляем время жизни токена
    user = calculate_token_remaining_time(user)
    
    return {
        "username": user.get("username"),
        "email": user.get("email"),
        "tokens": {
            "access_token": user.get("tokens", {}).get("access_token"),
            "refresh_token": user.get("tokens", {}).get("refresh_token"),
            "expires_in": user.get("tokens", {}).get("expires_in")
        }
    }

@app.on_event("startup")
async def startup_event():
    """Событие запуска приложения"""
    print("Target Site (OAuth Client) запущен")
    print("Доступен по адресу: http://localhost:8001")
    print(f"Redirect URI: {OAUTH_CONFIG['redirect_uri']}")

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8001)