from datetime import datetime, timedelta
from typing import Optional, Dict, Any
from jose import JWTError, jwt
from passlib.context import CryptContext
import secrets
import string
# Удалены импорты Pydantic моделей - используем обычные словари
from database.db_manager import db

# Настройки для JWT
SECRET_KEY = "your-secret-key-here-change-in-production"
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30
REFRESH_TOKEN_EXPIRE_DAYS = 7

# Настройки для хеширования паролей
pwd_context = CryptContext(schemes=["argon2", "bcrypt"], deprecated="auto")

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Проверяет пароль"""
    return pwd_context.verify(plain_password, hashed_password)

def get_password_hash(password: str) -> str:
    """Хеширует пароль"""
    return pwd_context.hash(password)

def authenticate_user(username: str, password: str) -> Optional[dict]:
    """Аутентифицирует пользователя"""
    user_data = db.get_user_by_username(username)
    if not user_data:
        return None
    
    if not verify_password(password, user_data["hashed_password"]):
        return None
    
    return user_data

def create_access_token(data: Dict[str, Any], expires_delta: Optional[timedelta] = None) -> str:
    """Создает access токен"""
    to_encode = data.copy()
    if expires_delta:
        expire = datetime.utcnow() + expires_delta
    else:
        expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    
    to_encode.update({"exp": expire})
    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt

def create_refresh_token() -> str:
    """Создает refresh токен"""
    return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(64))

def verify_token(token: str) -> Optional[dict]:
    """Проверяет и декодирует токен"""
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        user_id: str = payload.get("user_id")
        scopes: list = payload.get("scopes", [])
        
        if username is None:
            return None
        
        token_data = {
            "username": username,
            "user_id": user_id,
            "scopes": scopes
        }
        return token_data
    except JWTError:
        return None

def create_tokens_for_user(user: dict) -> Dict[str, Any]:
    """Создает access и refresh токены для пользователя"""
    # Создаем access токен
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token_data = {
        "sub": user["username"],
        "user_id": user["id"],
        "scopes": ["read", "write"]
    }
    access_token = create_access_token(
        data=access_token_data,
        expires_delta=access_token_expires
    )
    
    # Создаем refresh токен
    refresh_token = create_refresh_token()
    refresh_expires = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    
    # Сохраняем refresh токен в базе данных
    refresh_token_data = {
        "token": refresh_token,
        "user_id": user["id"],
        "expires_at": refresh_expires.isoformat() + "Z",
        "created_at": datetime.utcnow().isoformat() + "Z"
    }
    db.save_token(refresh_token_data, "refresh")
    
    return {
        "access_token": access_token,
        "refresh_token": refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }

def refresh_access_token(refresh_token: str) -> Optional[Dict[str, Any]]:
    """Обновляет access токен используя refresh токен"""
    # Проверяем refresh токен в базе данных
    token_data = db.get_refresh_token(refresh_token)
    if not token_data:
        return None
    
    # Проверяем срок действия
    expires_at = datetime.fromisoformat(token_data["expires_at"].replace("Z", ""))
    if expires_at <= datetime.utcnow():
        # Удаляем истекший токен
        db.remove_refresh_token(refresh_token)
        return None
    
    # Получаем пользователя
    user_data = db.get_user_by_id(token_data["user_id"])
    if not user_data:
        return None
    
    user = user_data
    
    # Удаляем старый refresh токен
    db.remove_refresh_token(refresh_token)
    
    # Создаем новый access токен
    access_token_expires = timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    access_token_data = {
        "sub": user["username"],
        "user_id": user["id"],
        "scopes": ["read", "write"]
    }
    access_token = create_access_token(
        data=access_token_data,
        expires_delta=access_token_expires
    )
    
    # Создаем новый refresh токен
    new_refresh_token = create_refresh_token()
    refresh_expires_at = datetime.utcnow() + timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS)
    
    # Сохраняем новый refresh токен в базе данных
    db.save_token({
        "token": new_refresh_token,
        "user_id": user["id"],
        "expires_at": refresh_expires_at.isoformat() + "Z"
    }, "refresh")
    
    return {
        "access_token": access_token,
        "refresh_token": new_refresh_token,
        "token_type": "bearer",
        "expires_in": ACCESS_TOKEN_EXPIRE_MINUTES * 60
    }

def generate_authorization_code() -> str:
    """Генерирует код авторизации для OAuth flow"""
    return ''.join(secrets.choice(string.ascii_letters + string.digits) for _ in range(32))

def cleanup_expired_tokens():
    """Очищает истекшие токены"""
    db.cleanup_expired_tokens()

def cleanup_expired_authorization_codes(authorization_codes: dict) -> None:
    """Очищает истекшие коды авторизации"""
    from datetime import datetime
    current_time = datetime.utcnow()
    
    expired_codes = []
    for code, data in authorization_codes.items():
        expires_at = datetime.fromisoformat(data["expires_at"].replace("Z", ""))
        if expires_at <= current_time:
            expired_codes.append(code)
    
    for code in expired_codes:
        del authorization_codes[code]