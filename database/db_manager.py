import json
import os
from typing import List, Dict, Optional
from datetime import datetime

class DatabaseManager:
    def __init__(self, db_path: str = "database"):
        self.db_path = db_path
        self.users_file = os.path.join(db_path, "users.json")
        self.tokens_file = os.path.join(db_path, "tokens.json")
        
    def _read_json(self, file_path: str) -> Dict:
        """Читает JSON файл"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except FileNotFoundError:
            return {}
        except json.JSONDecodeError:
            return {}
    
    def _write_json(self, file_path: str, data: Dict) -> None:
        """Записывает данные в JSON файл"""
        os.makedirs(os.path.dirname(file_path), exist_ok=True)
        with open(file_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    
    # Методы для работы с пользователями
    def get_users(self) -> List[Dict]:
        """Получает всех пользователей"""
        data = self._read_json(self.users_file)
        return data.get("users", [])
    
    def get_user_by_username(self, username: str) -> Optional[Dict]:
        """Получает пользователя по имени"""
        users = self.get_users()
        for user in users:
            if user.get("username") == username:
                return user
        return None
    
    def get_user_by_id(self, user_id: str) -> Optional[Dict]:
        """Получает пользователя по ID"""
        users = self.get_users()
        for user in users:
            if user.get("id") == user_id:
                return user
        return None
    
    def create_user(self, user_data: Dict) -> Dict:
        """Создает нового пользователя"""
        data = self._read_json(self.users_file)
        if "users" not in data:
            data["users"] = []
        
        # Генерируем новый ID
        existing_ids = [int(user.get("id", 0)) for user in data["users"]]
        new_id = str(max(existing_ids, default=0) + 1)
        
        user_data["id"] = new_id
        user_data["created_at"] = datetime.utcnow().isoformat() + "Z"
        
        data["users"].append(user_data)
        self._write_json(self.users_file, data)
        return user_data
    
    # Методы для работы с токенами
    def get_tokens(self) -> Dict:
        """Получает все токены"""
        return self._read_json(self.tokens_file)
    
    def save_token(self, token_data: Dict, token_type: str = "access") -> None:
        """Сохраняет токен"""
        data = self.get_tokens()
        
        if token_type == "access":
            if "tokens" not in data:
                data["tokens"] = []
            data["tokens"].append(token_data)
        elif token_type == "refresh":
            if "refresh_tokens" not in data:
                data["refresh_tokens"] = []
            data["refresh_tokens"].append(token_data)
        
        self._write_json(self.tokens_file, data)
    
    def get_refresh_token(self, token: str) -> Optional[Dict]:
        """Получает refresh токен"""
        data = self.get_tokens()
        refresh_tokens = data.get("refresh_tokens", [])
        
        for token_data in refresh_tokens:
            if token_data.get("token") == token:
                return token_data
        return None
    
    def remove_refresh_token(self, token: str) -> None:
        """Удаляет refresh токен"""
        data = self.get_tokens()
        refresh_tokens = data.get("refresh_tokens", [])
        
        data["refresh_tokens"] = [
            token_data for token_data in refresh_tokens 
            if token_data.get("token") != token
        ]
        
        self._write_json(self.tokens_file, data)
    
    def cleanup_expired_tokens(self) -> None:
        """Удаляет истекшие токены"""
        data = self.get_tokens()
        current_time = datetime.utcnow()
        
        # Очистка access токенов
        if "tokens" in data:
            data["tokens"] = [
                token for token in data["tokens"]
                if datetime.fromisoformat(token.get("expires_at", "").replace("Z", "")) > current_time
            ]
        
        # Очистка refresh токенов
        if "refresh_tokens" in data:
            data["refresh_tokens"] = [
                token for token in data["refresh_tokens"]
                if datetime.fromisoformat(token.get("expires_at", "").replace("Z", "")) > current_time
            ]
        
        self._write_json(self.tokens_file, data)

# Глобальный экземпляр менеджера базы данных
db = DatabaseManager()