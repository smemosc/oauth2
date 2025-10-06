#!/usr/bin/env python3
"""
Скрипт для запуска провайдера авторизации OAuth
"""

import uvicorn
import sys
import os

# Добавляем корневую директорию в путь
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    print("🚀 Запуск провайдера авторизации OAuth...")
    print("📍 URL: http://localhost:8000")
    print("\n🔧 Для остановки нажмите Ctrl+C")
    print("="*60)
    
    try:
        uvicorn.run(
            "auth_provider.main:app",
            host="0.0.0.0",
            port=8000,
            reload=True,
            log_level="info"
        )
    except KeyboardInterrupt:
        print("\n🛑 Провайдер авторизации остановлен")
    except Exception as e:
        print(f"❌ Ошибка запуска: {e}")
        sys.exit(1)