#!/usr/bin/env python3
"""
Скрипт для запуска целевого сайта (OAuth клиента)
"""

import uvicorn
import sys
import os

# Добавляем корневую директорию в путь
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    print("🌐 Запуск целевого сайта (OAuth клиент)...")
    print("📍 URL: http://localhost:8001")
    print("\n🔗 OAuth конфигурация:")
    print("   • Client ID: test_client")
    print("   • Redirect URI: http://localhost:8001/callback")
    print("   • Провайдер: http://localhost:8000")
    print("\n🔧 Для остановки нажмите Ctrl+C")
    print("="*70)
    
    try:
        uvicorn.run(
            "target_site.main:app",
            host="0.0.0.0",
            port=8001,
            reload=True,
            log_level="info"
        )
    except KeyboardInterrupt:
        print("\n🛑 Целевой сайт остановлен")
    except Exception as e:
        print(f"❌ Ошибка запуска: {e}")
        sys.exit(1)