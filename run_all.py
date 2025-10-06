#!/usr/bin/env python3
"""
Скрипт для запуска обоих сервисов одновременно
"""

import subprocess
import sys
import os
import time
import signal
from threading import Thread

# Добавляем корневую директорию в путь
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

# Глобальные переменные для процессов
auth_provider_process = None
target_site_process = None

def signal_handler(sig, frame):
    """Обработчик сигнала для корректного завершения процессов"""
    print("\n🛑 Получен сигнал завершения. Останавливаем сервисы...")
    
    if auth_provider_process:
        print("🔴 Останавливаем провайдер авторизации...")
        auth_provider_process.terminate()
        try:
            auth_provider_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            auth_provider_process.kill()
    
    if target_site_process:
        print("🔴 Останавливаем целевой сайт...")
        target_site_process.terminate()
        try:
            target_site_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            target_site_process.kill()
    
    print("✅ Все сервисы остановлены")
    sys.exit(0)

def run_auth_provider():
    """Запуск провайдера авторизации"""
    global auth_provider_process
    try:
        auth_provider_process = subprocess.Popen([
            sys.executable, "run_auth_provider.py"
        ], cwd=os.path.dirname(os.path.abspath(__file__)))
        auth_provider_process.wait()
    except Exception as e:
        print(f"❌ Ошибка запуска провайдера авторизации: {e}")

def run_target_site():
    """Запуск целевого сайта"""
    global target_site_process
    try:
        # Ждем немного, чтобы провайдер успел запуститься
        time.sleep(3)
        target_site_process = subprocess.Popen([
            sys.executable, "run_target_site.py"
        ], cwd=os.path.dirname(os.path.abspath(__file__)))
        target_site_process.wait()
    except Exception as e:
        print(f"❌ Ошибка запуска целевого сайта: {e}")

def main():
    """Главная функция"""
    print("🚀 Запуск OAuth демонстрации...")
    print("="*60)
    print("📋 Будут запущены следующие сервисы:")
    print("   1. 🔐 Провайдер авторизации (порт 8000)")
    print("   2. 🌐 Целевой сайт (порт 8001)")
    print("\n🔗 URL для доступа:")
    print("   • Провайдер: http://localhost:8000")
    print("   • Целевой сайт: http://localhost:8001")
    print("\n⚠️  Убедитесь, что порты 8000 и 8001 свободны!")
    print("\n🔧 Для остановки всех сервисов нажмите Ctrl+C")
    print("="*60)
    
    # Регистрируем обработчик сигналов
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    try:
        # Запускаем провайдер авторизации в отдельном потоке
        auth_thread = Thread(target=run_auth_provider, daemon=True)
        auth_thread.start()
        
        print("🔐 Запускаем провайдер авторизации...")
        time.sleep(2)
        
        # Запускаем целевой сайт в отдельном потоке
        target_thread = Thread(target=run_target_site, daemon=True)
        target_thread.start()
        
        print("🌐 Запускаем целевой сайт...")
        time.sleep(3)
        
        print("\n✅ Все сервисы запущены!")
        print("\n🎯 Инструкции по использованию:")
        print("   1. Откройте http://localhost:8000 для регистрации пользователя")
        print("   2. Откройте http://localhost:8001 для тестирования OAuth")
        print("   3. Нажмите 'Войти через OAuth' на целевом сайте")
        print("   4. Введите учетные данные на странице провайдера")
        print("   5. Наблюдайте за процессом OAuth авторизации")
        print("\n🔄 Логи сервисов будут отображаться ниже...")
        print("="*60)
        
        # Ждем завершения потоков
        auth_thread.join()
        target_thread.join()
        
    except KeyboardInterrupt:
        signal_handler(signal.SIGINT, None)
    except Exception as e:
        print(f"❌ Критическая ошибка: {e}")
        signal_handler(signal.SIGTERM, None)

if __name__ == "__main__":
    main()