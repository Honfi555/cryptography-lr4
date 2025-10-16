# examples.py
"""
Примеры использования DES шифрования
"""
from des_encryptor import DES, DESEncryptor, DESConfig


def example_1_basic():
    """Пример 1: Базовое использование с ключом из .env"""
    print("\n" + "="*60)
    print("Пример 1: Базовое использование")
    print("="*60)
    
    message = "Hello, World!"
    
    # Шифрование (используется ключ из .env)
    encrypted = DESEncryptor.encrypt(message)
    print(f"Исходное сообщение: {message}")
    print(f"Ключ из .env: {DESConfig.KEY}")
    print(f"Зашифровано: {encrypted}")
    
    # Дешифрование
    decrypted = DESEncryptor.decrypt(encrypted)
    print(f"Расшифровано: {decrypted}")


def example_2_custom_key():
    """Пример 2: Использование собственного ключа"""
    print("\n" + "="*60)
    print("Пример 2: Собственный ключ")
    print("="*60)
    
    message = "Секретное сообщение"
    key = "mykey123"
    
    # Шифрование с собственным ключом
    encrypted = DESEncryptor.encrypt(message, key)
    print(f"Исходное сообщение: {message}")
    print(f"Ключ: {key}")
    print(f"Зашифровано: {encrypted}")
    
    # Дешифрование
    decrypted = DESEncryptor.decrypt(encrypted, key)
    print(f"Расшифровано: {decrypted}")


def example_3_direct_class():
    """Пример 3: Прямое использование класса DES"""
    print("\n" + "="*60)
    print("Пример 3: Прямое использование класса DES")
    print("="*60)
    
    # Создаём объект DES с ключом
    des = DES(key="testkey1")
    
    message = "Test message"
    
    # Шифрование
    encrypted = des.encrypt(message)
    print(f"Исходное сообщение: {message}")
    print(f"Зашифровано: {encrypted}")
    
    # Дешифрование
    decrypted = des.decrypt(encrypted)
    print(f"Расшифровано: {decrypted}")


def example_4_multiple_messages():
    """Пример 4: Шифрование нескольких сообщений"""
    print("\n" + "="*60)
    print("Пример 4: Множественные сообщения")
    print("="*60)
    
    messages = [
        "Message 1",
        "Another secret",
        "DES encryption",
        "Python 2025"
    ]
    
    key = "secret12"
    
    print(f"Ключ: {key}\n")
    
    # Шифруем все сообщения
    encrypted_messages = []
    for i, msg in enumerate(messages, 1):
        encrypted = DESEncryptor.encrypt(msg, key)
        encrypted_messages.append(encrypted)
        print(f"{i}. '{msg}' -> {encrypted}")
    
    print("\nДешифрование:")
    
    # Дешифруем все сообщения
    for i, encrypted in enumerate(encrypted_messages, 1):
        decrypted = DESEncryptor.decrypt(encrypted, key)
        print(f"{i}. {encrypted} -> '{decrypted}'")


def example_5_pdf_example():
    """Пример 5: Пример из PDF (botanica + ecliptic)"""
    print("\n" + "="*60)
    print("Пример 5: Тест из документации PDF")
    print("="*60)
    
    plaintext = "botanica"
    key = "ecliptic"
    
    print(f"Открытый текст: {plaintext}")
    print(f"Ключ: {key}")
    
    # Шифрование
    encrypted = DESEncryptor.encrypt(plaintext, key)
    print(f"Зашифрованный текст (hex): {encrypted}")
    
    # Дешифрование
    decrypted = DESEncryptor.decrypt(encrypted, key)
    print(f"Расшифрованный текст: {decrypted}")
    
    # Проверка
    if plaintext == decrypted.strip():
        print("✅ Результат совпадает с ожидаемым!")
    else:
        print("❌ Ошибка: результат не совпадает")


def example_6_error_handling():
    """Пример 6: Обработка различных случаев"""
    print("\n" + "="*60)
    print("Пример 6: Различные тестовые случаи")
    print("="*60)
    
    test_cases = [
        ("Short", "key12345"),
        ("A bit longer message", "longkey1"),
        ("123456789", "numeric1"),
        ("ÀÁÂÃäåæçèé", "unicode1"),  # Может не работать корректно
        ("!@#$%^&*()", "special1"),
    ]
    
    for i, (message, key) in enumerate(test_cases, 1):
        try:
            print(f"\nТест {i}:")
            print(f"  Сообщение: {message}")
            print(f"  Ключ: {key}")
            
            encrypted = DESEncryptor.encrypt(message, key)
            print(f"  Зашифровано: {encrypted}")
            
            decrypted = DESEncryptor.decrypt(encrypted, key)
            print(f"  Расшифровано: {decrypted}")
            
            if message == decrypted.strip():
                print(f"  ✅ Успех")
            else:
                print(f"  ⚠️ Предупреждение: результат отличается")
                
        except Exception as e:
            print(f"  ❌ Ошибка: {e}")


def example_7_config_display():
    """Пример 7: Отображение конфигурации"""
    print("\n" + "="*60)
    print("Пример 7: Конфигурация DES")
    print("="*60)
    
    print(f"\n📋 Настройки из .env:")
    print(f"   DES_KEY: {DESConfig.KEY}")
    print(f"   DES_MODE: {DESConfig.MODE}")
    print(f"   DES_IV: {DESConfig.IV if DESConfig.IV else 'Не установлен'}")
    
    print(f"\n📊 Параметры алгоритма:")
    print(f"   Размер блока: 64 бита (8 байт)")
    print(f"   Размер ключа: 56 бит (фактически 64 бита с контрольными)")
    print(f"   Количество раундов: 16")
    print(f"   Размер раундового ключа: 48 бит")
    
    print(f"\n🔧 Таблицы перестановок:")
    print(f"   IP (начальная): {len(DESConfig.IP)} элементов")
    print(f"   IP_INV (конечная): {len(DESConfig.IP_INV)} элементов")
    print(f"   PC1: {len(DESConfig.PC1)} элементов")
    print(f"   PC2: {len(DESConfig.PC2)} элементов")
    print(f"   E (расширение): {len(DESConfig.E)} элементов")
    print(f"   P (перестановка): {len(DESConfig.P)} элементов")
    print(f"   S-блоки: {len(DESConfig.S_BOXES)} штук")


def main():
    """Запуск всех примеров"""
    print("\n" + "="*60)
    print("DES ШИФРОВАНИЕ - ПРИМЕРЫ ИСПОЛЬЗОВАНИЯ")
    print("="*60)
    
    examples = [
        ("Базовое использование", example_1_basic),
        ("Собственный ключ", example_2_custom_key),
        ("Прямое использование класса", example_3_direct_class),
        ("Множественные сообщения", example_4_multiple_messages),
        ("Пример из PDF", example_5_pdf_example),
        ("Тестовые случаи", example_6_error_handling),
        ("Конфигурация", example_7_config_display),
    ]
    
    print("\nДоступные примеры:")
    for i, (name, _) in enumerate(examples, 1):
        print(f"  {i}. {name}")
    print(f"  {len(examples) + 1}. Запустить все примеры")
    print(f"  0. Выход")
    
    while True:
        try:
            choice = input("\nВыберите пример (0-{}): ".format(len(examples) + 1))
            choice = int(choice)
            
            if choice == 0:
                print("\n👋 До свидания!")
                break
            elif choice == len(examples) + 1:
                print("\n🚀 Запуск всех примеров...\n")
                for name, func in examples:
                    func()
                print("\n✅ Все примеры выполнены!")
            elif 1 <= choice <= len(examples):
                examples[choice - 1][1]()
            else:
                print("❌ Неверный выбор!")
                
        except ValueError:
            print("❌ Пожалуйста, введите число!")
        except KeyboardInterrupt:
            print("\n\n👋 До свидания!")
            break


if __name__ == "__main__":
    main()
