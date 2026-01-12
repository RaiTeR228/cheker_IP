import requests
import socks
import socket
from concurrent.futures import ThreadPoolExecutor
import threading
import time
import json

print_lock = threading.Lock()

def check_proxy(proxy_line):
    """Универсальная проверка HTTP, HTTPS, SOCKS4, SOCKS5"""
    proxy = proxy_line.strip()
    if not proxy:
        return None
    
    # Определяем тип прокси
    if proxy.startswith('socks4://'):
        result = check_socks_proxy(proxy, socks.SOCKS4)
    elif proxy.startswith('socks5://'):
        result = check_socks_proxy(proxy, socks.SOCKS5)
    else:
        result = check_http_proxy(proxy)
    
    return result

def check_socks_proxy(proxy, proxy_type):
    """Проверка SOCKS прокси с реальной верификацией"""
    original_socket = socket.socket
    try:
        if proxy.startswith(('socks4://', 'socks5://')):
            proxy_url = proxy[9:]  # Убираем префикс
        else:
            proxy_url = proxy
        
        # Обрабатываем аутентификацию
        if '@' in proxy_url:
            auth, server = proxy_url.split('@')
            username, password = auth.split(':')
            host, port = server.split(':')
        else:
            username, password = None, None
            host, port = proxy_url.split(':')
        
        # Настраиваем SOCKS
        socks.set_default_proxy(
            proxy_type, 
            host, 
            int(port),
            username=username,
            password=password
        )
        socket.socket = socks.socksocket
        
        # ПЕРВАЯ ПРОВЕРКА: доступность сайта
        response = requests.get("https://httpbin.org/ip", timeout=10, verify=False)
        
        if response.status_code == 200:
            # ВТОРАЯ ПРОВЕРКА: действительно ли используем прокси?
            response_data = response.json()
            origin_ip = response_data.get('origin', '')
            
            # Если IP в ответе совпадает с IP прокси - прокси РЕАЛЬНО работает
            # Если нет - прокси прозрачный или не работает
            if origin_ip and host in origin_ip:
                proxy_type_name = "SOCKS5" if proxy_type == socks.SOCKS5 else "SOCKS4"
                with print_lock:
                    print(f"✓ Настоящий {proxy_type_name}: {proxy} → IP: {origin_ip}")
                return proxy
            else:
                with print_lock:
                    print(f"✗ Прозрачный SOCKS: {proxy} (реальный IP: {origin_ip})")
                
    except Exception as e:
        with print_lock:
            print(f"✗ Ошибка SOCKS: {proxy} - {str(e)}")
    finally:
        # Восстанавливаем socket
        socks.set_default_proxy()
        socket.socket = original_socket
    
    return None

def check_http_proxy(proxy):
    """Проверка HTTP/HTTPS прокси с верификацией"""
    proxy_dict = {
        'http': proxy,
        'https': proxy
    }
    
    try:
        # ПЕРВАЯ ПРОВЕРКА: доступность
        response = requests.get(
            "https://httpbin.org/ip", 
            proxies=proxy_dict, 
            timeout=10,
            verify=False
        )
        
        if response.status_code == 200:
            # ВТОРАЯ ПРОВЕРКА: реальная работа прокси
            response_data = response.json()
            origin_ip = response_data.get('origin', '')
            
            # Извлекаем IP из прокси строки для сравнения
            proxy_host = extract_ip_from_proxy(proxy)
            
            if proxy_host and proxy_host in origin_ip:
                with print_lock:
                    print(f"✓ Настоящий HTTP: {proxy} → IP: {origin_ip}")
                return proxy
            else:
                with print_lock:
                    print(f"✗ Прозрачный HTTP: {proxy} (реальный IP: {origin_ip})")
                
    except Exception as e:
        with print_lock:
            print(f"✗ Ошибка HTTP: {proxy} - {str(e)}")
    
    return None

def extract_ip_from_proxy(proxy):
    """Извлекает IP из прокси строки"""
    try:
        # Убираем протоколы
        clean_proxy = proxy.replace('http://', '').replace('https://', '')
        # Берем часть до порта
        ip_part = clean_proxy.split(':')[0]
        return ip_part
    except:
        return None

def verify_proxy_after_check(proxy):
    """Дополнительная проверка прокси после основного отбора"""
    print(f"\n🔍 Дополнительная проверка: {proxy}")
    
    if proxy.startswith(('socks4://', 'socks5://')):
        # Для SOCKS используем отдельную проверку
        proxy_type = socks.SOCKS5 if proxy.startswith('socks5://') else socks.SOCKS4
        return verify_socks_proxy(proxy, proxy_type)
    else:
        return verify_http_proxy(proxy)

def verify_socks_proxy(proxy, proxy_type):
    """Тщательная проверка SOCKS прокси"""
    original_socket = socket.socket
    try:
        proxy_url = proxy[9:]  # Убираем префикс
        
        if '@' in proxy_url:
            auth, server = proxy_url.split('@')
            host, port = server.split(':')
        else:
            host, port = proxy_url.split(':')
        
        socks.set_default_proxy(proxy_type, host, int(port))
        socket.socket = socks.socksocket
        
        # Проверяем на нескольких сайтах
        test_sites = [
            "https://httpbin.org/ip",
            "https://api.ipify.org?format=json",
            "https://ident.me/json"
        ]
        
        working_sites = 0
        for site in test_sites:
            try:
                response = requests.get(site, timeout=10, verify=False)
                if response.status_code == 200:
                    working_sites += 1
            except:
                pass
        
        # Считаем прокси рабочим если хотя бы 2 сайта ответили
        if working_sites >= 2:
            print(f"✅ Подтвержден: {proxy} ({working_sites}/3 сайтов)")
            return proxy
        else:
            print(f"❌ Не подтвержден: {proxy} ({working_sites}/3 сайтов)")
            
    except Exception as e:
        print(f"❌ Ошибка проверки: {proxy} - {str(e)}")
    finally:
        socks.set_default_proxy()
        socket.socket = original_socket
    
    return None

def verify_http_proxy(proxy):
    """Тщательная проверка HTTP прокси"""
    proxy_dict = {'http': proxy, 'https': proxy}
    
    test_sites = [
        "https://httpbin.org/ip",
        "https://api.ipify.org?format=json", 
        "https://ident.me/json"
    ]
    
    working_sites = 0
    for site in test_sites:
        try:
            response = requests.get(site, proxies=proxy_dict, timeout=10, verify=False)
            if response.status_code == 200:
                working_sites += 1
        except:
            pass
    
    if working_sites >= 2:
        print(f"✅ Подтвержден: {proxy} ({working_sites}/3 сайтов)")
        return proxy
    else:
        print(f"❌ Не подтвержден: {proxy} ({working_sites}/3 сайтов)")
        return None

def main():
    start_time = time.time()
    try:
        with open("proxy.txt", 'r', encoding='utf-8') as file:
            proxies = [line for line in file if line.strip()]
    except FileNotFoundError:
        print("Файл proxy.txt не найден!")
        return
    
    print(f"Проверяем {len(proxies)} прокси...")
    
    # Первичная проверка
    working_proxies = []
    
    with ThreadPoolExecutor(max_workers=1000) as executor:  # Уменьшил до 50
        results = executor.map(check_proxy, proxies)
        working_proxies = [result for result in results if result]
    
    print(f"\nПервичная проверка: найдено {len(working_proxies)} прокси")
    
    # Дополнительная проверка
    print("\n" + "="*50)
    print("ДОПОЛНИТЕЛЬНАЯ ПРОВЕРКА...")
    print("="*50)
    
    verified_proxies = []
    for proxy in working_proxies:
        verified = verify_proxy_after_check(proxy)
        if verified:
            verified_proxies.append(verified)
    
    print(f"\nФИНАЛЬНЫЙ РЕЗУЛЬТАТ:")
    print(f"Всего проверено: {len(proxies)}")
    print(f"Первичный отбор: {len(working_proxies)}") 
    print(f"Подтверждено: {len(verified_proxies)}")
    
    if verified_proxies:
        with open("verified_proxies.txt", 'w', encoding='utf-8') as file:
            for proxy in verified_proxies:
                file.write(proxy + '\n')
        print("Результаты сохранены в verified_proxies.txt")
    
    finish_time = time.time()
    print(f"Выполнено за {finish_time - start_time:.2f} секунд")

if __name__ == "__main__":
    import urllib3
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    main()