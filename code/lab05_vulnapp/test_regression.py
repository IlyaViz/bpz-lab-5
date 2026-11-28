import requests

BASE = "http://127.0.0.1:8080"  # лише локальний стенд


def _session(login, password):
    s = requests.Session()
    s.post(f"{BASE}/login", data={"login": login, "password": password}, timeout=5)
    return s


# В1 (CWE-89): SQL-ін'єкція у формі входу
def test_sql_injection_login_blocked():
    s = requests.Session()
    resp = s.post(
        f"{BASE}/login",
        data={"login": "admin' --", "password": "x"},
        allow_redirects=False,
        timeout=5,
    )
    # навантаження не дає входу: форма входу (200), а не перенаправлення (302)
    assert resp.status_code == 200
    assert "Location" not in resp.headers
    # сесія не автентифікована: закрита сторінка перенаправляє на вхід
    docs = s.get(f"{BASE}/documents", allow_redirects=False, timeout=5)
    assert docs.status_code == 302

    # штатний вхід правильною парою працює, як і раніше
    ok = requests.post(
        f"{BASE}/login",
        data={"login": "kovalenko", "password": "koval-2026"},
        allow_redirects=False,
        timeout=5,
    )
    assert ok.status_code == 302


# В9 (CWE-209): розкриття тексту запиту СУБД у повідомленні про помилку
def test_error_message_hides_sql():
    resp = requests.post(
        f"{BASE}/login",
        data={"login": "x'", "password": "y"},
        timeout=5,
    )
    assert resp.status_code == 200
    assert "SELECT" not in resp.text
    assert "password_hash" not in resp.text
    assert "Запит" not in resp.text
    assert "sqlite" not in resp.text.lower()


# В10 (CWE-862): адміністративний маршрут без перевірки прав
def test_admin_users_requires_auth():
    resp = requests.get(f"{BASE}/admin/users", allow_redirects=False, timeout=5)
    assert resp.status_code in (302, 403)
    assert "melnyk" not in resp.text

    user = _session("kovalenko", "koval-2026")
    resp2 = user.get(f"{BASE}/admin/users", allow_redirects=False, timeout=5)
    assert resp2.status_code == 403


# В5 (CWE-639): IDOR у перегляді документів
def test_idor_foreign_document_denied():
    user = _session("kovalenko", "koval-2026")
    resp = user.get(f"{BASE}/document/8", timeout=5)
    assert resp.status_code == 403
    assert "Звіт внутрішнього аудиту" not in resp.text

    own = user.get(f"{BASE}/document/2", timeout=5)
    assert own.status_code == 200


# В7 (CWE-22): обхід каталогів у вивантаженні файлу
def test_path_traversal_blocked():
    user = _session("kovalenko", "koval-2026")
    resp = user.get(
        f"{BASE}/download", params={"name": "../../../etc/passwd"}, timeout=5
    )
    assert resp.status_code == 400
    assert "root:x:0:0" not in resp.text

    ok = user.get(f"{BASE}/download", params={"name": "readme.txt"}, timeout=5)
    assert ok.status_code == 200
