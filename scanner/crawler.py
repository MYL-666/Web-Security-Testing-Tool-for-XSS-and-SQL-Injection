import requests
from bs4 import BeautifulSoup

def login_dvwa(session):
    login_url = "http://localhost:8080/login.php"

    response = session.get(login_url)
    soup = BeautifulSoup(response.text, "html.parser")

    token_input = soup.find("input", {"name": "user_token"})
    user_token = token_input.get("value") if token_input else ""

    data = {
        "username": "admin",
        "password": "password",
        "Login": "Login",
        "user_token": user_token
    }

    login_response = session.post(login_url, data=data)

    if "login.php" in login_response.url.lower():
        print("[-] Login failed")
    else:
        print("[+] Logged into DVWA successfully")

def get_forms(session,url):
    try:
        # Get the url
        response=session.get(url)
        soup=BeautifulSoup(response.text,'html.parser')

        # Find the forms
        forms=soup.find_all('form')
        print(f'Found {len(forms)} forms\n')

        return forms

    except Exception as e:
        print(f'Error: {e}')
        return []