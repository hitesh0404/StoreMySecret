import requests
from getpass import getpass


BASE_URL = "http://localhost:8000"

username = input("Enter username: ")
password = getpass("Enter password: ")
data_name = input("Enter data name: ")


payload = {
    "username": username,
    "password": password
}


response = requests.post(
    f"{BASE_URL}/{data_name}",
    json=payload,
    timeout=10
)


if response.status_code == 200:

    result = response.json()

    print("Data Name:", result["name"])
    print("Data:", result["data"])

else:

    print("Status Code:", response.status_code)
    print("Error:", response.json()["detail"])