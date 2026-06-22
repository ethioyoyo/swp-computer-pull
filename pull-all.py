import requests
import json


BASE_URL = 'https://app.deepsecurity.trendmicro.com/api'
API_KEY  = '8BEC6851-96F0-D7D3-5002-C1062BC9E89C:CB77AF3B-16F2-F519-1E61-AFF9B2B2CF46:qKhC1TxhgCVVze6qISiL2oJq1f9GcEz+KJH2iBVUVBE='

headers = {
    'api-secret-key': API_KEY,
    'api-version': 'v1',
    'Content-Type': 'application/json'
}

r = requests.get(f'{BASE_URL}/computers', headers=headers)

if r.ok:
    computers = r.json()

    with open("Computers-dump.json","w") as json_file:
        json.dump(computers,json_file, indent=4)