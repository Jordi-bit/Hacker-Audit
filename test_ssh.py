import os
import paramiko
from dotenv import load_dotenv

load_dotenv()

ssh_host = os.getenv('SSH_HOST', '127.0.0.1')
ssh_port = int(os.getenv('SSH_PORT', 2222))
ssh_user = os.getenv('SSH_USER', 'kali')
ssh_pass = os.getenv('SSH_PASS', 'kali')

print(f"Attempting to connect to {ssh_user}@{ssh_host}:{ssh_port}...")

try:
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ssh_host, port=ssh_port, username=ssh_user, password=ssh_pass, timeout=10)
    print("SUCCESS: Connected to Kali Node via SSH!")
    
    stdin, stdout, stderr = client.exec_command("echo 'Hello from Diagnostic Script'")
    print(f"Output: {stdout.read().decode().strip()}")
    
    client.close()
except Exception as e:
    print(f"FAILURE: Could not connect to Kali Node.")
    print(f"Error: {str(e)}")
