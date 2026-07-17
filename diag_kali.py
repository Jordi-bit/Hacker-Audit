import os
import paramiko
import time
from dotenv import load_dotenv

def diagnostic():
    load_dotenv('.env')
    ssh_host = os.getenv('SSH_HOST')
    ssh_port = int(os.getenv('SSH_PORT', 22))
    ssh_user = os.getenv('SSH_USER')
    ssh_pass = os.getenv('SSH_PASS')

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    client.connect(ssh_host, port=ssh_port, username=ssh_user, password=ssh_pass)

    def run(cmd):
        stdin, stdout, stderr = client.exec_command(cmd)
        return stdout.read().decode()

    print("--- Screen Sessions ---")
    print(run('screen -ls'))

    print("--- MSF Output ---")
    print(run('tail -n 20 /tmp/msf_output.txt'))

    print("--- Sending 'sessions' command ---")
    client.exec_command('screen -S msf_terminal -p 0 -X stuff "sessions\n"')
    time.sleep(2)

    print("--- MSF Output after 'sessions' ---")
    print(run('tail -n 20 /tmp/msf_output.txt'))

    client.close()

if __name__ == "__main__":
    diagnostic()
