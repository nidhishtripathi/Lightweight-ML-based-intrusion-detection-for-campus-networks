import socket
import sys

print(f"Python Version: {sys.version}")
hostname = socket.gethostname()
print(f"Hostname: {hostname}")

try:
    local_ips = socket.gethostbyname_ex(hostname)[2]
    print(f"Local IP addresses: {local_ips}")
except Exception as e:
    print(f"Could not get local IPs: {e}")
    local_ips = ["127.0.0.1"]

for ip in local_ips:
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.bind((ip, 0))
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
        print(f"[SUCCESS] Raw socket SIO_RCVALL bound to {ip}")
        s.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
        s.close()
    except Exception as err:
        print(f"[NOTICE] SIO_RCVALL on {ip}: {err}")
