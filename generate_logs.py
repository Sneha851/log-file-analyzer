import random
from datetime import datetime, timedelta
import os

os.makedirs("logs", exist_ok=True)

ips = [f"192.168.1.{i}" for i in range(1, 50)]
methods = ["GET", "POST", "PUT"]
codes = [200, 200, 200, 404, 403, 500]

with open("logs/server.log", "w") as file:
    start = datetime.now()
    for _ in range(50000):
        time = start + timedelta(seconds=random.randint(1, 100000))
        log = f"{time} {random.choice(ips)} {random.choice(methods)} {random.choice(codes)}\n"
        file.write(log)

    file.write("INVALID LOG ENTRY\n")

print("server.log generated successfully")
