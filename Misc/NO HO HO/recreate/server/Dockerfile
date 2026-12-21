FROM python:3.11-slim
RUN apt-get update && apt-get install -y socat && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY chall.py fs_capture.json flag.txt ./
EXPOSE 6005
CMD ["socat", "-T600", "TCP-LISTEN:6005,reuseaddr,fork", "EXEC:python3 -u /app/chall.py"]
