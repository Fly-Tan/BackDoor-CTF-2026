FROM python:3.11-slim
RUN apt-get update && apt-get install -y socat && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY chall.py flag.txt ./
ENV MODE=model
EXPOSE 6001
CMD ["socat", "-T600", "TCP-LISTEN:6001,reuseaddr,fork", "EXEC:python3 -u /app/chall.py"]
