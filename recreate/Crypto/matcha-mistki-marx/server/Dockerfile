FROM debian:trixie-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 python3-cryptography socat \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY chall.py .

USER 10001:10001
EXPOSE 6009
CMD ["socat", "-T1320", "TCP-LISTEN:6009,reuseaddr,fork", "EXEC:python3 -u chall.py"]
