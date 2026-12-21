FROM python:3.11-slim
WORKDIR /app
COPY collector.py .
ENV PORT=8000
EXPOSE 8000
CMD ["python", "collector.py"]
