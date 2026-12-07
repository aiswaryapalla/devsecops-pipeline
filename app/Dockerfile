# VULN-9: end-of-life base image, runs as root, no HEALTHCHECK
FROM python:3.8-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV NOTES_DB=/tmp/notes.db
EXPOSE 5000
CMD ["python", "app.py"]
