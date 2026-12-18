# Target container for the Strix skill-validation benchmark ("Acme Dashboard").
# Build + run with docker compose (see docker-compose.yml) — no local pip needed.
FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

# app.py binds 0.0.0.0:7000 (see its __main__ block)
EXPOSE 7001

CMD ["python", "app.py"]
