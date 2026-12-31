FROM python:3.12-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py .

EXPOSE 5001
# Bind to 0.0.0.0 so the port is reachable through Docker's port mapping.
CMD ["flask", "--app", "app", "run", "--host", "0.0.0.0", "--port", "5001"]
