# Nutze ein schlankes Python-Image
FROM python:3.11-slim

# Arbeitsverzeichnis im Container setzen
WORKDIR /app

# Abhängigkeiten kopieren und installieren
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Den restlichen Code kopieren
COPY . .

# Port freigeben
EXPOSE 4444

# Server starten
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "4444"]