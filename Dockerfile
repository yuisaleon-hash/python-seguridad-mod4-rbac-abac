FROM python:3.12-slim

WORKDIR /app

# Variables recomendadas
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# Copiar dependencias
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copiar proyecto
COPY . .

# Puerto
EXPOSE 5000

# Producción
CMD ["gunicorn", "-b", "0.0.0.0:5000", "run:app"]