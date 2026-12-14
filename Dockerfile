FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ROCKBANK_CLOUD_SANDBOX=1 \
    BANK_PUBLIC_URL=/bank \
    PORT=8080

WORKDIR /app

COPY requirements-cloud.txt ./
COPY platform/requirements.txt ./platform/requirements.txt
COPY bank/requirements.txt ./bank/requirements.txt

RUN pip install --no-cache-dir -r requirements-cloud.txt

COPY platform ./platform
COPY bank ./bank
COPY wsgi_cloud.py ./

EXPOSE 8080

CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-8080} --workers 1 --threads 8 --timeout 60 wsgi_cloud:application"]
