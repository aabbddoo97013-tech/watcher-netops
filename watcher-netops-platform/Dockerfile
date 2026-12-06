# Watcher + NetOps — صورة واحدة للنشر على أي مزوّد (Render / Fly / VPS)
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    DB_ENGINE=django.db.backends.sqlite3 \
    DB_NAME=/data/db.sqlite3 \
    NETOPS_MODE=auto \
    DJANGO_ALLOW_ANY_HOST=True \
    DJANGO_DEBUG=False \
    PORT=8080

RUN apt-get update && apt-get install -y --no-install-recommends \
        gcc g++ libffi-dev libssl-dev libjpeg-dev zlib1g-dev curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY watcher-src/Watcher/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY watcher-src /app/watcher-src

WORKDIR /app/watcher-src/Watcher/Watcher
RUN python manage.py collectstatic --noinput || true

VOLUME ["/data"]
EXPOSE 8080

CMD ["sh", "-c", "python manage.py migrate --noinput && python manage.py runserver 0.0.0.0:${PORT} --insecure"]
