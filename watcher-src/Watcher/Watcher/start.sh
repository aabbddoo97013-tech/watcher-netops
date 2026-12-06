#!/usr/bin/env bash
# Watcher · NetOps — تشغيل المنصة كاملة (Watcher الأصلي + وحدة NetOps)
set -e
cd "$(dirname "$0")"

export DB_ENGINE="${DB_ENGINE:-django.db.backends.sqlite3}"
export NETOPS_MODE="${NETOPS_MODE:-auto}"        # auto | sweep | sample
export DJANGO_ALLOW_ANY_HOST="${DJANGO_ALLOW_ANY_HOST:-True}"
export DJANGO_DEBUG="${DJANGO_DEBUG:-False}"
PORT="${PORT:-9200}"

echo "→ تثبيت المتطلبات (مرة واحدة)"
python3 -m pip install --quiet -r requirements.txt || echo "  (بعض الحزم اختيارية — المتابعة)"

echo "→ تهيئة قاعدة البيانات"
python3 manage.py migrate --noinput

echo "→ إنشاء حساب الدخول إن لم يكن موجوداً"
DJANGO_SUPERUSER_PASSWORD="${NETOPS_PASSWORD:-NetOps2026!}" python3 manage.py createsuperuser --noinput \
  --username "${NETOPS_ADMIN:-admin}" --email admin@watcher.local 2>/dev/null || true

echo "→ جمع ملفات الواجهة"
python3 manage.py collectstatic --noinput >/dev/null 2>&1 || true

echo
echo "✓ المنصة تعمل الآن:  http://<ip-هذا-الجهاز>:$PORT/netops/"
echo
exec python3 manage.py runserver 0.0.0.0:"$PORT" --insecure
