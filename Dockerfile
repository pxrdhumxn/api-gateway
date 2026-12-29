FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system appuser && useradd --system --gid appuser --home-dir /app --create-home appuser

WORKDIR /app

COPY requirements.txt .
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY --chown=appuser:appuser . /app

# Create state dir writable by appuser and collect static assets into the image
# so WhiteNoise serves CSS/JS/admin files reliably without a shared volume.
RUN mkdir -p /app/staticfiles /state \
    && DJANGO_SECRET_KEY=build-time-collectstatic-only DJANGO_PROCESS_ROLE=management python manage.py collectstatic --noinput \
    && chown -R appuser:appuser /app/staticfiles /state

USER appuser

CMD ["gunicorn", "config.wsgi_management:application", "--bind", "0.0.0.0:8020", "--workers", "2", "--threads", "4", "--timeout", "45"]
