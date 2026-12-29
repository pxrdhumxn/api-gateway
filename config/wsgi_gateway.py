"""WSGI entrypoint for the public gateway listener (/gateway/<slug>/...)."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ["DJANGO_PROCESS_ROLE"] = "gateway"

application = get_wsgi_application()
