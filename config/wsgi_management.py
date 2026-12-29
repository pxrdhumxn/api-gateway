"""WSGI entrypoint for the management server (dashboard + /api/v1/ + /admin/)."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "config.settings")
os.environ["DJANGO_PROCESS_ROLE"] = "management"

application = get_wsgi_application()
