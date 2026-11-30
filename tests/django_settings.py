"""Minimal Django settings for shellui-django unit tests."""

from datetime import timedelta

SECRET_KEY = 'test-secret-key-not-for-production'
DEBUG = True
INSTALLED_APPS = [
    'shellui_django.admin_sso',
    'django.contrib.admin',
    'django.contrib.auth',
    'django.contrib.contenttypes',
    'django.contrib.sessions',
    'django.contrib.messages',
    'rest_framework',
    'django.contrib.staticfiles',
    'shellui_django.ui',
]
MIDDLEWARE: list[str] = []
ROOT_URLCONF = 'shellui_django.mcp.tests.mcp_routing_urlconf'
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': ':memory:',
    }
}
USE_TZ = True
DEFAULT_AUTO_FIELD = 'django.db.models.BigAutoField'
CACHES = {
    'default': {
        'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
    }
}
AUTH_RATE_LIMIT_ENABLED = False

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(minutes=5),
    'SIGNING_KEY': 'test-signing-key',
    'ALGORITHM': 'HS256',
    'ISSUER': 'https://identity.example.com',
}

STATIC_URL = '/static/'
TEMPLATES = [
    {
        'BACKEND': 'django.template.backends.django.DjangoTemplates',
        'APP_DIRS': True,
        'OPTIONS': {
            'context_processors': [
                'django.template.context_processors.request',
                'django.contrib.auth.context_processors.auth',
                'django.contrib.messages.context_processors.messages',
            ]
        },
    }
]
