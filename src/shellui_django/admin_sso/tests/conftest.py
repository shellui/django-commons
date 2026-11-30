import django
import pytest

# Models are imported at collection, so the app registry must be ready first.
django.setup()


@pytest.fixture(scope='session', autouse=True)
def _admin_sso_database():
    from django.core.management import call_command
    from django.test.utils import setup_test_environment

    setup_test_environment()
    call_command('migrate', verbosity=0, interactive=False)
