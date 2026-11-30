from urllib.parse import urlencode

from django import template
from django.urls import reverse

from shellui_django.admin_sso.conf import admin_sso_config

register = template.Library()


@register.simple_tag
def shellui_admin_sso_url(next_url=''):
    """The "Connect with Shellui" link, or an empty string when the feature is off."""
    if not admin_sso_config():
        return ''
    url = reverse('shellui_admin_sso:start')
    return f'{url}?{urlencode({"next": next_url})}' if next_url else url
