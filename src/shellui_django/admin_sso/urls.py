from django.urls import include, path

from shellui_django.admin_sso import views

app_name = 'shellui_admin_sso'

urlpatterns = [
    path('start/', views.start, name='start'),
    path('callback/', views.callback, name='callback'),
    path('backchannel/', views.backchannel, name='backchannel'),
]


def admin_urlpatterns(site=None, prefix: str = 'admin/') -> list:
    """The admin site URLs with the Shellui sign-in routes in front of them."""
    if site is None:
        from django.contrib import admin

        site = admin.site
    return [
        path(f'{prefix}sso/', include('shellui_django.admin_sso.urls')),
        path(prefix, site.urls),
    ]
