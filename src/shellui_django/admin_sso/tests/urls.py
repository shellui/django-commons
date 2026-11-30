from django.contrib import admin
from django.urls import include, path

urlpatterns = [
    path('admin/sso/', include('shellui_django.admin_sso.urls')),
    path('admin/', admin.site.urls),
]
