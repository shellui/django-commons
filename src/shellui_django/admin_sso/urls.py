from django.urls import path

from shellui_django.admin_sso import views

app_name = 'shellui_admin_sso'

urlpatterns = [
    path('start/', views.start, name='start'),
    path('callback/', views.callback, name='callback'),
]
