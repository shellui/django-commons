import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ('shellui_admin_sso', '0001_initial'),
    ]

    operations = [
        migrations.CreateModel(
            name='AdminSsoSession',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('session_key', models.CharField(max_length=40, unique=True)),
                (
                    'link',
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.CASCADE,
                        related_name='sessions',
                        to='shellui_admin_sso.adminssolink',
                    ),
                ),
            ],
        ),
    ]
