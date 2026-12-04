from django.conf import settings
from django.db import models


class AdminSsoLink(models.Model):
    """The identity account (issuer and subject) a local admin user signs in as."""

    user = models.OneToOneField(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='shellui_admin_sso',
    )
    issuer = models.CharField(max_length=255)
    subject = models.CharField(max_length=255)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=['issuer', 'subject'], name='shellui_admin_sso_unique_subject'),
        ]

    def __str__(self) -> str:
        return f'{self.issuer} {self.subject}'


class AdminSsoSession(models.Model):
    """A Django session from a Shellui admin sign-in, so staff revocation can delete it."""

    link = models.ForeignKey(AdminSsoLink, on_delete=models.CASCADE, related_name='sessions')
    session_key = models.CharField(max_length=40, unique=True)
