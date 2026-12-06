from django.urls import path

from . import views

app_name = "netops_local"

urlpatterns = [
    path("", views.overview, name="overview"),
    path("devices/", views.devices, name="devices"),
    path("devices/<int:pk>/", views.device_detail, name="device"),
    path("exposure/", views.exposure, name="exposure"),
    path("threats/", views.threats, name="threats"),
    path("api/scan/", views.api_start, name="api_scan"),
    path("api/scan/<int:pk>/status/", views.api_status, name="api_status"),
    path("api/scan/<int:pk>/export/", views.api_export, name="api_export"),
    path("api/device/<int:pk>/recheck/", views.api_recheck, name="api_recheck"),
    path("api/kev/refresh/", views.api_kev_refresh, name="api_kev"),
    path("api/ingest/", views.api_ingest, name="api_ingest"),
    # الأقسام الخمسة
    path("malware/", views.malware, name="malware"),
    path("reversing/", views.reversing, name="reversing"),
    path("osint/", views.osint, name="osint"),
    path("forensics/", views.forensics, name="forensics"),
    path("webapp/", views.webapp, name="webapp"),
    path("remote/", views.remote, name="remote"),
]
