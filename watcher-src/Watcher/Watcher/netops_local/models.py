from django.db import models


class LocalScan(models.Model):
    started = models.DateTimeField(auto_now_add=True)
    subnet = models.CharField(max_length=32, blank=True)
    self_ip = models.CharField(max_length=64, blank=True)
    gateway = models.CharField(max_length=64, blank=True)
    mac = models.CharField(max_length=32, blank=True)
    note = models.CharField(max_length=200, blank=True)
    finished = models.BooleanField(default=False)

    class Meta:
        ordering = ["-started"]
        verbose_name = "فحص شبكة محلية"

    @property
    def device_count(self):
        return self.devices.count()

    @property
    def exposed_count(self):
        return Finding.objects.filter(device__scan=self, state="exposed").count()


class Device(models.Model):
    scan = models.ForeignKey(LocalScan, related_name="devices", on_delete=models.CASCADE)
    ip = models.CharField(max_length=64)
    name = models.CharField(max_length=120, blank=True)
    model_name = models.CharField(max_length=120, blank=True)
    vendor = models.CharField(max_length=80, blank=True)
    mac = models.CharField(max_length=32, blank=True)
    server = models.CharField(max_length=160, blank=True)
    ports = models.JSONField(default=list)
    services = models.JSONField(default=list)
    discovered_by = models.JSONField(default=list)

    class Meta:
        ordering = ["ip"]
        verbose_name = "جهاز"

    @property
    def headline(self):
        return self.name or self.model_name or self.vendor or "جهاز"

    @property
    def exposed(self):
        return self.findings.filter(state="exposed").count()

    @property
    def web_port(self):
        for p in self.ports or []:
            if p in (80, 443, 8000, 8080, 8088, 8081, 8443, 8888, 9000, 5000, 5001, 7547):
                return p
        return None


class Finding(models.Model):
    STATES = [("exposed", "مكشوف"), ("protected", "محمي"),
              ("warning", "تحذير"), ("unavailable", "غير متاح")]
    device = models.ForeignKey(Device, related_name="findings", on_delete=models.CASCADE)
    check_id = models.CharField(max_length=16)
    title = models.CharField(max_length=200)
    state = models.CharField(max_length=16, choices=STATES, default="unavailable")
    detail = models.TextField(blank=True)
    evidence = models.TextField(blank=True)
    created = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-created"]


class KevMatch(models.Model):
    device = models.ForeignKey(Device, related_name="kev_matches", on_delete=models.CASCADE)
    cve = models.CharField(max_length=32)
    vendor = models.CharField(max_length=80, blank=True)
    product = models.CharField(max_length=160, blank=True)
    name = models.CharField(max_length=300, blank=True)
    date_added = models.CharField(max_length=20, blank=True)
    ransomware = models.CharField(max_length=20, blank=True)
    epss = models.FloatField(null=True, blank=True)
    product_match = models.BooleanField(default=False)

    class Meta:
        ordering = ["-date_added"]
