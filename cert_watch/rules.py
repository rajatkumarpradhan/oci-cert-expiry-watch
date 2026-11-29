"""CEW rules over a certificate inventory (simulated inputs).

Thresholds: expired = CRITICAL, <= 14 days = HIGH, <= 30 days = MEDIUM.
A cert that renews automatically is not flagged for expiry, but a cert with
no attachments is LOW noise either way.
"""

HIGH_DAYS = 14
MEDIUM_DAYS = 30
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


class Finding:
    def __init__(self, rule, severity, message):
        self.rule = rule
        self.severity = severity
        self.message = message

    def line(self):
        return "[%-8s] %s %s" % (self.severity, self.rule, self.message)


def audit(doc):
    today = doc["today"]
    findings = []

    for c in doc["certs"]:
        days = (c["not_after"] - today).days
        name = c["name"]
        if not c["attached_to"]:
            findings.append(Finding("CEW005", "LOW",
                "cert '%s' is not attached to any listener or load balancer; "
                "it is inventory noise" % name))
            continue
        if c["renews_automatically"]:
            continue  # managed renewal handles expiry
        attached = ", ".join(c["attached_to"])
        if days < 0:
            findings.append(Finding("CEW001", "CRITICAL",
                "cert '%s' expired %d day(s) ago and is still attached to "
                "%s; clients are failing now" % (name, -days, attached)))
        elif days <= HIGH_DAYS:
            findings.append(Finding("CEW002", "HIGH",
                "cert '%s' expires in %d day(s) on %s and does not renew "
                "automatically; attached to %s"
                % (name, days, c["not_after"].isoformat(), attached)))
        elif days <= MEDIUM_DAYS:
            findings.append(Finding("CEW003", "MEDIUM",
                "cert '%s' expires in %d day(s) on %s; plan renewal for %s"
                % (name, days, c["not_after"].isoformat(), attached)))

    expiring = [c for c in doc["certs"]
                if c["attached_to"] and not c["renews_automatically"]
                and 0 <= (c["not_after"] - today).days <= MEDIUM_DAYS]
    if expiring and not doc.get("expiry_alarm_wired", False):
        findings.append(Finding("CEW004", "MEDIUM",
            "%d cert(s) expire within %d days but no expiry alarm is wired; "
            "nobody gets paged before the outage"
            % (len(expiring), MEDIUM_DAYS)))

    order = lambda f: SEV_ORDER.get(f.severity, 9)
    return sorted(findings, key=order)
