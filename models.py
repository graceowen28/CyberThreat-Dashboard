from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()

class Threat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(50))
    threat_type = db.Column(db.String(50))
    risk_score = db.Column(db.Integer)
    description = db.Column(db.String(500))
    source = db.Column(db.String(100))

    # NEW: Separated Fields
    origin = db.Column(db.String(50))        # Where it comes from (For Map)
    target_country = db.Column(db.String(50)) # Who it targets (For Filter)

    target_sector = db.Column(db.String(50))
    report_url = db.Column(db.String(200))
    remediation_url = db.Column(db.String(200))
    is_saved = db.Column(db.Boolean, default=False)

    def get_business_impact(self):
        if "ransomware" in self.threat_type.lower(): return "Stops Operations"
        if "phishing" in self.threat_type.lower(): return "Credential Theft"
        if "botnet" in self.threat_type.lower(): return "Network Slowdown"
        return "General Risk"

class Settings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    company_name = db.Column(db.String(100), default="Guest User")
    email = db.Column(db.String(100), default="")
    sme_type = db.Column(db.String(50), default="All")
    country = db.Column(db.String(50), default="UK") # This is the User's Location
    alerts_enabled = db.Column(db.Boolean, default=False)