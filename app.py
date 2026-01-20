import os
from flask import Flask, render_template, jsonify, request, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from datetime import datetime
from utils.aggregator import AggregatorService

app = Flask(__name__)

# --- CONFIGURATION ---
BASE_DIR = os.path.abspath(os.path.dirname(__file__))
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///' + os.path.join(BASE_DIR, 'threats.db')
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)

# --- DATABASE MODELS ---
class Threat(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    ip_address = db.Column(db.String(100))
    threat_type = db.Column(db.String(50))
    risk_score = db.Column(db.Integer)
    score_breakdown = db.Column(db.String(200))

    origin = db.Column(db.String(50))
    target_country = db.Column(db.String(50))
    affected_sector = db.Column(db.String(50))

    desc = db.Column(db.String(500))
    report_url = db.Column(db.String(200))
    remediation_url = db.Column(db.String(200))

    status = db.Column(db.String(20), default="Active")
    date_added = db.Column(db.DateTime, default=datetime.utcnow)
    date_resolved = db.Column(db.DateTime, nullable=True)

class Settings(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    company_name = db.Column(db.String(100), default="User")
    sector = db.Column(db.String(50), default="General")
    country = db.Column(db.String(50), default="Global")

# --- SCORING LOGIC ---
def calculate_threat_score(threat, user_sector, user_country):
    base_score = 30
    breakdown = "Base(30)"

    # demo 2
    t_type = str(threat.threat_type or "Unknown").lower()
    if "ransomware" in t_type or "code exec" in t_type:
        base_score += 35
        breakdown += " + Critical(35)"
    elif "sql" in t_type or "privilege" in t_type:
        base_score += 25
        breakdown += " + High(25)"
    elif "botnet" in t_type:
        base_score += 15
        breakdown += " + Botnet(15)"
    else:
        base_score += 10
        breakdown += " + Std(10)"

    threat_sector = str(threat.affected_sector or "General")
    if user_sector.lower() in threat_sector.lower() and threat_sector != "General":
        base_score += 20
        breakdown += f" + {threat_sector}(20)"
    elif threat_sector == "General":
        base_score += 5
        breakdown += " + Gen(5)"

    threat_loc = str(threat.target_country or "Global")
    if user_country != "Global" and user_country in threat_loc:
        base_score += 10
        breakdown += f" + Loc({user_country})(10)"
    elif "Global" in threat_loc:
        base_score += 5
        breakdown += " + Global(5)"

    return min(100, base_score), breakdown

# --- ROUTES ---

@app.route('/')
def dashboard():
    with app.app_context():
        db.create_all()
        if not Settings.query.first():
            db.session.add(Settings())
            db.session.commit()

    threats = Threat.query.filter_by(status="Active").order_by(Threat.risk_score.desc()).all()
    settings = Settings.query.first()
    return render_template('dashboard.html', threats=threats, settings=settings)

@app.route('/history')
def history_page():
    threats = Threat.query.filter_by(status="Resolved").order_by(Threat.date_resolved.desc()).all()
    return render_template('history.html', threats=threats)

@app.route('/guide')
def guide_page():
    return render_template('guide.html')

@app.route('/report')
def report_page():
    threats = Threat.query.filter_by(status="Active").order_by(Threat.risk_score.desc()).all()
    settings = Settings.query.first()
    critical_count = len([t for t in threats if t.risk_score >= 80])
    high_count = len([t for t in threats if 50 <= t.risk_score < 80])
    return render_template('report.html', threats=threats, settings=settings,
                           date=datetime.now().strftime("%Y-%m-%d"),
                           crit=critical_count, high=high_count)

@app.route('/settings', methods=['GET', 'POST'])
def settings_page():
    settings = Settings.query.first()
    if request.method == 'POST':
        settings.company_name = request.form.get('company_name')
        settings.sector = request.form.get('sector')
        settings.country = request.form.get('country')
        db.session.commit()

        active_threats = Threat.query.filter_by(status="Active").all()
        for t in active_threats:
            new_score, new_breakdown = calculate_threat_score(t, settings.sector, settings.country)
            t.risk_score = new_score
            t.score_breakdown = new_breakdown
        db.session.commit()
        return redirect(url_for('dashboard'))
    return render_template('settings.html', settings=settings)

@app.route('/api/refresh', methods=['POST'])
def refresh_data():
    try:
        service = AggregatorService()
        raw_data = service.fetch_data()

        settings = Settings.query.first()
        user_sector = settings.sector.lower() if settings else "general"
        user_country = settings.country if settings else "Global"

        db.session.query(Threat).filter_by(status="Active").delete()

#demo 4
        sector_keywords = {
            "finance": ["bank", "swift", "crypto", "money", "payment", "card"],
            "healthcare": ["medical", "hospital", "patient", "nhs", "health", "care"],
            "energy": ["grid", "oil", "gas", "scada", "electric", "pipeline"],
            "education": ["student", "university", "school", "learning", "academic"],
            "retail": ["shop", "store", "commerce", "pos", "sales", "customer", "adobe", "magento"],
            "technology": ["server", "cloud", "software", "app", "microsoft", "linux", "database", "oracle", "cisco", "apple", "android"]
        }

        count = 0
        for item in raw_data:
            desc = item.get('desc', '').lower()
            inferred_sector = "General"
            for sector, keywords in sector_keywords.items():
                if any(k in desc for k in keywords):
                    inferred_sector = sector.capitalize()
                    break

            raw_target_loc = item.get('raw_target', 'Global')
            temp_threat = Threat(
                threat_type=item.get('type'),
                affected_sector=inferred_sector,
                target_country=raw_target_loc
            )
            score, breakdown = calculate_threat_score(temp_threat, settings.sector, user_country)

#demo 5
            # --- STRICT LINK LOGIC (FIXED) ---
            t_type = str(item.get('type', 'Unknown')).lower()

            # Default fallback
            fix_link = "https://www.ncsc.gov.uk/section/advice-guidance/all-topics"

            # 1. RCE
            if "remote code" in t_type or "rce" in t_type:
                fix_link = "https://www.crowdstrike.com/en-gb/cybersecurity-101/cyberattacks/remote-code-execution/"

            # 2. Privilege Escalation
            elif "privilege" in t_type or "escalation" in t_type:
                fix_link = "https://www.crowdstrike.com/en-gb/cybersecurity-101/cyberattacks/privilege-escalation/"

            # 3. Buffer Overflow
            elif "buffer overflow" in t_type:
                fix_link = "https://www.fortinet.com/uk/resources/cyberglossary/buffer-overflow"

            # 4. DDoS / DoS
            elif "denial" in t_type or "dos" in t_type:
                fix_link = "https://www.ncsc.gov.uk/collection/denial-service-dos-guidance-collection"

            # 5. Phishing
            elif "phishing" in t_type:
                fix_link = "https://www.ncsc.gov.uk/section/respond-recover/phishing"

            # 6. Ransomware
            elif "ransomware" in t_type:
                fix_link = "https://www.ncsc.gov.uk/section/respond-recover/sole-ransomware-attack"

            # 7. Vulnerability (General CVEs) - MUST COME AFTER SPECIFIC TYPES
            elif "vulnerability" in t_type or "exploit" in t_type:
                fix_link = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"

            # 8. Botnet (Default)
            elif "botnet" in t_type:
                fix_link = "https://www.cisa.gov/shields-up"

            t = Threat(
                ip_address=item.get('indicator'),
                threat_type=item.get('type', 'Unknown'),
                risk_score=score,
                score_breakdown=breakdown,
                origin="Global",
                target_country=raw_target_loc,
                affected_sector=inferred_sector,
                desc=item.get('desc'),
                report_url=item.get('link'),
                remediation_url=fix_link,
                status="Active"
            )
            db.session.add(t)
            count += 1

        db.session.commit()
        return jsonify({"status": "success", "count": count})

    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/resolve/<int:id>')
def resolve_threat(id):
    t = db.session.get(Threat, id)
    if t:
        t.status = "Resolved"
        t.date_resolved = datetime.utcnow()
        db.session.commit()
    return jsonify({"status": "success"})

@app.route('/api/unresolve/<int:id>')
def unresolve_threat(id):
    t = db.session.get(Threat, id)
    if t:
        t.status = "Active"
        t.date_resolved = None
        db.session.commit()
    return jsonify({"status": "success"})

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5001)