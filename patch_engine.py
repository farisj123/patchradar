"""PatchRadar AI compliance engine. Copyright (c) 2026 Faris Ali Javed."""

def assess(os_name="", days_since_patch=0, missing_critical=0, missing_important=0,
           encryption=True, antivirus=True, firewall=True, admin_user=False, internet_facing=False):
    try: days=max(0,int(days_since_patch))
    except Exception: days=0
    try: crit=max(0,int(missing_critical))
    except Exception: crit=0
    try: imp=max(0,int(missing_important))
    except Exception: imp=0
    risk=5; reasons=[]; actions=[]
    if crit:
        risk+=min(45,crit*15); reasons.append(f"{crit} critical security update(s) missing")
        actions.append("Install critical security updates first, then restart if required")
    if imp:
        risk+=min(20,imp*4); reasons.append(f"{imp} important update(s) missing")
        actions.append("Schedule important updates in the next maintenance window")
    if days>90:
        risk+=25; reasons.append(f"No patch check for {days} days — over 90 days")
        actions.append("Run an urgent patch scan and confirm last successful check-in")
    elif days>30:
        risk+=15; reasons.append(f"No patch check for {days} days — over 30 days")
        actions.append("Bring device online and run patch scan")
    elif days>14:
        risk+=7; reasons.append(f"Patch check is {days} days old")
    if not encryption:
        risk+=18; reasons.append("Disk encryption is off"); actions.append("Enable BitLocker/FileVault disk encryption")
    if not antivirus:
        risk+=18; reasons.append("Antivirus/EDR protection is off or missing"); actions.append("Install or repair antivirus/EDR and run a full scan")
    if not firewall:
        risk+=10; reasons.append("Firewall is off"); actions.append("Turn the host firewall on")
    if admin_user:
        risk+=8; reasons.append("Daily use with local admin rights"); actions.append("Remove daily local admin rights; use least privilege")
    if internet_facing:
        risk+=12; reasons.append("Internet-facing device — higher exposure"); actions.append("Prioritise patching and review exposed services")
    os_low=(os_name or "").lower()
    if any(x in os_low for x in ("windows 7","windows 8","server 2012","macos 10","ubuntu 18")):
        risk+=20; reasons.append("Operating system may be out of support"); actions.append("Plan OS upgrade or replacement — unsupported OS risk")
    risk=min(100,risk)
    if not reasons:
        reasons.append("Patched recently with core protections on"); actions.append("Keep automatic updates on and recheck weekly")
    level="Critical" if risk>=75 else "High" if risk>=50 else "Medium" if risk>=25 else "Low"
    compliant = risk<25 and crit==0 and encryption and antivirus
    sla_days = 1 if level=="Critical" else 3 if level=="High" else 7 if level=="Medium" else 30
    return {"risk":risk,"risk_level":level,"compliant":compliant,"reasons":reasons,"actions":actions,
            "sla_days":sla_days,
            "explanation":f"{level} risk ({risk}/100). "+"; ".join(reasons)+f". Remediate within {sla_days} day(s)."}
