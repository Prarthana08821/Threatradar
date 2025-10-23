import json
import random
import datetime
import requests
from threading import Lock
from django.shortcuts import render
from django.http import JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.views.decorators.http import require_GET
from django.db.models import Sum
from .models import TrafficLog

# ------------------------------------------
# GLOBAL CONFIG
# ------------------------------------------
CACHE_TTL = 30
CURRENT_THREATS = []
THREATS_LOCK = Lock()


# ------------------------------------------
# HELPER FUNCTIONS
# ------------------------------------------
def _geo_for_ip(ip):
    """Return geo info for an IP using free API"""
    try:
        r = requests.get(f"http://ip-api.com/json/{ip}", timeout=5)
        if r.status_code == 200:
            j = r.json()
            if j.get("status") == "success":
                return {
                    "country": j.get("country"),
                    "countryCode": j.get("countryCode"),
                    "lat": j.get("lat"),
                    "lon": j.get("lon"),
                    "city": j.get("city"),
                    "asn": j.get("as"),
                }
    except Exception:
        pass
    return {"country": None, "lat": None, "lon": None, "city": None, "asn": None}


def enrich_country(ip_address):
    """Simple GeoIP lookup"""
    try:
        response = requests.get(f"https://ipapi.co/{ip_address}/json/")
        data = response.json()
        return data.get("country_name", "Unknown")
    except:
        return "Unknown"

def dashboard_page(request):
    return render(request, 'dashboard.html')

def threats_page(request):
    return render(request, 'threats.html')

def metrics_page(request):
    return render(request, 'metrics.html')

# (Optional API)
from django.http import JsonResponse
def threats_api(request):
    data = {"status": "ok"}  # replace with real data later
    return JsonResponse(data)

# ------------------------------------------
# PAGE VIEWS
# ------------------------------------------
def dashboard(request):
    return render(request, "dashboard/dashboard.html")


def threats(request):
    active_threats = [
        {"name": "Malware Attack", "severity": "High", "time_detected": "10:30:21"},
        {"name": "Phishing Attempt", "severity": "Medium", "time_detected": "11:05:10"},
        {"name": "Unauthorized Access", "severity": "Critical", "time_detected": "12:20:45"},
    ]
    return render(request, "dashboard/threats.html", {"active_threats": active_threats})


def metrics(request):
    return render(request, "dashboard/metrics.html")


# ------------------------------------------
# DASHBOARD DATA ENDPOINTS
# ------------------------------------------
def dashboard_data(request):
    """Return dummy overview & traffic data"""
    countries = ["USA", "India", "Germany", "France", "Japan", "Brazil", "UK"]
    traffic_labels = [f"{i}:00" for i in range(10)]
    traffic_data = [random.randint(50, 200) for _ in range(10)]
    flagged_bytes = random.randint(500, 5000)

    active_connections = [
        {"ip": "192.168.1.45", "country": "India", "lat": 20.5937, "lng": 78.9629},
        {"ip": "172.217.5.110", "country": "USA", "lat": 37.0902, "lng": -95.7129},
        {"ip": "91.198.174.192", "country": "Germany", "lat": 51.1657, "lng": 10.4515},
    ]

    data = {
        "total_packets": sum(traffic_data),
        "suspicious_alerts": random.randint(5, 50),
        "top_country": random.choice(countries),
        "most_used_app": random.choice(["YouTube", "Zoom", "Teams", "Slack"]),
        "flagged_bytes": flagged_bytes,
        "traffic_labels": traffic_labels,
        "traffic_data": traffic_data,
        "active_connections": active_connections,
    }
    return JsonResponse(data)


def traffic_overview(request):
    """Return real-time traffic summary including points and flagged bytes"""
    logs = TrafficLog.objects.all()
    country_data = {}
    total_bytes = 0
    flagged_bytes = 0
    points = []

    for log in logs:
        bytes_val = getattr(log, "bytes_transferred", getattr(log, "bytes", 0))
        total_bytes += bytes_val
        if getattr(log, "is_flagged", getattr(log, "is_suspicious", False)):
            flagged_bytes += bytes_val

        ip_for_geo = getattr(log, "source_ip", getattr(log, "ip", None))
        geo = _geo_for_ip(ip_for_geo) if ip_for_geo else {"country": "Unknown", "lat": None, "lon": None}

        country = geo.get("country") or "Unknown"
        if country not in country_data:
            country_data[country] = {"total_bytes": 0, "flagged_bytes": 0}
        country_data[country]["total_bytes"] += bytes_val
        if getattr(log, "is_flagged", getattr(log, "is_suspicious", False)):
            country_data[country]["flagged_bytes"] += bytes_val

        points.append({
            "lat": geo.get("lat") or getattr(log, "latitude", None),
            "lon": geo.get("lon") or getattr(log, "longitude", None),
            "bytes": bytes_val,
            "flagged": getattr(log, "is_flagged", getattr(log, "is_suspicious", False)),
            "dest_lat": getattr(log, "dest_latitude", None),
            "dest_lon": getattr(log, "dest_longitude", None)
        })

    return JsonResponse({
        "total_bytes": total_bytes,
        "flagged_bytes": flagged_bytes,
        "country_data": country_data,
        "points": points
    })


@csrf_exempt
def update_threats(request):
    if request.method == "POST":
        try:
            data = json.loads(request.body)
            threats = data.get("threats", [])
            global CURRENT_THREATS
            with THREATS_LOCK:
                CURRENT_THREATS = threats
            return JsonResponse({"status": "ok"})
        except json.JSONDecodeError:
            return JsonResponse({"error": "Invalid JSON"}, status=400)
    return JsonResponse({"error": "Invalid request"}, status=400)


# ------------------------------------------
# MAP DATA
# ------------------------------------------
def map_data(request):
    """Return traffic summary per country"""
    data = TrafficLog.objects.values('country').annotate(
        total_bytes=Sum('bytes_transferred'),
        flagged_bytes=Sum('bytes_transferred', filter=TrafficLog.objects.filter(is_suspicious=True))
    ).order_by('-total_bytes')

    result = []
    for entry in data:
        country = entry.get('country') or "Unknown"
        geo = _geo_for_ip(country) if country and '.' in country else {"lat": None, "lon": None}
        result.append({
            "country": country,
            "lat": geo.get("lat"),
            "lon": geo.get("lon"),
            "total_bytes": entry.get("total_bytes"),
            "flagged_bytes": entry.get("flagged_bytes") or 0
        })
    return JsonResponse(result, safe=False)


# ------------------------------------------
# LIVE THREATS
# ------------------------------------------
@require_GET
def live_threats(request):
    recent_logs = TrafficLog.objects.order_by('-id')[:50]
    threats = []
    for log in recent_logs:
        if log.bytes_transferred > 100000 and log.country != "Local":
            threats.append({
                "source_ip": log.source_ip,
                "dest_ip": log.dest_ip,
                "country": log.country,
                "bytes": log.bytes_transferred,
                "application": log.application,
                "timestamp": log.timestamp.isoformat(),
            })
    return JsonResponse({"threats": threats})


# ------------------------------------------
# ANALYTICS / BANDWIDTH
# ------------------------------------------
@require_GET
def traffic_stats(request):
    stats = {}
    logs = TrafficLog.objects.all()
    for log in logs:
        if log.application not in stats:
            stats[log.application] = {"bytes": 0, "count": 0}
        stats[log.application]["bytes"] += log.bytes_transferred
        stats[log.application]["count"] += 1
    return JsonResponse({"stats": stats})


def bandwidth_usage(request):
    data = TrafficLog.objects.values('application').annotate(total_bytes=Sum('bytes_transferred'))
    return JsonResponse(list(data), safe=False)


def recent_threats(request):
    threats = TrafficLog.objects.filter(is_suspicious=True).order_by('-id')[:50]
    data = [{"source": t.source_ip, "destination": t.dest_ip, "country": t.country,
             "bytes": t.bytes_transferred, "protocol": t.application, "app": t.application,
             "timestamp": t.id} for t in threats]
    return JsonResponse(data, safe=False)


def analytics_data(request):
    app_stats = TrafficLog.objects.values('application').annotate(total_bytes=Sum('bytes_transferred'))
    country_stats = TrafficLog.objects.values('country').annotate(total_bytes=Sum('bytes_transferred'))
    return JsonResponse({"app_stats": list(app_stats), "country_stats": list(country_stats)})


# ------------------------------------------
# SIMPLE UTILITY ENDPOINTS
# ------------------------------------------
def ip_info_api(request):
    data = {"ip": request.META.get("REMOTE_ADDR", ""), "info": "Sample response"}
    return JsonResponse(data)


def live_ip_data(request):
    data = {"ip": request.META.get("REMOTE_ADDR", ""), "status": "live data placeholder"}
    return JsonResponse(data)


def traffic_logs_api(request):
    logs = TrafficLog.objects.all().order_by('-id')[:10]
    data = [{"source_ip": log.source_ip, "dest_ip": log.dest_ip, "bytes_transferred": log.bytes_transferred,
             "application": log.application, "country": log.country, "timestamp": log.timestamp.isoformat()} for log in logs]
    return JsonResponse(data, safe=False)


def traffic_pattern_api(request):
    pattern = TrafficLog.objects.values('application').annotate(total_bytes=Sum('bytes_transferred'))
    return JsonResponse(list(pattern), safe=False)


def map_data_api(request):
    data = TrafficLog.objects.values('country').annotate(total_bytes=Sum('bytes_transferred'))
    return JsonResponse(list(data), safe=False)


def ai_chatbot(request):
    user_message = request.GET.get("message", "")
    response = {"user_message": user_message, "bot_response": f"Echo: {user_message}"}
    return JsonResponse(response)


def traffic_data(request):
    data = {
        "traffic_labels": [f"{i}:00" for i in range(10)],
        "traffic_data": [random.randint(50, 200) for _ in range(10)],
        "suspicious_alerts": random.randint(0, 5),
        "active_connections": [
            {"ip": "192.168.0.1", "country": "India", "lat": 20.5937, "lng": 78.9629},
            {"ip": "8.8.8.8", "country": "USA", "lat": 37.0902, "lng": -95.7129},
        ],
        "recent_logs": [
            {"source": "192.168.0.1", "destination": "8.8.8.8", "country": "USA", "bytes": 30512, "protocol": "HTTP", "time": "12:59:07 pm"},
            {"source": "192.168.0.29", "destination": "1.1.1.1", "country": "India", "bytes": 22410, "protocol": "HTTPS", "time": "12:59:07 pm"},
        ]
    }
    return JsonResponse(data)


from django.http import JsonResponse

def threats_api(request):
    # Mock real-time data — you can later replace this with your real detection logic or DB
    sample_ips = ["192.168.0.12", "10.0.0.7", "172.16.4.20", "203.0.113.8", "8.8.8.8"]
    threat_types = ["Malware", "DDoS", "Phishing", "Ransomware", "Brute Force"]
    severities = ["Low", "Medium", "High"]

    # generate random number of threats each refresh
    threats = []
    for _ in range(random.randint(2, 8)):
        threats.append({
            "ip": random.choice(sample_ips),
            "type": random.choice(threat_types),
            "severity": random.choice(severities),
        })

    return JsonResponse(threats, safe=False)