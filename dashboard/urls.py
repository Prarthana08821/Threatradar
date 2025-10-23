from django.urls import path
from . import views

urlpatterns = [
    # -------------------------------
    # PAGE VIEWS
    # -------------------------------
    path('', views.dashboard, name='dashboard'),
    path('dashboard.html', views.dashboard, name='dashboard_html'),

    path('threat.html', views.threats, name='threat_html'),  # new line
    path('threats.html', views.threats, name='threats_html'),
    path('threats/', views.threats, name='threats'),


    path('metrics/', views.metrics, name='metrics'),
    path('metrics.html', views.metrics, name='metrics_html'),

    # -------------------------------
    # AJAX / API ENDPOINTS
    # -------------------------------
    path('api/dashboard/', views.dashboard_data, name='dashboard_data'),
    path('api/traffic/', views.traffic_data, name='traffic_data'),
    path('api/get-traffic/', views.traffic_data, name='get_traffic_data'),

    path('api/update-threats/', views.update_threats, name='update_threats'),
    path('api/live-threats/', views.live_threats, name='live_threats'),

    path('api/bandwidth-usage/', views.bandwidth_usage, name='bandwidth_usage'),
    path('api/recent-threats/', views.recent_threats, name='recent_threats'),
    path('api/analytics-data/', views.analytics_data, name='analytics_data'),
    path('api/map-data/', views.map_data, name='map_data'),
    path('api/traffic-stats/', views.traffic_stats, name='traffic_stats'),

    path('api/ip-info/', views.ip_info_api, name='ip_info_api'),
    path('api/live-ip-data/', views.live_ip_data, name='live_ip_data'),
    path('api/traffic-logs/', views.traffic_logs_api, name='traffic_logs_api'),
    path('api/traffic-pattern/', views.traffic_pattern_api, name='traffic_pattern_api'),
    path('api/map-data-api/', views.map_data_api, name='map_data_api'),
    path('api/ai-chatbot/', views.ai_chatbot, name='ai_chatbot'),
    path('api/threats/', views.threats_api, name='threats_api'),

]
