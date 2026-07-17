from django.contrib import admin
from django.urls import path
from dashboard import views

urlpatterns = [
    path('admin/', admin.site.urls), 
    path('', views.index, name='index'),
    path('scan/', views.scan_network, name='scan_network'),
    path('scan_ports/', views.scan_ports_kali, name='scan_ports'),
    path('audit_web/', views.audit_web_kali, name='audit_web'),
    path('dir_enum/', views.dir_enum_kali, name='dir_enum'),
    path('msf_search/', views.msf_search_kali, name='msf_search'),
    path('generate_payload/', views.generate_payload_kali, name='generate_payload'),
    path('start_listener/', views.start_listener_kali, name='start_listener'),
    path('get_terminal_output/', views.get_terminal_output, name='get_terminal_output'),
    path('send_terminal_command/', views.send_terminal_command, name='send_terminal_command'),
    path('stop_listener/', views.stop_listener, name='stop_listener'),
    path('get_kali_ip/', views.get_kali_ip_kali, name='get_kali_ip'),
    path('check_firewall/', views.check_firewall_kali, name='check_firewall'),
    path('check_port/', views.check_kali_port, name='check_port'),
]
