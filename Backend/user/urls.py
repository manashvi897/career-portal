 
from django.urls import path
from .views import registration, login, dashboard

urlpatterns = [
    
    path('login/', login ),
     path('registration/', registration ),
      path('dashboard/', dashboard)
    
]