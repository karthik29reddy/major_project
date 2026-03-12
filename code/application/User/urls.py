from django.urls import path
from User.views import *

urlpatterns = [
    path('userhome/', userhome, name='userhome'),
    path('user_prediction/', user_prediction, name='user_prediction'),
    path('graphs/', graphs, name='graphs'),
    path('phishingg/', phishingg, name='phishingg'),
    path('prediction/', prediction, name='prediction'),

]