import joblib
import numpy as np
from django.shortcuts import render
from .models import UserPrediction
from flask import Flask, request, jsonify, render_template_string
import re
import pandas as pd
from urllib.parse import urlparse
from tensorflow.keras.models import load_model

FEATURES = [
    'arp_hw_size', 'dns_qry_name', 'dns_qry_qu', 'http_response',
    'icmp_seq_le', 'mqtt_conflag_cleansess', 'mqtt_hdrflags',
    'mqtt_topic_len', 'tcp_ack', 'tcp_ack_raw', 'tcp_checksum',
    'tcp_connection_fin', 'tcp_connection_rst', 'tcp_connection_synack',
    'tcp_len', 'udp_stream', 'udp_time_delta'
]

# Create your views here.
def userhome(request):
    user = request.user
    return render(request, 'User/userhome.html', {'user':user})

def user_prediction(request):
    context = {}

    if request.method == 'POST':
        try:
            # Extract and convert form data to float
            input_data = [float(request.POST.get(field)) for field in FEATURES]
            input_array = np.array(input_data).reshape(1, -1)

            # Load the model
            model_path = r'Model\models\binary.sav'
            model = joblib.load(model_path)

            # Perform prediction
            prediction = model.predict(input_array)[0]
                        # Map prediction to human-readable label
            prediction_label = 'Normal' if prediction == 0 else 'Attack Detected'

            # Save to database
            prediction_record = UserPrediction.objects.create(
                **{field: input_data[i] for i, field in enumerate(FEATURES)},
                prediction_result=str(prediction)
            )

            context['prediction'] = prediction_label
            context['success'] = True

        except Exception as e:
            context['error'] = f"Prediction failed: {e}"

    return render(request, 'User/user_prediction.html', context)

def graphs(request):
    context = {}
    context['graph_images'] = [
        'outputs/o1.png',
        'outputs/o2.png',
        'outputs/o3.png',
        'outputs/o4.png',
        'outputs/o5.png'
    ]

    return render(request, 'User/graphs.html', context)
def phishingg(request):
    return render(request, 'User/phishing.html')
from django.shortcuts import render
from django.http import JsonResponse
import re
import pandas as pd
from urllib.parse import urlparse


# Load your trained model once at module import
model = load_model('User/final_url_model.h5')

# ----- Feature-extraction helpers -----
def has_ip(url: str) -> int:
    ip_pattern = (
        r'((25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}'
        r'(25[0-5]|2[0-4]\d|[01]?\d\d?)'
    )
    return int(bool(re.search(ip_pattern, url)))

def digit_count(url: str) -> int:
    return sum(ch.isnumeric() for ch in url)

def letter_count(url: str) -> int:
    return sum(ch.isalpha() for ch in url)

def no_of_dir(url: str) -> int:
    return urlparse(url).path.count('/')

def fd_length(url: str) -> int:
    parts = urlparse(url).path.split('/')
    return len(parts[1]) if len(parts) > 1 else 0

# Columns and order must match training
FEATURE_COLUMNS = [
    'hostname_length','path_length','fd_length',
    'count-','count@','count?','count%','count.','count=',
    'count-http','count-https','count-www',
    'count-digits','count-letters','count_dir','use_of_ip'
]

def extract_features(url: str) -> pd.DataFrame:
    feats = {
        'hostname_length': len(urlparse(url).netloc),
        'path_length':     len(urlparse(url).path),
        'fd_length':       fd_length(url),
        'count-':          url.count('-'),
        'count@':          url.count('@'),
        'count?':          url.count('?'),
        'count%':          url.count('%'),
        'count.':          url.count('.'),
        'count=':          url.count('='),
        'count-http':      url.count('http'),
        'count-https':     url.count('https'),
        'count-www':       url.count('www'),
        'count-digits':    digit_count(url),
        'count-letters':   letter_count(url),
        'count_dir':       no_of_dir(url),
        'use_of_ip':       has_ip(url)
    }
    return pd.DataFrame([feats], columns=FEATURE_COLUMNS)

# ----- Prediction helper -----
def predict_url(url: str, threshold: float = 0.5) -> str:
    """
    Returns 'Phishing' if predicted probability > threshold,
    else 'Non Phishing'.
    """
    Xnew = extract_features(url)
    prob = model.predict(Xnew.values)[0, 0]
    return 'Phishing' if prob > threshold else 'Non Phishing'

# ----- Django view -----

def prediction(request):
    """
    Handles GET to show form, POST to predict URL.
    If AJAX/JSON, returns JsonResponse.
    """
    result = None
    url = ''

    if request.method == 'POST':
        url = request.POST.get('url') or ''
        # JSON fallback
        if not url and request.content_type == 'application/json':
            data = request.body.decode('utf-8')
            import json
            payload = json.loads(data or '{}')
            url = payload.get('url', '')

        if url:
            result = predict_url(url)
        else:
            return JsonResponse({'error': 'No URL provided'}, status=400)

        # Return JSON if requested
        if request.headers.get('x-requested-with') == 'XMLHttpRequest' or request.content_type == 'application/json':
            return JsonResponse({'url': url, 'prediction': result})

    # Render HTML form with optional result
    return render(request, 'User/phishing.html', {
        'url': url,
        'result': result
    })
