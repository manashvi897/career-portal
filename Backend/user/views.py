from django.http import HttpResponse, JsonResponse
from django.views.decorators.csrf import csrf_exempt
from django.contrib.auth.hashers import make_password, check_password
from datetime import datetime, timedelta
import json, jwt

from .models import User

SECRET_KEY = "mysecretkey"


def generate_token(username):
    payload = {
        "username": username,
        "exp": datetime.utcnow() + timedelta(hours=1)
    }
    token = jwt.encode(payload, SECRET_KEY, algorithm="HS256")
    return token


@csrf_exempt
def registration(request):
    if request.method == 'POST':
        data = json.loads(request.body.decode('utf-8'))

        username = data.get('username')
        email = data.get('email')
        password = data.get('password')

        if not username or not email or not password:
            return JsonResponse({
                'message': 'All fields are required',
                'success': False
            }, status=400)

        if User.objects.filter(username=username).exists():
            return JsonResponse({
                "message": "User already exists",
                "success": False
            }, status=400)

        user = User(
            username=username,
            email=email,
            password=make_password(password)
        )
        user.save()

        return JsonResponse({
            "message": "User created successfully",
            "success": True
        }, status=201)

    return JsonResponse({
        "message": "Method not allowed"
    }, status=405)


@csrf_exempt
def login(request):
    if request.method == 'POST':
        data = json.loads(request.body.decode('utf-8'))
        username = data.get('username')
        password = data.get('password')

        if not username or not password:
            return JsonResponse({
                "message": "All fields are required",
                "success": False
            }, status=400)

        try:
            user = User.objects.get(username=username)
        except User.DoesNotExist:
            return JsonResponse({
                "message": "Invalid username or password",
                "success": False
            }, status=400)

        if check_password(password, user.password):
            token = generate_token(username)
            return JsonResponse({
                "token": token,
                "success": True
            })

        return JsonResponse({
            "message": "Invalid password",
            "success": False
        }, status=400)

    return JsonResponse({
        "message": "Method not allowed",
        "success": False
    }, status=405)


def dashboard(request):
    token = request.headers.get('Authorization')

    if not token:
        return JsonResponse({
            "message": "Token missing",
            "success": False
        }, status=401)

    try:
        decoded = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return JsonResponse({
            "message": f"Welcome {decoded['username']}",
            "success": True
        })
    except jwt.ExpiredSignatureError:
        return JsonResponse({"message": "Token expired"}, status=401)
    except jwt.InvalidTokenError:
        return JsonResponse({"message": "Invalid token"}, status=401)
