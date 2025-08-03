from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, send_file,make_response
import os
import json
from datetime import datetime, timedelta
import random
import secrets
from bson.son import SON
from bson.son import SON
from pymongo import MongoClient
from bson.objectid import ObjectId
from security_checks import analyze_payload_with_database_rules, create_default_security_rules, is_ip_blocked, get_blocked_ips, unblock_ip, block_ip_address
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import inch
from reportlab.lib import colors
import xml.etree.ElementTree as ET
from collections import defaultdict
import re
import io
import requests
import numpy as np
import pandas as pd
from sklearn.cluster import DBSCAN
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest
from email_utils import send_attack_notification_email, send_anomaly_notification_email
from admin_dashboard import admin_bp
import csv
from geopy.distance import geodesic
import asyncio
import hashlib



app = Flask(__name__)
app.secret_key = 'mysecretkey'
app.register_blueprint(admin_bp)



client = MongoClient("mongodb://localhost:27017/")
db = client["secureheal"]
users_collection = db["users"]
api_keys_col = db["api_keys"]
api_calls_col = db["api_calls"]
logs_collection = db["logs"]
security_rules_col = db["security_rules"]
blocked_ips_col = db["blocked_ips"]
rate_limit_col = db["rate_limits"]
reports_collection = db["reports"]
user_behavior_col = db["user_behavior"]
anomaly_alerts_col = db["anomaly_alerts"]
user_accounts_col = db["user_accounts"]
complaints_col = db["complaints"]

# Dummy data for demonstration
IPINFO_TOKEN = ""
# After: app = Flask(__name__)
# And after your other configurations...





def extract_device_fingerprint(user_agent, request_headers):
    """Extract device fingerprint from request headers"""
    try:
        # Extract screen resolution if available
        screen_resolution = request_headers.get('X-Screen-Resolution', 'unknown')
        
        # Extract additional browser/device info
        accept_language = request_headers.get('Accept-Language', '')
        accept_encoding = request_headers.get('Accept-Encoding', '')
        
        # Create device fingerprint
        fingerprint_data = {
            'user_agent': user_agent,
            'screen_resolution': screen_resolution,
            'accept_language': accept_language,
            'accept_encoding': accept_encoding,
            'timezone_offset': request_headers.get('X-Timezone-Offset', ''),
            'platform': request_headers.get('X-Platform', ''),
            'color_depth': request_headers.get('X-Color-Depth', ''),
            'plugins': request_headers.get('X-Plugins', '')
        }
        
        # Generate hash of fingerprint
        fingerprint_string = json.dumps(fingerprint_data, sort_keys=True)
        device_hash = hashlib.sha256(fingerprint_string.encode()).hexdigest()[:16]
        
        return device_hash, fingerprint_data
        
    except Exception as e:
        print(f"[DEVICE] Error extracting device fingerprint: {e}")
        return "unknown", {}

def calculate_travel_feasibility(location1, location2, time_diff_hours):
    """Calculate if travel between two locations is feasible given time difference"""
    try:
        if not location1 or not location2:
            return True, 0, "Unknown locations"
        
        lat1, lon1 = location1.get('latitude', 0), location1.get('longitude', 0)
        lat2, lon2 = location2.get('latitude', 0), location2.get('longitude', 0)
        
        # Skip if coordinates are invalid
        if lat1 == 0 and lon1 == 0 and lat2 == 0 and lon2 == 0:
            return True, 0, "Invalid coordinates"
        
        # Calculate distance in kilometers
        distance_km = geodesic((lat1, lon1), (lat2, lon2)).kilometers
        
        # If distance is very small (same city), always feasible
        if distance_km < 50:
            return True, distance_km, "Same city"
        
        # Calculate required speed (km/h)
        if time_diff_hours <= 0:
            return False, distance_km, "Simultaneous or backwards time"
        
        required_speed = distance_km / time_diff_hours
        
        # Speed thresholds
        MAX_DRIVING_SPEED = 120  # km/h average including stops
        MAX_FLIGHT_SPEED = 900   # km/h commercial flight
        
        if required_speed <= MAX_DRIVING_SPEED:
            return True, distance_km, "Feasible by car"
        elif required_speed <= MAX_FLIGHT_SPEED and distance_km > 500:
            return True, distance_km, "Feasible by flight"
        else:
            return False, distance_km, f"Impossible speed: {required_speed:.1f} km/h"
            
    except Exception as e:
        print(f"[TRAVEL] Error calculating travel feasibility: {e}")
        return True, 0, "Calculation error"

def get_ip_location(ip_address):
    """Get location information for IP address using ipinfo.io"""
    try:
        if ip_address in ['127.0.0.1', 'localhost', '::1']:
            return {
                'city': 'Local',
                'region': 'Local',
                'country': 'Local',
                'latitude': 0,
                'longitude': 0
            }
        
        # Use your existing IPINFO_TOKEN
        response = requests.get(f'https://ipinfo.io/{ip_address}/json?token={IPINFO_TOKEN}', timeout=5)
        if response.status_code == 200:
            data = response.json()
            loc = data.get('loc', '0,0').split(',')
            return {
                'city': data.get('city', 'Unknown'),
                'region': data.get('region', 'Unknown'),
                'country': data.get('country', 'Unknown'),
                'latitude': float(loc[0]) if len(loc) > 0 else 0,
                'longitude': float(loc[1]) if len(loc) > 1 else 0
            }
    except Exception as e:
        print(f"Error getting IP location: {e}")
    
    return {
        'city': 'Unknown',
        'region': 'Unknown', 
        'country': 'Unknown',
        'latitude': 0,
        'longitude': 0
    }

# Generate dummy logs


# Routes
@app.route('/')
def home():
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        organization = request.form.get('organization') 

        if password != confirm_password:
            flash("Passwords do not match.", "error")
            return redirect(url_for('register'))

        # Check if user already exists
        if users_collection.find_one({"email": email}):
            flash("User with this email already exists.", "error")
            return redirect(url_for('register'))

        user_data = {
            "email": email,
            "password": password,  # Note: Hash this before saving in production
            "organization": organization,
        }

        users_collection.insert_one(user_data)
        flash("Registration successful.", "success")
        return redirect(url_for('login'))

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        # Admin login check
        if email == 'admin@secureheal.com' and password == 'admin':
            session['user_id'] = 'admin'
            session['email'] = email
            session['role'] = 'admin'
            return redirect(url_for('admin.admin_dashboard'))

        # Check if regular user exists in DB and is unblocked
        user = users_collection.find_one({'email': email, 'password': password, 'status': 'unblocked'})
        
        if user:
            session['user_id'] = str(user['_id'])
            session['email'] = user['email']
            session['role'] = 'analyst'
            return redirect(url_for('analyst_dashboard'))
        else:
            user_exists = users_collection.find_one({'email': email, 'password': password})
            if user_exists and user_exists['status'] == 'blocked':
                flash('Your account is blocked. Please contact the administrator.')
            else:
                flash('Invalid email or password.')
            return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/admin/dashboard')
def admin_dashboard():
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))

    return render_template('admin_dashboard.html')  # You must create this template






@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))





@app.route('/analyst/dashboard')
def analyst_dashboard():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))

    user_email = session['email']
    user_id = session['user_id']

    # Get user's API key
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        # No API key exists - show everything as zero
        user = users_collection.find_one({"_id": ObjectId(user_id)})
        user_info = {
            "name": user.get("organization"),
            "email": user_email
        }
        
        return render_template("analyst_dashboard.html",
                               user=user_info,
                               total_logs=0,
                               malicious_logs=0,
                               safe_logs=0,
                               pending_logs=0,
                               total_change=0,
                               malicious_change=0,
                               attack_frequency_data=[0] * 24,
                               attack_frequency_labels=[f"{i:02d}:00" for i in range(24)],
                               attack_types_labels=[],
                               attack_types_data=[],
                               top_attacking_ips=[],
                               recent_malicious_logs=[])
    
    api_key = api_key_doc['api_key']

    # Get current stats
    total_logs = logs_collection.count_documents({"api_key": api_key})
    malicious_logs = logs_collection.count_documents({"api_key": api_key, "status": "malicious"})
    safe_logs = logs_collection.count_documents({"api_key": api_key, "status": "safe"})
    pending_logs = logs_collection.count_documents({"api_key": api_key, "status": "pending"})
    
    # Get stats from last week for comparison
    week_ago = datetime.now() - timedelta(days=7)
    two_weeks_ago = datetime.now() - timedelta(days=14)
    
    last_week_total = logs_collection.count_documents({
        "api_key": api_key, 
        "timestamp": {"$gte": two_weeks_ago, "$lt": week_ago}
    })
    last_week_malicious = logs_collection.count_documents({
        "api_key": api_key, 
        "status": "malicious",
        "timestamp": {"$gte": two_weeks_ago, "$lt": week_ago}
    })
    
    # Calculate percentage changes
    def calculate_change(current, previous):
        if previous == 0:
            return 100 if current > 0 else 0
        return round(((current - previous) / previous) * 100, 1)
    
    total_change = calculate_change(total_logs, last_week_total)
    malicious_change = calculate_change(malicious_logs, last_week_malicious)
    
    # Get attack frequency data for chart (last 24 hours)
    attack_frequency_data = []
    attack_frequency_labels = []
    
    for i in range(24):
        hour_start = datetime.now().replace(minute=0, second=0, microsecond=0) - timedelta(hours=23-i)
        hour_end = hour_start + timedelta(hours=1)
        
        count = logs_collection.count_documents({
            "api_key": api_key,
            "status": "malicious",
            "timestamp": {"$gte": hour_start, "$lt": hour_end}
        })
        
        attack_frequency_data.append(count)
        attack_frequency_labels.append(hour_start.strftime("%H:00"))
    
    # Get attack types distribution
    attack_types_pipeline = [
        {"$match": {"api_key": api_key, "status": "malicious", "attack_type": {"$ne": None}}},
        {"$group": {"_id": "$attack_type", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 6}
    ]
    
    attack_types_result = list(logs_collection.aggregate(attack_types_pipeline))
    attack_types_labels = [item["_id"] for item in attack_types_result]
    attack_types_data = [item["count"] for item in attack_types_result]
    
    # Get top attacking IPs for IP analysis
    top_ips_pipeline = [
        {"$match": {"api_key": api_key, "status": "malicious"}},
        {"$group": {"_id": "$ip_address", "count": {"$sum": 1}, "attack_types": {"$addToSet": "$attack_type"}}},
        {"$sort": {"count": -1}},
        {"$limit": 10}
    ]
    
    top_attacking_ips = list(logs_collection.aggregate(top_ips_pipeline))
    
    # Get recent malicious logs (last 10)
    recent_malicious_logs = []
    log_cursor = logs_collection.find({
        "api_key": api_key, 
        "status": "malicious"
    }).sort("timestamp", -1).limit(10)
    
    for log in log_cursor:
        timestamp = log.get("timestamp")
        if isinstance(timestamp, datetime):
            timestamp_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        else:
            timestamp_str = str(timestamp) if timestamp else "N/A"
            
        formatted_log = {
            "id": str(log.get("_id", "")),
            "timestamp": timestamp_str,
            "ip": log.get("ip_address", "N/A"),
            "attack_type": log.get("attack_type", "N/A"),
            "url": log.get("url_accessed", "N/A"),
            "status": log.get("status", "unknown").title(),
            "request_type": log.get("request_method", "N/A"),
            "payload": log.get("attack_payload")
        }
        recent_malicious_logs.append(formatted_log)

    # Get user info
    user = users_collection.find_one({"_id": ObjectId(user_id)})
    user_info = {
        "name": user.get("organization", user_email.split("@")[0]),
        "email": user_email
    }

    return render_template("analyst_dashboard.html",
                           user=user_info,
                           total_logs=total_logs,
                           malicious_logs=malicious_logs,
                           safe_logs=safe_logs,
                           pending_logs=pending_logs,
                           total_change=total_change,
                           malicious_change=malicious_change,
                           attack_frequency_data=attack_frequency_data,
                           attack_frequency_labels=attack_frequency_labels,
                           attack_types_labels=attack_types_labels,
                           attack_types_data=attack_types_data,
                           top_attacking_ips=top_attacking_ips,
                           recent_malicious_logs=recent_malicious_logs)


@app.route('/pricing')
def pricing():
    return render_template('pricing.html')


@app.route('/<role>/api-key')
def api_key_dashboard(role):
    user_email = session.get("email")
    if not user_email:
        return redirect(url_for("login"))

    api_key_data = api_keys_col.find_one({"email": user_email})
    api_calls = []

    if api_key_data:
        api_calls = list(api_calls_col.find({"api_key": api_key_data['api_key']}).sort("timestamp", -1).limit(10))
        for call in api_calls:
            call["timestamp"] = call["timestamp"].strftime("%Y-%m-%d %H:%M:%S")

    return render_template("api_key.html", api_key_data=api_key_data, api_calls=api_calls, user={"role": role})

@app.route('/generate-key', methods=["POST"])
def generate_key():
    user_email = session.get("email")
    if not user_email:
        return jsonify({"error": "Unauthorized"}), 401

    existing = api_keys_col.find_one({"email": user_email})
    if existing:
        return jsonify({"error": "Key already exists"}), 400

    new_key = secrets.token_hex(24)
    api_keys_col.insert_one({
        "email": user_email,
        "api_key": new_key,
        "status": "active",
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "last_used_at": None,
        "usage_count": 0,
        "plan_limit": 1000,
        "plan_name": "Free",
        "renewal_date": "2025-06-01"
    })
    rules_created = create_default_security_rules(new_key)
    return jsonify({"success": True, "api_key": new_key, "rules_created": rules_created})

@app.route('/regenerate-key', methods=["POST"])
def regenerate_key():
    user_email = session.get("user_email")
    if not user_email:
        return jsonify({"error": "Unauthorized"}), 401

    new_key = secrets.token_hex(24)
    api_keys_col.update_one(
        {"email": user_email},
        {"$set": {"api_key": new_key, "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"), "last_used_at": None, "usage_count": 0}}
    )
    return jsonify({"success": True, "new_key": new_key})

@app.route('/get-usage-chart')
def get_usage_chart():
    user_email = session.get("email")  # FIXED: Changed from user_email to email
    if not user_email:
        return jsonify({"error": "Unauthorized"}), 401
    
    api_key_data = api_keys_col.find_one({"email": user_email})
    if not api_key_data:
        return jsonify({"error": "API key not found"}), 404
    
    api_key = api_key_data["api_key"]
    period = request.args.get("period", "month")  # default to month
    
    now = datetime.now()
    match_stage = {"api_key": api_key}
    group_id = None
    date_format = None
    
    if period == "day":
        # Last 24 hours grouped by hour
        start_time = now - timedelta(days=1)
        match_stage["timestamp"] = {"$gte": start_time}
        group_id = {"hour": {"$hour": "$timestamp"}, "day": {"$dayOfMonth": "$timestamp"}, "month": {"$month": "$timestamp"}, "year": {"$year": "$timestamp"}}
        date_format = "%H:00"
    elif period == "week":
        # Last 7 days grouped by day
        start_time = now - timedelta(days=7)
        match_stage["timestamp"] = {"$gte": start_time}
        group_id = {"day": {"$dayOfMonth": "$timestamp"}, "month": {"$month": "$timestamp"}, "year": {"$year": "$timestamp"}}
        date_format = "%b %d"
    else:
        # Last 30 days grouped by day (month view)
        start_time = now - timedelta(days=30)
        match_stage["timestamp"] = {"$gte": start_time}
        group_id = {"day": {"$dayOfMonth": "$timestamp"}, "month": {"$month": "$timestamp"}, "year": {"$year": "$timestamp"}}
        date_format = "%b %d"
    
    pipeline = [
        {"$match": match_stage},
        {
            "$group": {
                "_id": group_id,
                "count": {"$sum": 1}
            }
        },
        {
            "$sort": SON([("_id.year", 1), ("_id.month", 1), ("_id.day", 1)])
        }
    ]
    
    results = list(api_calls_col.aggregate(pipeline))
    
    # Format labels and data
    labels = []
    data = []
    for item in results:
        _id = item["_id"]
        # Build a datetime for formatting label
        if period == "day":
            dt = datetime(_id["year"], _id["month"], _id["day"], _id["hour"])
        else:
            dt = datetime(_id["year"], _id["month"], _id["day"])
        labels.append(dt.strftime(date_format))
        data.append(item["count"])
    
    return jsonify({"labels": labels, "data": data})

# Replace your existing collect_logs function with this fixed version
@app.route('/api/collect-logs', methods=['POST'])
def collect_logs():
    api_key = request.headers.get('X-API-Key')
    if not api_key:
        return jsonify({"error": "API key is required"}), 401

    api_key_data = api_keys_col.find_one({"api_key": api_key})
    if not api_key_data:
        return jsonify({"error": "Invalid API key"}), 401

    # Extract request data
    data = request.get_json(silent=True) or {}
    attack_payload = data.get("payload", "")
    
    # If no payload provided, combine form, args, and headers
    if not attack_payload:
        combined_data = {
            "form": request.form.to_dict(),
            "args": request.args.to_dict(),
            "headers": dict(request.headers)
        }
        attack_payload = json.dumps(combined_data)

    url_accessed = data.get("url_accessed", request.headers.get("Referer", request.url or "unknown"))
    ip_address = data.get("ip_address", request.remote_addr or "unknown")
    user_agent = request.headers.get("User-Agent", "")
    
    print(f"[SECURITY] Processing request from {ip_address} to {url_accessed}")
    
    # Check if IP is already blocked FIRST
    if is_ip_blocked(ip_address):
        blocked_log_entry = {
            "api_key": api_key,
            "timestamp": datetime.now(),
            "ip_address": ip_address,
            "url_accessed": url_accessed,
            "user_agent": user_agent,
            "request_method": request.method,
            "attack_payload": attack_payload,
            "attack_type": "Blocked IP Access Attempt",
            "attack_details": {"status": "blocked", "reason": "IP is currently blocked"},
            "status": "blocked",
            "action_taken": "reject",
            "source": "api_endpoint"
        }
        logs_collection.insert_one(blocked_log_entry)
        
        return jsonify({
            "error": "Access denied", 
            "reason": "Your IP address has been blocked due to malicious activity",
            "blocked": True
        }), 403
    
    # ALWAYS run security analysis first
    print(f"[SECURITY] Running security analysis on payload")
    is_malicious, attack_type, attack_details, security_action = analyze_payload_with_database_rules(
        attack_payload, api_key, ip_address, user_agent
    )
    
    print(f"[SECURITY] Security analysis result: malicious={is_malicious}, type={attack_type}, action={security_action}")
    
    # If security analysis detects malicious activity, handle it immediately
    if is_malicious:
        print(f"[SECURITY] MALICIOUS ACTIVITY DETECTED: {attack_type}")
        
        # Block IP if action requires it
        if security_action == "block_ip":
            block_ip_address(ip_address, f"Malicious activity: {attack_type}", attack_type, api_key, 24)
        
        # Create log entry for malicious attempt
        log_entry = {
            "api_key": api_key,
            "timestamp": datetime.now(),
            "ip_address": ip_address,
            "url_accessed": url_accessed,
            "user_agent": user_agent,
            "request_method": request.method,
            "attack_payload": attack_payload,
            "attack_type": attack_type,
            "attack_details": attack_details,
            "status": "malicious",
            "action_taken": security_action,
            "source": "security_analysis"
        }
        
        # Add email if it was extracted and contains injection
        email = extract_email_from_payload(attack_payload)
        if email:
            log_entry["email"] = email
            print(f"[SECURITY] Email with injection detected: {email}")
        
        result = logs_collection.insert_one(log_entry)
        
        # *** NEW: Send email notification to client ***
        try:
            # Get client email from api_keys table
            client_email = api_key_data.get('email')
            if client_email:
                print(f"[EMAIL] Sending attack notification to {client_email}")
                
                # Get location for email
                location = get_ip_location(ip_address)
                
                # Prepare attack details for email
                email_attack_details = {
                    'attack_type': attack_type,
                    'ip_address': ip_address,
                    'timestamp': datetime.now(),
                    'url_accessed': url_accessed,
                    'action_taken': security_action,
                    'attack_payload': attack_payload,
                    'user_agent': user_agent,
                    'location': location,
                    'severity': 'high' if security_action == 'block_ip' else 'medium',
                    'log_id': str(result.inserted_id)
                }
                
                # Send email notification
                email_sent = send_attack_notification_email(client_email, email_attack_details)
                
                if email_sent:
                    print(f"[EMAIL] Attack notification sent successfully to {client_email}")
                    # Update log entry to indicate email was sent
                    logs_collection.update_one(
                        {"_id": result.inserted_id},
                        {"$set": {"email_notification_sent": True, "notification_sent_at": datetime.now()}}
                    )
                else:
                    print(f"[EMAIL] Failed to send attack notification to {client_email}")
                    logs_collection.update_one(
                        {"_id": result.inserted_id},
                        {"$set": {"email_notification_sent": False, "notification_error": "Failed to send email"}}
                    )
            else:
                print(f"[EMAIL] No client email found for API key")
                
        except Exception as e:
            print(f"[EMAIL] Error sending attack notification: {str(e)}")
        
        # Log the API call
        api_calls_col.insert_one({
            "api_key": api_key,
            "timestamp": datetime.now(),
            "endpoint": "/api/collect-logs",
            "status": "blocked" if security_action == "block_ip" else "suspicious",
            "ip_address": ip_address,
            "action_taken": security_action,
            "attack_type": attack_type
        })
        
        # Update API key usage
        api_keys_col.update_one(
            {"api_key": api_key},
            {"$set": {"last_used_at": datetime.now()}, "$inc": {"usage_count": 1}}
        )
        
        # Return appropriate response based on action
        if security_action == "block_ip":
            return jsonify({
                "success": False,
                "blocked": True,
                "reason": f"Malicious activity detected: {attack_type}. Your IP has been blocked.",
                "log_id": str(result.inserted_id),
                "action_taken": "IP_BLOCKED"
            }), 403
        else:
            return jsonify({
                "success": False,
                "warning": True,
                "message": f"Suspicious activity detected: {attack_type}",
                "log_id": str(result.inserted_id),
                "action_taken": security_action
            }), 200
    
    # Only run ML analysis if security analysis passed
    print(f"[ML] Security analysis passed, checking for ML anomaly detection")
    
    # ML-based anomaly detection for login/register URLs
    if url_accessed and ('login' in url_accessed.lower() or 'register' in url_accessed.lower() or 'email' in attack_payload.lower()):
        print("[ML] Login/register URL detected, extracting email...")
        email = extract_email_from_payload(attack_payload)
        
        if email:
            print(f"[ML] Email extracted: {email}")
            
            # Check if account is blocked due to anomaly detection
            if is_account_blocked(email, api_key):
                print(f"[ML] Account {email} is already blocked")
                blocked_login_entry = {
                    "api_key": api_key,
                    "timestamp": datetime.now(),
                    "ip_address": ip_address,
                    "url_accessed": url_accessed,
                    "user_agent": user_agent,
                    "request_method": request.method,
                    "attack_payload": attack_payload,
                    "attack_type": "Blocked Account Login Attempt",
                    "attack_details": {"status": "blocked", "reason": "Account blocked due to anomalous behavior"},
                    "status": "blocked",
                    "action_taken": "reject",
                    "source": "ml_anomaly_detection",
                    "email": email
                }
                logs_collection.insert_one(blocked_login_entry)
                
                return jsonify({
                    "error": "Account blocked due to suspicious activity",
                    "blocked": True,
                    "reason": "Your account has been temporarily blocked due to anomalous login behavior. Please contact support."
                }), 403
            
            # Get IP location and analyze behavior
            print(f"[ML] Getting location for IP: {ip_address}")
            location = get_ip_location(ip_address)
            payload_length = len(attack_payload)
            device_hash, device_info = extract_device_fingerprint(user_agent, dict(request.headers))
            
            # Store behavior data for ML
            store_user_behavior_enhanced(email, ip_address, location, payload_length, api_key, user_agent, device_hash, device_info)
            
            # Analyze for anomalies using ML
            current_data = {
                'location': location,
                'hour_of_day': datetime.now().hour,
                'payload_length': payload_length,
                'user_agent': user_agent
            }
            
            is_anomaly, anomaly_type, anomaly_details = analyze_user_behavior(email, api_key, current_data)
            
            if is_anomaly:
                print(f"[ML] ANOMALY DETECTED for {email}")
                # Create alert and block account
                alert_id = create_anomaly_alert(email, ip_address, location, anomaly_details, api_key)
                
                # Log the anomaly detection
                anomaly_log_entry = {
                    "api_key": api_key,
                    "timestamp": datetime.now(),
                    "ip_address": ip_address,
                    "url_accessed": url_accessed,
                    "user_agent": user_agent,
                    "request_method": request.method,
                    "attack_payload": attack_payload,
                    "attack_type": "ML Anomaly Detection",
                    "attack_details": {
                        "anomaly_type": anomaly_type,
                        "anomaly_details": anomaly_details,
                        "alert_id": alert_id
                    },
                    "status": "malicious",
                    "action_taken": "block_account",
                    "source": "ml_anomaly_detection",
                    "email": email
                }
                result = logs_collection.insert_one(anomaly_log_entry)
                
                # *** NEW: Send anomaly email notification to client ***
                try:
                    # Get client email from api_keys table
                    client_email = api_key_data.get('email')
                    if client_email:
                        print(f"[EMAIL] Sending anomaly notification to {client_email}")
                        
                        # Prepare anomaly details for email
                        email_anomaly_details = {
                            'email': email,
                            'ip_address': ip_address,
                            'timestamp': datetime.now(),
                            'location': location,
                            'anomaly_details': anomaly_details,
                            'alert_id': alert_id
                        }
                        
                        # Send anomaly email notification
                        email_sent = send_enhanced_anomaly_notification(client_email, email, anomaly_details)
                        
                        if email_sent:
                            print(f"[EMAIL] Anomaly notification sent successfully to {client_email}")
                            # Update log entry to indicate email was sent
                            logs_collection.update_one(
                                {"_id": result.inserted_id},
                                {"$set": {"email_notification_sent": True, "notification_sent_at": datetime.now()}}
                            )
                        else:
                            print(f"[EMAIL] Failed to send anomaly notification to {client_email}")
                            logs_collection.update_one(
                                {"_id": result.inserted_id},
                                {"$set": {"email_notification_sent": False, "notification_error": "Failed to send email"}}
                            )
                    else:
                        print(f"[EMAIL] No client email found for API key")
                        
                except Exception as e:
                    print(f"[EMAIL] Error sending anomaly notification: {str(e)}")
                
                # Update API key usage
                api_keys_col.update_one(
                    {"api_key": api_key},
                    {"$set": {"last_used_at": datetime.now()}, "$inc": {"usage_count": 1}}
                )
                
                # Log the API call
                api_calls_col.insert_one({
                    "api_key": api_key,
                    "timestamp": datetime.now(),
                    "endpoint": "/api/collect-logs",
                    "status": "anomaly_blocked",
                    "ip_address": ip_address,
                    "action_taken": "block_account",
                    "attack_type": "ML Anomaly Detection",
                    "email": email
                })
                
                return jsonify({
                    "error": "Suspicious login behavior detected",
                    "blocked": True,
                    "reason": "Your account has been temporarily blocked due to unusual login patterns. Please contact support if this is a legitimate login attempt.",
                    "alert_id": alert_id
                }), 403
            else:
                print(f"[ML] Normal behavior detected for {email}")
                # Normal login behavior - log as safe login but note that security analysis already passed
                safe_login_entry = {
                    "api_key": api_key,
                    "timestamp": datetime.now(),
                    "ip_address": ip_address,
                    "url_accessed": url_accessed,
                    "user_agent": user_agent,
                    "request_method": request.method,
                    "status": "safe",
                    "action_taken": "allow",
                    "source": "ml_anomaly_detection",
                    "email": email,
                    "ml_analysis": "normal_behavior",
                    "security_analysis": "passed"
                }
                logs_collection.insert_one(safe_login_entry)
                
                # Update API key usage
                api_keys_col.update_one(
                    {"api_key": api_key},
                    {"$set": {"last_used_at": datetime.now()}, "$inc": {"usage_count": 1}}
                )
                
                # Log the API call
                api_calls_col.insert_one({
                    "api_key": api_key,
                    "timestamp": datetime.now(),
                    "endpoint": "/api/collect-logs",
                    "status": "success",
                    "ip_address": ip_address,
                    "action_taken": "allow",
                    "email": email
                })
                
                return jsonify({
                    "success": True,
                    "log_id": str(safe_login_entry.get("_id", "")),
                    "status": "safe",
                    "message": "Login behavior verified as normal, security analysis passed"
                }), 201
        else:
            print("[ML] No email found in payload")
    
    # Handle safe requests that don't involve login/register - minimal logging
    log_entry = {
        "api_key": api_key,
        "timestamp": datetime.now(),
        "ip_address": ip_address,
        "url_accessed": url_accessed,
        "user_agent": user_agent,
        "request_method": request.method,
        "status": "safe",
        "action_taken": "allow",
        "source": "api_endpoint",
        "security_analysis": "passed"
    }
    
    result = logs_collection.insert_one(log_entry)
    
    # Update API key usage
    api_keys_col.update_one(
        {"api_key": api_key},
        {"$set": {"last_used_at": datetime.now()}, "$inc": {"usage_count": 1}}
    )
    
    # Log the API call
    api_calls_col.insert_one({
        "api_key": api_key,
        "timestamp": datetime.now(),
        "endpoint": "/api/collect-logs",
        "status": "success",
        "ip_address": ip_address,
        "action_taken": "allow"
    })
    
    return jsonify({
        "success": True,
        "log_id": str(result.inserted_id),
        "status": "safe"
    }), 201



# Additional API endpoints for anomaly management
@app.route('/analyst/anomaly')
def anomaly_dashboard():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))
    
    user_email = session['email']
    user_id = session['user_id']
    
    # Get user info
    user = users_collection.find_one({"_id": ObjectId(user_id)})
    user_info = {
        "name": user.get("organization", user_email.split("@")[0]),
        "email": user_email
    }
    
    return render_template("anomaly.html", user=user_info)

@app.route('/api/anomaly-stats')
def get_anomaly_stats():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    api_key = api_key_doc['api_key']
    
    # Get statistics
    total_users = user_accounts_col.count_documents({'api_key': api_key})
    active_alerts = anomaly_alerts_col.count_documents({'api_key': api_key, 'status': 'active'})
    blocked_accounts = user_accounts_col.count_documents({'api_key': api_key, 'blocked': True})
    
    # Get recent activity
    last_24h = datetime.now() - timedelta(hours=24)
    recent_logins = user_behavior_col.count_documents({
        'api_key': api_key,
        'timestamp': {'$gte': last_24h}
    })
    
    return jsonify({
        'total_users': total_users,
        'active_alerts': active_alerts,
        'blocked_accounts': blocked_accounts,
        'recent_logins': recent_logins
    })

@app.route('/api/user-accounts')
def get_user_accounts():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    api_key = api_key_doc['api_key']
    
    # Get all user accounts with their latest activity
    accounts = list(user_accounts_col.find({'api_key': api_key}).sort('last_login', -1))
    
    formatted_accounts = []
    for account in accounts:
        # Get recent alerts for this user
        alerts = list(anomaly_alerts_col.find({
            'email': account['email'],
            'api_key': api_key,
            'status': 'active'
        }).sort('timestamp', -1).limit(5))
        
        formatted_account = {
            'email': account['email'],
            'last_login': account.get('last_login', '').strftime('%Y-%m-%d %H:%M:%S') if account.get('last_login') else 'Never',
            'last_ip': account.get('last_ip', 'Unknown'),
            'last_location': account.get('last_location', {}),
            'login_count': account.get('login_count', 0),
            'blocked': account.get('blocked', False),
            'blocked_reason': account.get('blocked_reason', ''),
            'alert_count': len(alerts),
            'recent_alerts': [{
                'id': str(alert['_id']),
                'timestamp': alert['timestamp'].strftime('%Y-%m-%d %H:%M:%S'),
                'severity': alert['severity'],
                'details': alert['anomaly_details']
            } for alert in alerts]
        }
        formatted_accounts.append(formatted_account)
    
    return jsonify(formatted_accounts)

@app.route('/api/user-behavior/<email>')
def get_user_behavior(email):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})

    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404

    api_key = api_key_doc['api_key']

    # Get behavior data for specific user
    behaviors = list(user_behavior_col.find({
        'email': email,
        'api_key': api_key
    }).sort('timestamp', -1).limit(50))

    formatted_behaviors = []
    for behavior in behaviors:
        timestamp = behavior['timestamp']
        
        # If it's a datetime object, format it; else use as-is
        if hasattr(timestamp, 'strftime'):
            formatted_time = timestamp.strftime('%Y-%m-%d %H:%M:%S')
        else:
            formatted_time = timestamp  # assume string already

        formatted_behavior = {
            'timestamp': formatted_time,
            'ip_address': behavior['ip_address'],
            'location': behavior['location'],
            'payload_length': behavior['payload_length'],
            'hour_of_day': behavior['hour_of_day']
        }
        formatted_behaviors.append(formatted_behavior)

    return jsonify(formatted_behaviors)


@app.route('/api/unflag-account', methods=['POST'])
def unflag_account():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.get_json()
    email = data.get('email')
    
    if not email:
        return jsonify({"error": "Email is required"}), 400
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    api_key = api_key_doc['api_key']
    
    # Unblock account
    user_accounts_col.update_one(
        {'email': email, 'api_key': api_key},
        {
            '$set': {
                'blocked': False,
                'unblocked_at': datetime.now(),
                'unblocked_by': user_email
            },
            '$unset': {
                'blocked_reason': '',
                'alert_id': ''
            }
        }
    )
    
    # Mark related alerts as resolved
    anomaly_alerts_col.update_many(
        {'email': email, 'api_key': api_key, 'status': 'active'},
        {
            '$set': {
                'status': 'resolved',
                'resolved_at': datetime.now(),
                'resolved_by': user_email
            }
        }
    )
    
    return jsonify({"success": True, "message": f"Account {email} has been unblocked"})

@app.route('/api/flag-account', methods=['POST'])
def flag_account():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.get_json()
    email = data.get('email')
    reason = data.get('reason', 'Manually flagged as suspicious')
    
    if not email:
        return jsonify({"error": "Email is required"}), 400
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    api_key = api_key_doc['api_key']
    
    # Block account
    user_accounts_col.update_one(
        {'email': email, 'api_key': api_key},
        {
            '$set': {
                'blocked': True,
                'blocked_at': datetime.now(),
                'blocked_reason': reason,
                'blocked_by': user_email
            }
        }
    )
    
    # Create manual alert
    alert_data = {
        'email': email,
        'ip_address': 'Manual',
        'location': {'city': 'Manual', 'country': 'Manual'},
        'anomaly_details': {'manual_flag': True, 'reason': reason},
        'timestamp': datetime.now(),
        'api_key': api_key,
        'status': 'active',
        'severity': 'medium',
        'auto_blocked': False,
        'flagged_by': user_email
    }
    
    anomaly_alerts_col.insert_one(alert_data)
    
    return jsonify({"success": True, "message": f"Account {email} has been flagged and blocked"})

@app.route('/analyst/logs')
def analyst_logs():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        flash('API key not found.', 'error')
        return redirect(url_for('analyst_dashboard'))
    
    # Get pagination parameters
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 50))
    status_filter = request.args.get('status', 'all')
    attack_type_filter = request.args.get('attack_type', 'all')
    
    # Build query
    query = {"api_key": api_key_doc['api_key']}
    if status_filter != 'all':
        query['status'] = status_filter.lower()
    if attack_type_filter != 'all':
        query['attack_type'] = attack_type_filter
    
    # Get total count for pagination
    total_logs = logs_collection.count_documents(query)
    
    # Get logs with pagination
    skip = (page - 1) * per_page
    log_cursor = logs_collection.find(query).sort("timestamp", -1).skip(skip).limit(per_page)
    
    logs = []
    for log in log_cursor:
        timestamp = log.get("timestamp")
        if isinstance(timestamp, datetime):
            timestamp_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        else:
            timestamp_str = str(timestamp) if timestamp else "N/A"
            
        formatted_log = {
            "id": str(log.get("_id", "")),
            "timestamp": timestamp_str,
            "ip": log.get("ip_address", "N/A"),
            "attack_type": log.get("attack_type", "N/A"),
            "url": log.get("url_accessed", "N/A"),
            "status": log.get("status", "unknown").title(),
            "request_type": log.get("request_method", "N/A"),
            "user_agent": log.get("user_agent", "N/A"),
            "payload": log.get("attack_payload"),
            "attack_details": log.get("attack_details", {}),
            "action_taken": log.get("action_taken", "N/A")
        }
        logs.append(formatted_log)
    
    # Calculate pagination info
    total_pages = (total_logs + per_page - 1) // per_page
    has_prev = page > 1
    has_next = page < total_pages
    
    # Get unique attack types for filter dropdown
    attack_types = logs_collection.distinct("attack_type", {"api_key": api_key_doc['api_key']})
    attack_types = [at for at in attack_types if at and at != "N/A"]
    
    return render_template("logs.html", 
                         logs=logs,
                         total_logs=total_logs,
                         page=page,
                         per_page=per_page,
                         total_pages=total_pages,
                         has_prev=has_prev,
                         has_next=has_next,
                         status_filter=status_filter,
                         attack_type_filter=attack_type_filter,
                         attack_types=attack_types)

@app.route('/api/log-details/<log_id>')
def get_log_details(log_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    try:
        log = logs_collection.find_one({
            "_id": ObjectId(log_id),
            "api_key": api_key_doc['api_key']
        })
        
        if not log:
            return jsonify({"error": "Log not found"}), 404
        
        # Format the log details
        timestamp = log.get("timestamp")
        if isinstance(timestamp, datetime):
            timestamp_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        else:
            timestamp_str = str(timestamp) if timestamp else "N/A"
        
        log_details = {
            "id": str(log["_id"]),
            "timestamp": timestamp_str,
            "ip_address": log.get("ip_address", "N/A"),
            "attack_type": log.get("attack_type", "N/A"),
            "url_accessed": log.get("url_accessed", "N/A"),
            "status": log.get("status", "unknown").title(),
            "request_method": log.get("request_method", "N/A"),
            "user_agent": log.get("user_agent", "N/A"),
            "attack_payload": log.get("attack_payload", "N/A"),
            "attack_details": log.get("attack_details", {}),
            "action_taken": log.get("action_taken", "N/A"),
            "source": log.get("source", "N/A")
        }
        
        return jsonify(log_details)
        
    except Exception as e:
        return jsonify({"error": "Invalid log ID"}), 400

@app.route('/api/export-logs')
def export_logs():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    # Get export parameters
    export_format = request.args.get('format', 'json')
    status_filter = request.args.get('status', 'all')
    days = int(request.args.get('days', 30))
    
    # Build query
    query = {"api_key": api_key_doc['api_key']}
    if status_filter != 'all':
        query['status'] = status_filter.lower()
    
    # Add date filter
    start_date = datetime.now() - timedelta(days=days)
    query['timestamp'] = {"$gte": start_date}
    
    # Get logs
    logs = list(logs_collection.find(query).sort("timestamp", -1))
    
    # Format logs for export
    export_data = []
    for log in logs:
        timestamp = log.get("timestamp")
        if isinstance(timestamp, datetime):
            timestamp_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        else:
            timestamp_str = str(timestamp) if timestamp else "N/A"
        
        export_log = {
            "timestamp": timestamp_str,
            "ip_address": log.get("ip_address", "N/A"),
            "attack_type": log.get("attack_type", "N/A"),
            "url_accessed": log.get("url_accessed", "N/A"),
            "status": log.get("status", "unknown"),
            "request_method": log.get("request_method", "N/A"),
            "user_agent": log.get("user_agent", "N/A"),
            "attack_payload": log.get("attack_payload", "N/A"),
            "action_taken": log.get("action_taken", "N/A")
        }
        export_data.append(export_log)
    
    if export_format == 'csv':
        import csv
        import io
        
        output = io.StringIO()
        writer = csv.DictWriter(output, fieldnames=export_data[0].keys() if export_data else [])
        writer.writeheader()
        writer.writerows(export_data)
        
        response = app.response_class(
            output.getvalue(),
            mimetype='text/csv',
            headers={"Content-Disposition": f"attachment;filename=secureheal_logs_{datetime.now().strftime('%Y%m%d')}.csv"}
        )
        return response
    else:
        # JSON export
        response = app.response_class(
            json.dumps(export_data, indent=2),
            mimetype='application/json',
            headers={"Content-Disposition": f"attachment;filename=secureheal_logs_{datetime.now().strftime('%Y%m%d')}.json"}
        )
        return response


@app.route('/analyst/blocked-ips')
def blocked_ips_page():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        flash('API key not found.', 'error')
        return redirect(url_for('analyst_dashboard'))
    
    # Get pagination parameters
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 20))
    
    # Build query for active blocked IPs
    query = {
        "api_key": api_key_doc['api_key'],
        "status": "active",
       
    }
    
    # Get total count for pagination
    total_blocked = blocked_ips_col.count_documents(query)
    
    # Get blocked IPs with pagination
    skip = (page - 1) * per_page
    blocked_cursor = blocked_ips_col.find(query).sort("blocked_at", -1).skip(skip).limit(per_page)
    
    blocked_ips_list = []
    for ip_doc in blocked_cursor:
        blocked_at = ip_doc.get("blocked_at")
        
        
        if isinstance(blocked_at, datetime):
            blocked_at_str = blocked_at.strftime("%Y-%m-%d %H:%M:%S")
        else:
            blocked_at_str = str(blocked_at) if blocked_at else "N/A"
            
      
        
        blocked_ip = {
            "id": str(ip_doc.get("_id", "")),
            "ip_address": ip_doc.get("ip_address", "N/A"),
            "reason": ip_doc.get("reason", "N/A"),
            "attack_type": ip_doc.get("attack_type", "N/A"),
            "blocked_at": blocked_at_str,
            
           
            "block_count": ip_doc.get("block_count", 1)
        }
        blocked_ips_list.append(blocked_ip)
    
    # Calculate pagination info
    total_pages = (total_blocked + per_page - 1) // per_page
    has_prev = page > 1
    has_next = page < total_pages
    
    return render_template("ip.html", 
                         blocked_ips=blocked_ips_list,
                         total_blocked=total_blocked,
                         page=page,
                         per_page=per_page,
                         total_pages=total_pages,
                         has_prev=has_prev,
                         has_next=has_next)
                                                
@app.route('/api/unblock-ip', methods=['POST'])
def unblock_ip_api():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.get_json()
    ip_address = data.get('ip_address')
    
    if not ip_address:
        return jsonify({"error": "IP address is required"}), 400
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    # Delete the blocked IP document
    result = blocked_ips_col.delete_many({
        "ip_address": ip_address,
        "api_key": api_key_doc['api_key'],
        "status": "active"
    })
    
    if result.deleted_count > 0:
        return jsonify({"success": True, "message": "IP unblocked successfully"})
    else:
        return jsonify({"error": "IP not found or already unblocked"}), 404

@app.route('/api/block-ip', methods=['POST'])
def block_ip_api():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.get_json()
    ip_address = data.get('ip_address')
    reason = data.get('reason', 'Manually blocked')
    
    
    if not ip_address:
        return jsonify({"error": "IP address is required"}), 400
    
    # Basic IP validation
    import re
    ip_pattern = r'^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$'
    if not re.match(ip_pattern, ip_address):
        return jsonify({"error": "Invalid IP address format"}), 400
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    # Check if IP is already blocked
    existing_block = blocked_ips_col.find_one({
        "ip_address": ip_address,
        "api_key": api_key_doc['api_key'],
        "status": "active"
        
    })
    
    if existing_block:
        return jsonify({"error": "IP address is already blocked"}), 400
    
    # Insert new blocked IP document
    
    
    blocked_entry = {
        "ip_address": ip_address,
        "api_key": api_key_doc['api_key'],
        "reason": reason,
        "attack_type": "Manual Block",
        "blocked_at": datetime.now(),       
        "status": "active",
        "block_count": 1
    }
    
    try:
        blocked_ips_col.insert_one(blocked_entry)
        return jsonify({"success": True, "message": f"IP {ip_address} blocked successfully!"})
    except Exception as e:
        return jsonify({"error": f"Failed to block IP: {str(e)}"}), 500

@app.route('/api/bulk-unblock', methods=['POST'])
def bulk_unblock_ips():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.get_json()
    ip_addresses = data.get('ip_addresses', [])
    
    if not ip_addresses:
        return jsonify({"error": "No IP addresses provided"}), 400
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    # Delete all specified blocked IP documents
    result = blocked_ips_col.delete_many({
        "ip_address": {"$in": ip_addresses},
        "api_key": api_key_doc['api_key'],
        "status": "active"
    })
    
    success_count = result.deleted_count
    failed_count = len(ip_addresses) - success_count
    
    return jsonify({
        "success": True,
        "message": f"Successfully unblocked {success_count} IP(s)",
        "success_count": success_count,
        "failed_count": failed_count
    })

@app.route('/api/security-rules', methods=['GET'])
def get_security_rules():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    rules = list(security_rules_col.find({"api_key": api_key_doc['api_key']}))
    
    # Convert ObjectId to string for JSON serialization
    for rule in rules:
        rule['_id'] = str(rule['_id'])
        if isinstance(rule.get('created_at'), datetime):
            rule['created_at'] = rule['created_at'].isoformat()
        if isinstance(rule.get('updated_at'), datetime):
            rule['updated_at'] = rule['updated_at'].isoformat()
    
    # Ensure this returns JSON with proper content type
    return jsonify(rules)


@app.route('/analyst/rules')
def analyst_rules():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))
    
    user_email = session['email']
    user_id = session['user_id']
    
    # Get user info for the template
    user = users_collection.find_one({"_id": ObjectId(user_id)})
    user_info = {
        "name": user.get("organization", user_email.split("@")[0]),
        "email": user_email
    }
    
    # Make sure this returns HTML, not JSON
    return render_template("rules.html", user=user_info)

@app.route('/api/security-rules', methods=['POST'])
def create_security_rule():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    data = request.get_json()
    
    rule_data = {
        "api_key": api_key_doc['api_key'],
        "rule_name": data.get('rule_name'),
        "attack_type": data.get('attack_type'),
        "patterns": data.get('patterns', []),
        "severity": data.get('severity'),
        "action": data.get('action'),
        "enabled": data.get('enabled', True),
        "description": data.get('description', ''),
        "created_at": datetime.now(),
        "updated_at": datetime.now()
    }
    
    result = security_rules_col.insert_one(rule_data)
    return jsonify({"success": True, "rule_id": str(result.inserted_id)})

@app.route('/api/security-rules/<rule_id>', methods=['PUT'])
def update_security_rule(rule_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    data = request.get_json()
    
    update_data = {
        "rule_name": data.get('rule_name'),
        "attack_type": data.get('attack_type'),
        "patterns": data.get('patterns', []),
        "severity": data.get('severity'),
        "action": data.get('action'),
        "enabled": data.get('enabled', True),
        "description": data.get('description', ''),
        "updated_at": datetime.now()
    }
    
    result = security_rules_col.update_one(
        {"_id": ObjectId(rule_id), "api_key": api_key_doc['api_key']},
        {"$set": update_data}
    )
    
    if result.modified_count > 0:
        return jsonify({"success": True})
    else:
        return jsonify({"error": "Rule not found or not updated"}), 404

@app.route('/api/security-rules/<rule_id>', methods=['DELETE'])
def delete_security_rule(rule_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    result = security_rules_col.delete_one({
        "_id": ObjectId(rule_id),
        "api_key": api_key_doc['api_key']
    })
    
    if result.deleted_count > 0:
        return jsonify({"success": True})
    else:
        return jsonify({"error": "Rule not found"}), 404
    
@app.route('/test-api')
def test_api_page():
    """Standalone page for API testing"""
    if 'user_id' not in session:
        flash('You must be logged in to access this page.', 'danger')
        return redirect(url_for('login'))
    
    user_email = session['email']
    user_id = session['user_id']
    
    # Get user info
    user = users_collection.find_one({"_id": ObjectId(user_id)})
    user_info = {
        "name": user.get("organization", user_email.split("@")[0]),
        "email": user_email
    }
    
    return render_template("test-popup.html", user=user_info)

@app.route('/api/test-security', methods=['POST'])
def test_security():
    """Test security rules against text input"""
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    data = request.get_json()
    payload = data.get('payload', '')
    user_agent = data.get('user_agent', '')
    
    if not payload.strip():
        return jsonify({"error": "No content provided for testing"}), 400
    
    # Use a test IP address
    test_ip = "127.0.0.1"
    
    try:
        # Analyze the payload using the same security rules
        is_malicious, attack_type, attack_details, action = analyze_payload_with_database_rules(
            payload, api_key_doc['api_key'], test_ip, user_agent
        )
        
        return jsonify({
            "success": True,
            "is_malicious": is_malicious,
            "attack_type": attack_type,
            "attack_details": attack_details,
            "action": action,
            "test_ip": test_ip,
            "payload_length": len(payload)
        })
        
    except Exception as e:
        return jsonify({
            "error": f"Security analysis failed: {str(e)}"
        }), 500

@app.route('/api/test-security-file', methods=['POST'])
def test_security_file():
    """Test security rules against uploaded file content"""
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    if 'file' not in request.files:
        return jsonify({"error": "No file provided"}), 400
    
    file = request.files['file']
    user_agent = request.form.get('user_agent', '')
    
    if file.filename == '':
        return jsonify({"error": "No file selected"}), 400
    
    # Validate file size (5MB limit)
    file.seek(0, 2)  # Seek to end
    file_size = file.tell()
    file.seek(0)  # Reset to beginning
    
    if file_size > 5 * 1024 * 1024:  # 5MB
        return jsonify({"error": "File size exceeds 5MB limit"}), 400
    
    # Validate file type
    allowed_extensions = {'.txt', '.log', '.json', '.xml', '.csv'}
    file_extension = '.' + file.filename.rsplit('.', 1)[1].lower() if '.' in file.filename else ''
    
    if file_extension not in allowed_extensions:
        return jsonify({"error": f"File type not supported. Allowed: {', '.join(allowed_extensions)}"}), 400
    
    try:
        # Read file content
        content = file.read()
        
        # Try to decode as text
        try:
            if file_extension == '.json':
                # For JSON files, parse and re-stringify for consistent format
                import json as json_lib
                json_data = json_lib.loads(content.decode('utf-8'))
                payload = json_lib.dumps(json_data, indent=2)
            else:
                payload = content.decode('utf-8')
        except UnicodeDecodeError:
            return jsonify({"error": "File contains non-text content or unsupported encoding"}), 400
        except json.JSONDecodeError:
            return jsonify({"error": "Invalid JSON file format"}), 400
        
        if not payload.strip():
            return jsonify({"error": "File is empty or contains no readable content"}), 400
        
        # Use a test IP address
        test_ip = "127.0.0.1"
        
        # Analyze the file content using the same security rules
        is_malicious, attack_type, attack_details, action = analyze_payload_with_database_rules(
            payload, api_key_doc['api_key'], test_ip, user_agent
        )
        
        return jsonify({
            "success": True,
            "is_malicious": is_malicious,
            "attack_type": attack_type,
            "attack_details": attack_details,
            "action": action,
            "test_ip": test_ip,
            "file_name": file.filename,
            "file_size": file_size,
            "content_length": len(payload)
        })
        
    except Exception as e:
        return jsonify({
            "error": f"File processing failed: {str(e)}"
        }), 500
    
@app.route('/analyst/reports')
def analyst_reports():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))
    
    user_email = session['email']
    user_id = session['user_id']
    
    # Get user info
    user = users_collection.find_one({"_id": ObjectId(user_id)})
    user_info = {
        "name": user.get("organization", user_email.split("@")[0]),
        "email": user_email
    }
    
    # Get real stats from database
    api_key_doc = api_keys_col.find_one({"email": user_email})
    if api_key_doc:
        api_key = api_key_doc['api_key']
        
        # Real statistics from database
        total_reports = get_total_reports_count(api_key)
        critical_threats = get_critical_threats_count(api_key)
        blocked_attacks = logs_collection.count_documents({
            "api_key": api_key, 
            "status": "malicious",
            "action_taken": "block_ip"
        })
        compliance_score = calculate_compliance_score(api_key)
    else:
        total_reports = 0
        critical_threats = 0
        blocked_attacks = 0
        compliance_score = 0
    
    return render_template("reports.html", 
                         user=user_info,
                         total_reports=total_reports,
                         critical_threats=critical_threats,
                         blocked_attacks=blocked_attacks,
                         compliance_score=compliance_score)

@app.route('/api/reports')
def get_reports():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    api_key = api_key_doc['api_key']
    
    # Get filter parameters
    report_type = request.args.get('type', 'all')
    period = request.args.get('period', 'month')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    severity = request.args.get('severity', 'all')
    
    # Generate real reports from database
    reports = generate_real_reports(api_key, report_type, period, start_date, end_date, severity)
    
    # Calculate real stats
    stats = calculate_real_stats(api_key, start_date, end_date)
    
    return jsonify({
        "reports": reports,
        "stats": stats
    })

@app.route('/api/threat-intelligence')
def get_threat_intelligence():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    # Fetch real threat intelligence from multiple sources
    threats = fetch_real_threat_intelligence()
    
    return jsonify({
        "threats": threats
    })

def generate_real_reports(api_key, report_type, period, start_date, end_date, severity):
    """Generate reports from real database data and store them"""
    reports = []
    
    # Calculate date range
    if start_date and end_date:
        start_dt = datetime.strptime(start_date, '%Y-%m-%d')
        end_dt = datetime.strptime(end_date, '%Y-%m-%d') + timedelta(days=1)
    else:
        end_dt = datetime.now()
        if period == 'today':
            start_dt = end_dt.replace(hour=0, minute=0, second=0, microsecond=0)
        elif period == 'week':
            start_dt = end_dt - timedelta(days=7)
        elif period == 'month':
            start_dt = end_dt - timedelta(days=30)
        elif period == 'quarter':
            start_dt = end_dt - timedelta(days=90)
        elif period == 'year':
            start_dt = end_dt - timedelta(days=365)
        else:
            start_dt = end_dt - timedelta(days=30)
    
    # Generate reports (same as before)
    if report_type in ['all', 'security']:
        security_reports = generate_security_analysis_reports(api_key, start_dt, end_dt, severity)
        reports.extend(security_reports)
    
    if report_type in ['all', 'threat']:
        threat_reports = generate_threat_reports(api_key, start_dt, end_dt, severity)
        reports.extend(threat_reports)
    
    if report_type in ['all', 'compliance']:
        compliance_reports = generate_compliance_reports(api_key, start_dt, end_dt)
        reports.extend(compliance_reports)
    
    if report_type in ['all', 'performance']:
        performance_reports = generate_performance_reports(api_key, start_dt, end_dt)
        reports.extend(performance_reports)
    
    if report_type in ['all', 'incident']:
        incident_reports = generate_incident_reports(api_key, start_dt, end_dt, severity)
        reports.extend(incident_reports)
    
    # Save reports to database
    for report in reports:
        report['api_key'] = api_key
        report['created_at'] = datetime.now()
        reports_collection.update_one(
            {'id': report['id'], 'api_key': api_key},
            {'$set': report},
            upsert=True
        )
    
    return reports

def generate_security_analysis_reports(api_key, start_dt, end_dt, severity):
    """Generate security analysis reports from real log data"""
    reports = []
    
    # SQL Injection Analysis
    sqli_logs = logs_collection.find({
        "api_key": api_key,
        "attack_type": "SQLi",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    sqli_count = logs_collection.count_documents({
        "api_key": api_key,
        "attack_type": "SQLi",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    if sqli_count > 0:
        # Analyze patterns
        blocked_count = logs_collection.count_documents({
            "api_key": api_key,
            "attack_type": "SQLi",
            "action_taken": "block_ip",
            "timestamp": {"$gte": start_dt, "$lt": end_dt}
        })
        
        severity_level = "critical" if sqli_count > 10 else "high" if sqli_count > 5 else "medium"
        
        if severity == 'all' or severity == severity_level:
            reports.append({
                "id": f"sec_sqli_{int(start_dt.timestamp())}",
                "title": f"SQL Injection Attack Analysis ({sqli_count} attempts)",
                "description": f"Analysis of {sqli_count} SQL injection attempts detected between {start_dt.strftime('%Y-%m-%d')} and {end_dt.strftime('%Y-%m-%d')}. {blocked_count} IPs were blocked.",
                "type": "security",
                "severity": severity_level,
                "date": datetime.now().strftime("%Y-%m-%d"),
                "author": "SecureHeal AI",
                "tags": ["SQL Injection", "Database Security", "Web Application"],
                "data": {
                    "total_attempts": sqli_count,
                    "blocked_ips": blocked_count,
                    "success_rate": f"{(blocked_count/sqli_count)*100:.1f}%" if sqli_count > 0 else "0%"
                }
            })
    
    # XSS Analysis
    xss_count = logs_collection.count_documents({
        "api_key": api_key,
        "attack_type": "XSS",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    if xss_count > 0:
        xss_blocked = logs_collection.count_documents({
            "api_key": api_key,
            "attack_type": "XSS",
            "action_taken": "block_ip",
            "timestamp": {"$gte": start_dt, "$lt": end_dt}
        })
        
        severity_level = "high" if xss_count > 10 else "medium" if xss_count > 3 else "low"
        
        if severity == 'all' or severity == severity_level:
            reports.append({
                "id": f"sec_xss_{int(start_dt.timestamp())}",
                "title": f"Cross-Site Scripting (XSS) Analysis ({xss_count} attempts)",
                "description": f"Analysis of {xss_count} XSS attack attempts. {xss_blocked} threats were successfully blocked.",
                "type": "security",
                "severity": severity_level,
                "date": datetime.now().strftime("%Y-%m-%d"),
                "author": "SecureHeal AI",
                "tags": ["XSS", "Web Security", "Client-side Attacks"],
                "data": {
                    "total_attempts": xss_count,
                    "blocked_attempts": xss_blocked
                }
            })
    
    # Brute Force Analysis
    brute_force_ips = logs_collection.aggregate([
        {
            "$match": {
                "api_key": api_key,
                "timestamp": {"$gte": start_dt, "$lt": end_dt}
            }
        },
        {
            "$group": {
                "_id": "$ip_address",
                "count": {"$sum": 1},
                "malicious_count": {
                    "$sum": {"$cond": [{"$eq": ["$status", "malicious"]}, 1, 0]}
                }
            }
        },
        {
            "$match": {"count": {"$gte": 50}}  # Consider 50+ requests as potential brute force
        }
    ])
    
    brute_force_list = list(brute_force_ips)
    if brute_force_list:
        severity_level = "high" if len(brute_force_list) > 5 else "medium"
        
        if severity == 'all' or severity == severity_level:
            reports.append({
                "id": f"sec_brute_{int(start_dt.timestamp())}",
                "title": f"Brute Force Attack Analysis ({len(brute_force_list)} suspicious IPs)",
                "description": f"Detected {len(brute_force_list)} IP addresses with suspicious request patterns indicating potential brute force attacks.",
                "type": "security",
                "severity": severity_level,
                "date": datetime.now().strftime("%Y-%m-%d"),
                "author": "SecureHeal AI",
                "tags": ["Brute Force", "Authentication", "Account Security"],
                "data": {
                    "suspicious_ips": len(brute_force_list),
                    "top_offenders": brute_force_list[:5]
                }
            })
    
    return reports

def generate_threat_reports(api_key, start_dt, end_dt, severity):
    """Generate threat intelligence reports"""
    reports = []
    
    # Blocked IPs Analysis
    blocked_ips_count = blocked_ips_col.count_documents({
        "api_key": api_key,
        "blocked_at": {"$gte": start_dt, "$lt": end_dt}
    })
    
    if blocked_ips_count > 0:
        # Get geographic distribution
        blocked_ips_pipeline = [
            {
                "$match": {
                    "api_key": api_key,
                    "blocked_at": {"$gte": start_dt, "$lt": end_dt}
                }
            },
            {
                "$group": {
                    "_id": "$attack_type",
                    "count": {"$sum": 1}
                }
            },
            {"$sort": {"count": -1}}
        ]
        
        attack_distribution = list(blocked_ips_col.aggregate(blocked_ips_pipeline))
        severity_level = "high" if blocked_ips_count > 20 else "medium"
        
        if severity == 'all' or severity == severity_level:
            reports.append({
                "id": f"thr_blocked_{int(start_dt.timestamp())}",
                "title": f"Blocked IP Threat Analysis ({blocked_ips_count} IPs blocked)",
                "description": f"Analysis of {blocked_ips_count} IP addresses blocked for malicious activity.",
                "type": "threat",
                "severity": severity_level,
                "date": datetime.now().strftime("%Y-%m-%d"),
                "author": "Threat Intelligence AI",
                "tags": ["Blocked IPs", "Threat Analysis", "Geographic Intelligence"],
                "data": {
                    "total_blocked": blocked_ips_count,
                    "attack_distribution": attack_distribution
                }
            })
    
    return reports

def generate_compliance_reports(api_key, start_dt, end_dt):
    """Generate compliance reports"""
    reports = []
    
    # Security Rules Compliance
    total_rules = security_rules_col.count_documents({"api_key": api_key})
    enabled_rules = security_rules_col.count_documents({"api_key": api_key, "enabled": True})
    
    compliance_percentage = (enabled_rules / total_rules * 100) if total_rules > 0 else 0
    severity_level = "low" if compliance_percentage > 90 else "medium" if compliance_percentage > 70 else "high"
    
    reports.append({
        "id": f"comp_rules_{int(start_dt.timestamp())}",
        "title": f"Security Rules Compliance Assessment ({compliance_percentage:.1f}%)",
        "description": f"Assessment of security rules configuration. {enabled_rules} out of {total_rules} rules are currently enabled.",
        "type": "compliance",
        "severity": severity_level,
        "date": datetime.now().strftime("%Y-%m-%d"),
        "author": "Compliance Engine",
        "tags": ["Security Rules", "Compliance", "Configuration"],
        "data": {
            "total_rules": total_rules,
            "enabled_rules": enabled_rules,
            "compliance_score": compliance_percentage
        }
    })
    
    # Data Protection Compliance
    safe_logs = logs_collection.count_documents({
        "api_key": api_key,
        "status": "safe",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    total_logs = logs_collection.count_documents({
        "api_key": api_key,
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    if total_logs > 0:
        protection_rate = (safe_logs / total_logs * 100)
        severity_level = "low" if protection_rate > 95 else "medium" if protection_rate > 85 else "high"
        
        reports.append({
            "id": f"comp_data_{int(start_dt.timestamp())}",
            "title": f"Data Protection Compliance ({protection_rate:.1f}% safe traffic)",
            "description": f"Analysis of data protection effectiveness. {safe_logs} out of {total_logs} requests were classified as safe.",
            "type": "compliance",
            "severity": severity_level,
            "date": datetime.now().strftime("%Y-%m-%d"),
            "author": "Compliance Engine",
            "tags": ["Data Protection", "Traffic Analysis", "Security Effectiveness"],
            "data": {
                "safe_requests": safe_logs,
                "total_requests": total_logs,
                "protection_rate": protection_rate
            }
        })
    
    return reports

def generate_performance_reports(api_key, start_dt, end_dt):
    """Generate performance reports"""
    reports = []
    
    # API Usage Performance
    api_calls_count = api_calls_col.count_documents({
        "api_key": api_key,
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    if api_calls_count > 0:
        # Calculate average response time (simulated)
        avg_response_time = 150  # ms - you can calculate this from actual data if available
        
        reports.append({
            "id": f"perf_api_{int(start_dt.timestamp())}",
            "title": f"API Performance Analysis ({api_calls_count} calls)",
            "description": f"Performance analysis of {api_calls_count} API calls with average response time of {avg_response_time}ms.",
            "type": "performance",
            "severity": "low",
            "date": datetime.now().strftime("%Y-%m-%d"),
            "author": "Performance Monitor",
            "tags": ["API Performance", "Response Time", "Throughput"],
            "data": {
                "total_calls": api_calls_count,
                "avg_response_time": f"{avg_response_time}ms",
                "calls_per_day": api_calls_count / max(1, (end_dt - start_dt).days)
            }
        })
    
    return reports

def generate_incident_reports(api_key, start_dt, end_dt, severity):
    """Generate incident response reports"""
    reports = []
    
    # Critical Security Incidents
    critical_incidents = logs_collection.find({
        "api_key": api_key,
        "status": "malicious",
        "action_taken": "block_ip",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    incidents_list = list(critical_incidents)
    if incidents_list:
        severity_level = "critical" if len(incidents_list) > 10 else "high"
        
        if severity == 'all' or severity == severity_level:
            # Group by attack type
            incident_types = defaultdict(int)
            for incident in incidents_list:
                incident_types[incident.get('attack_type', 'Unknown')] += 1
            
            reports.append({
                "id": f"inc_critical_{int(start_dt.timestamp())}",
                "title": f"Critical Security Incidents ({len(incidents_list)} incidents)",
                "description": f"Summary of {len(incidents_list)} critical security incidents that resulted in IP blocking.",
                "type": "incident",
                "severity": severity_level,
                "date": datetime.now().strftime("%Y-%m-%d"),
                "author": "Incident Response Team",
                "tags": ["Critical Incidents", "IP Blocking", "Security Response"],
                "data": {
                    "total_incidents": len(incidents_list),
                    "incident_types": dict(incident_types),
                    "response_actions": "Automatic IP blocking implemented"
                }
            })
    
    return reports

def fetch_real_threat_intelligence():
    """Fetch real threat intelligence from multiple sources"""
    threats = []
    
    try:
        # Fetch CVE data from NIST
        cve_threats = fetch_cve_data()
        threats.extend(cve_threats)
        
        # Fetch malware signatures from URLVoid/VirusTotal-like sources
        malware_threats = fetch_malware_intelligence()
        threats.extend(malware_threats)
        
        # Fetch phishing URLs from PhishTank
        phishing_threats = fetch_phishing_intelligence()
        threats.extend(phishing_threats)
        
        # Fetch threat feeds from AbuseIPDB-like sources
        ip_threats = fetch_ip_threat_intelligence()
        threats.extend(ip_threats)
        
    except Exception as e:
        print(f"Error fetching threat intelligence: {e}")
        # Return some basic threats if external sources fail
        threats = get_fallback_threats()
    
    return threats[:20]  # Return top 20 threats

def fetch_cve_data():
    """Fetch recent CVE data from NIST NVD"""
    threats = []
    
    try:
        # NIST NVD API (free, no key required)
        url = "https://services.nvd.nist.gov/rest/json/cves/2.0"
        params = {
            "resultsPerPage": 10,
            "startIndex": 0,
            "pubStartDate": (datetime.now() - timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate": datetime.now().strftime("%Y-%m-%dT%H:%M:%S.000")
        }
        
        response = requests.get(url, params=params, timeout=10)
        if response.status_code == 200:
            data = response.json()
            
            for cve in data.get('vulnerabilities', [])[:5]:
                cve_data = cve.get('cve', {})
                cve_id = cve_data.get('id', 'Unknown')
                
                descriptions = cve_data.get('descriptions', [])
                description = descriptions[0].get('value', 'No description available') if descriptions else 'No description available'
                
                # Get CVSS score if available
                metrics = cve_data.get('metrics', {})
                cvss_score = 0
                severity = "medium"
                
                if 'cvssMetricV31' in metrics:
                    cvss_score = metrics['cvssMetricV31'][0].get('cvssData', {}).get('baseScore', 0)
                elif 'cvssMetricV30' in metrics:
                    cvss_score = metrics['cvssMetricV30'][0].get('cvssData', {}).get('baseScore', 0)
                
                if cvss_score >= 9.0:
                    severity = "critical"
                elif cvss_score >= 7.0:
                    severity = "high"
                elif cvss_score >= 4.0:
                    severity = "medium"
                else:
                    severity = "low"
                
                published_date = cve_data.get('published', '')
                time_ago = calculate_time_ago(published_date)
                
                threats.append({
                    "id": cve_id,
                    "title": f"{cve_id}: {description[:100]}...",
                    "description": description[:200] + "..." if len(description) > 200 else description,
                    "severity": severity,
                    "time": time_ago,
                    "tags": ["CVE", "Vulnerability", "Security Advisory"],
                    "source": "NIST NVD",
                    "cvss_score": cvss_score,
                    "cve_id": cve_id
                })
                
    except Exception as e:
        print(f"Error fetching CVE data: {e}")
    
    return threats

def fetch_malware_intelligence():
    """Fetch malware intelligence from public sources"""
    threats = []
    
    try:
        # Malware Bazaar API (free)
        url = "https://mb-api.abuse.ch/api/v1/"
        data = {
            "query": "get_recent",
            "selector": "time"
        }
        
        response = requests.post(url, data=data, timeout=10)
        if response.status_code == 200:
            result = response.json()
            
            for malware in result.get('data', [])[:3]:
                threats.append({
                    "id": f"mal_{malware.get('sha256_hash', 'unknown')[:8]}",
                    "title": f"New Malware: {malware.get('file_name', 'Unknown')}",
                    "description": f"Malware family: {malware.get('signature', 'Unknown')}. File type: {malware.get('file_type', 'Unknown')}",
                    "severity": "high",
                    "time": calculate_time_ago(malware.get('first_seen', '')),
                    "tags": ["Malware", malware.get('signature', 'Unknown'), "File Hash"],
                    "source": "MalwareBazaar",
                    "file_hash": malware.get('sha256_hash', '')
                })
                
    except Exception as e:
        print(f"Error fetching malware intelligence: {e}")
    
    return threats

def fetch_phishing_intelligence():
    """Fetch phishing URLs from public sources"""
    threats = []
    
    try:
        # PhishTank API (requires free API key, but we'll use a simple approach)
        # Alternative: OpenPhish feed
        url = "https://openphish.com/feed.txt"
        
        response = requests.get(url, timeout=10)
        if response.status_code == 200:
            urls = response.text.strip().split('\n')[:5]
            
            for i, phish_url in enumerate(urls):
                if phish_url.strip():
                    domain = phish_url.split('/')[2] if '/' in phish_url else phish_url
                    threats.append({
                        "id": f"phish_{i}_{int(datetime.now().timestamp())}",
                        "title": f"Phishing URL Detected: {domain}",
                        "description": f"Active phishing URL targeting users: {phish_url[:100]}...",
                        "severity": "high",
                        "time": "Recently detected",
                        "tags": ["Phishing", "Malicious URL", "Social Engineering"],
                        "source": "OpenPhish",
                        "url": phish_url
                    })
                    
    except Exception as e:
        print(f"Error fetching phishing intelligence: {e}")
    
    return threats

def fetch_ip_threat_intelligence():
    """Fetch IP threat intelligence"""
    threats = []
    
    try:
        # Using a simple approach - in production, you'd use AbuseIPDB API
        # For now, we'll create some based on our blocked IPs
        recent_blocked = blocked_ips_col.find({
            "blocked_at": {"$gte": datetime.now() - timedelta(hours=24)}
        }).limit(3)
        
        for blocked_ip in recent_blocked:
            threats.append({
                "id": f"ip_{blocked_ip.get('ip_address', '').replace('.', '_')}",
                "title": f"Malicious IP Blocked: {blocked_ip.get('ip_address', 'Unknown')}",
                "description": f"IP address blocked for {blocked_ip.get('attack_type', 'malicious activity')}. Reason: {blocked_ip.get('reason', 'Security violation')}",
                "severity": "medium",
                "time": calculate_time_ago(blocked_ip.get('blocked_at', datetime.now())),
                "tags": ["Malicious IP", blocked_ip.get('attack_type', 'Attack'), "Blocked"],
                "source": "SecureHeal Intelligence",
                "ip_address": blocked_ip.get('ip_address', '')
            })
            
    except Exception as e:
        print(f"Error fetching IP threat intelligence: {e}")
    
    return threats

def get_fallback_threats():
    """Fallback threats when external sources are unavailable"""
    return [
        {
            "id": "fallback_1",
            "title": "External Threat Feeds Temporarily Unavailable",
            "description": "Unable to fetch real-time threat intelligence. Please check your internet connection.",
            "severity": "low",
            "time": "Just now",
            "tags": ["System", "Connectivity"],
            "source": "SecureHeal System"
        }
    ]

def calculate_time_ago(timestamp_str):
    """Calculate human-readable time ago from timestamp string"""
    try:
        if isinstance(timestamp_str, datetime):
            timestamp = timestamp_str
        else:
            # Try different timestamp formats
            for fmt in ['%Y-%m-%dT%H:%M:%S.%fZ', '%Y-%m-%dT%H:%M:%SZ', '%Y-%m-%d %H:%M:%S']:
                try:
                    timestamp = datetime.strptime(timestamp_str, fmt)
                    break
                except ValueError:
                    continue
            else:
                return "Recently"
        
        now = datetime.now()
        diff = now - timestamp
        
        if diff.days > 0:
            return f"{diff.days} day{'s' if diff.days > 1 else ''} ago"
        elif diff.seconds > 3600:
            hours = diff.seconds // 3600
            return f"{hours} hour{'s' if hours > 1 else ''} ago"
        elif diff.seconds > 60:
            minutes = diff.seconds // 60
            return f"{minutes} minute{'s' if minutes > 1 else ''} ago"
        else:
            return "Just now"
            
    except Exception:
        return "Recently"

def calculate_real_stats(api_key, start_date, end_date):
    """Calculate real statistics from database"""
    # Date range setup
    if start_date and end_date:
        start_dt = datetime.strptime(start_date, '%Y-%m-%d')
        end_dt = datetime.strptime(end_date, '%Y-%m-%d') + timedelta(days=1)
    else:
        end_dt = datetime.now()
        start_dt = end_dt - timedelta(days=30)
    
    # Real statistics
    total_reports = get_total_reports_count(api_key)
    
    critical_threats = logs_collection.count_documents({
        "api_key": api_key,
        "status": "malicious",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    blocked_attacks = logs_collection.count_documents({
        "api_key": api_key,
        "action_taken": "block_ip",
        "timestamp": {"$gte": start_dt, "$lt": end_dt}
    })
    
    compliance_score = calculate_compliance_score(api_key)
    
    return {
        "total_reports": total_reports,
        "critical_threats": critical_threats,
        "blocked_attacks": blocked_attacks,
        "compliance_score": compliance_score
    }

def get_total_reports_count(api_key):
    """Calculate total number of available reports"""
    # Count different types of data that can generate reports
    logs_count = logs_collection.count_documents({"api_key": api_key})
    rules_count = security_rules_col.count_documents({"api_key": api_key})
    blocked_ips_count = blocked_ips_col.count_documents({"api_key": api_key})
    
    # Each significant data point can generate a report
    total_reports = 0
    if logs_count > 0:
        total_reports += 5  # Security analysis reports
    if rules_count > 0:
        total_reports += 2  # Compliance reports
    if blocked_ips_count > 0:
        total_reports += 3  # Threat intelligence reports
    
    total_reports += 2  # Performance and incident reports
    
    return total_reports

def get_critical_threats_count(api_key):
    """Count critical threats from recent data"""
    last_24h = datetime.now() - timedelta(hours=24)
    
    critical_attacks = logs_collection.count_documents({
        "api_key": api_key,
        "status": "malicious",
        "action_taken": "block_ip",
        "timestamp": {"$gte": last_24h}
    })
    
    return critical_attacks

def calculate_compliance_score(api_key):
    """Calculate compliance score based on security configuration"""
    total_rules = security_rules_col.count_documents({"api_key": api_key})
    enabled_rules = security_rules_col.count_documents({"api_key": api_key, "enabled": True})
    
    if total_rules == 0:
        return 0
    
    rule_score = (enabled_rules / total_rules) * 40  # 40% weight for rules
    
    # Check recent security effectiveness
    last_week = datetime.now() - timedelta(days=7)
    total_requests = logs_collection.count_documents({
        "api_key": api_key,
        "timestamp": {"$gte": last_week}
    })
    
    safe_requests = logs_collection.count_documents({
        "api_key": api_key,
        "status": "safe",
        "timestamp": {"$gte": last_week}
    })
    
    if total_requests > 0:
        effectiveness_score = (safe_requests / total_requests) * 60  # 60% weight for effectiveness
    else:
        effectiveness_score = 60  # Default if no data
    
    return min(100, int(rule_score + effectiveness_score))

# Export functionality with real data
@app.route('/api/export-reports')
def export_reports():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    format_type = request.args.get('format', 'pdf')
    report_type = request.args.get('type', 'all')
    period = request.args.get('period', 'month')
    start_date = request.args.get('start_date')
    end_date = request.args.get('end_date')
    
    # Get real reports data
    reports = generate_real_reports(api_key_doc['api_key'], report_type, period, start_date, end_date, 'all')
    
    if format_type == 'pdf':
        return generate_pdf_report_real(reports, api_key_doc['api_key'])
    elif format_type == 'csv':
        return generate_csv_report_real(reports)
    else:
        return jsonify({"error": "Unsupported format"}), 400

def generate_pdf_report_real(reports, api_key):
    """Generate PDF report with real data"""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        spaceAfter=30,
        textColor=colors.darkblue
    )
    story.append(Paragraph("SecureHeal Security Reports", title_style))
    story.append(Spacer(1, 12))
    
    # Summary with real stats
    stats = calculate_real_stats(api_key, None, None)
    summary_style = ParagraphStyle(
        'Summary',
        parent=styles['Normal'],
        fontSize=12,
        spaceAfter=20
    )
    story.append(Paragraph(f"Generated on: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}", summary_style))
    story.append(Paragraph(f"Total Reports: {len(reports)}", summary_style))
    story.append(Paragraph(f"Critical Threats: {stats['critical_threats']}", summary_style))
    story.append(Paragraph(f"Blocked Attacks: {stats['blocked_attacks']}", summary_style))
    story.append(Paragraph(f"Compliance Score: {stats['compliance_score']}%", summary_style))
    story.append(Spacer(1, 20))
    
    # Reports table with real data
    if reports:
        table_data = [['Title', 'Type', 'Severity', 'Date']]
        for report in reports:
            table_data.append([
                report['title'][:50] + '...' if len(report['title']) > 50 else report['title'],
                report['type'].title(),
                report['severity'].title(),
                report['date']
            ])
        
        table = Table(table_data, colWidths=[3*inch, 1*inch, 1*inch, 1*inch])
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'CENTER'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 14),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        
        story.append(table)
    else:
        story.append(Paragraph("No reports available for the selected criteria.", summary_style))
    
    doc.build(story)
    buffer.seek(0)
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f'secureheal_reports_{datetime.now().strftime("%Y%m%d")}.pdf',
        mimetype='application/pdf'
    )

def generate_csv_report_real(reports):
    """Generate CSV report with real data"""
    import csv
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Header
    writer.writerow(['Title', 'Type', 'Severity', 'Date', 'Author', 'Description', 'Tags'])
    
    # Data
    for report in reports:
        writer.writerow([
            report['title'],
            report['type'],
            report['severity'],
            report['date'],
            report['author'],
            report['description'],
            ', '.join(report.get('tags', []))
        ])
    
    response = app.response_class(
        output.getvalue(),
        mimetype='text/csv',
        headers={"Content-Disposition": f"attachment;filename=secureheal_reports_{datetime.now().strftime('%Y%m%d')}.csv"}
    )
    return response

@app.route('/api/reports/<report_id>')
def view_report_details(report_id):
    """View report details"""
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    api_key_doc = api_keys_col.find_one({"email": user_email})
    
    if not api_key_doc:
        return jsonify({"error": "API key not found"}), 404
    
    # Fetch report directly from database
    report = reports_collection.find_one({
        'id': report_id,
        'api_key': api_key_doc['api_key']
    })
    
    if not report:
        return jsonify({"error": "Report not found"}), 404
    
    # Remove MongoDB-specific fields
    report.pop('_id', None)
    report.pop('api_key', None)
    report.pop('created_at', None)
    
    if 'application/json' in request.headers.get('Accept', ''):
        return jsonify(report)
    else:
        return render_template('report_detail.html', report=report)

def generate_single_csv_report(report):
    """Generate CSV for a single report"""
    import csv
    import io
    
    output = io.StringIO()
    writer = csv.writer(output)
    
    # Header
    writer.writerow(['Field', 'Value'])
    
    # Basic report info
    writer.writerow(['Title', report['title']])
    writer.writerow(['Type', report['type']])
    writer.writerow(['Severity', report['severity']])
    writer.writerow(['Date', report['date']])
    writer.writerow(['Author', report['author']])
    writer.writerow(['Description', report['description']])
    writer.writerow(['Tags', ', '.join(report.get('tags', []))])
    
    # Report data
    if report.get('data'):
        writer.writerow(['', ''])  # Empty row
        writer.writerow(['Report Data', ''])
        for key, value in report['data'].items():
            writer.writerow([key.replace('_', ' ').title(), str(value)])
    
    response = app.response_class(
        output.getvalue(),
        mimetype='text/csv',
        headers={"Content-Disposition": f"attachment;filename=report_{report['id']}_{datetime.now().strftime('%Y%m%d')}.csv"}
    )
    return response

def generate_single_pdf_report(report, api_key):
    """Generate PDF for a single report"""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=20,
        spaceAfter=20,
        textColor=colors.darkblue
    )
    story.append(Paragraph(report['title'], title_style))
    story.append(Spacer(1, 12))
    
    # Report metadata
    meta_style = ParagraphStyle(
        'Meta',
        parent=styles['Normal'],
        fontSize=10,
        spaceAfter=10,
        textColor=colors.grey
    )
    story.append(Paragraph(f"Type: {report['type'].title()}", meta_style))
    story.append(Paragraph(f"Severity: {report['severity'].title()}", meta_style))
    story.append(Paragraph(f"Date: {report['date']}", meta_style))
    story.append(Paragraph(f"Author: {report['author']}", meta_style))
    story.append(Spacer(1, 20))
    
    # Description
    desc_style = ParagraphStyle(
        'Description',
        parent=styles['Normal'],
        fontSize=12,
        spaceAfter=15
    )
    story.append(Paragraph("Description:", styles['Heading2']))
    story.append(Paragraph(report['description'], desc_style))
    story.append(Spacer(1, 15))
    
    # Tags
    if report.get('tags'):
        story.append(Paragraph("Tags:", styles['Heading2']))
        tags_text = ", ".join(report['tags'])
        story.append(Paragraph(tags_text, desc_style))
        story.append(Spacer(1, 15))
    
    # Data section
    if report.get('data'):
        story.append(Paragraph("Report Data:", styles['Heading2']))
        for key, value in report['data'].items():
            story.append(Paragraph(f"<b>{key.replace('_', ' ').title()}:</b> {value}", desc_style))
    
    doc.build(story)
    buffer.seek(0)
    
    return send_file(
        buffer,
        as_attachment=True,
        download_name=f'report_{report["id"]}_{datetime.now().strftime("%Y%m%d")}.pdf',
        mimetype='application/pdf'
    )
def extract_email_from_payload(payload):
    """Extract email from payload string"""
    try:
        if isinstance(payload, str):
            # Try to parse as JSON first
            try:
                data = json.loads(payload)
                return data.get('email', '')
            except:
                # Use regex to find email pattern
                email_pattern = r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b'
                matches = re.findall(email_pattern, payload)
                return matches[0] if matches else ''
        elif isinstance(payload, dict):
            return payload.get('email', '')
    except:
        pass
    return ''

def store_user_behavior(email, ip_address, location, payload_length, api_key):
    """Store user behavior data for ML analysis"""
    try:
        behavior_data = {
            'email': email,
            'ip_address': ip_address,
            'location': location,
            'payload_length': payload_length,
            'timestamp': datetime.now(),
            'api_key': api_key,
            'hour_of_day': datetime.now().hour,
            'day_of_week': datetime.now().weekday()
        }
        
        print(f"[ML] Storing behavior data for {email}")
        result = user_behavior_col.insert_one(behavior_data)
        print(f"[ML] Behavior data stored with ID: {result.inserted_id}")
        
        # Update user account info
        user_accounts_col.update_one(
            {'email': email, 'api_key': api_key},
            {
                '$set': {
                    'last_login': datetime.now(),
                    'last_ip': ip_address,
                    'last_location': location
                },
                '$inc': {'login_count': 1}
            },
            upsert=True
        )
        print(f"[ML] User account updated for {email}")
        
    except Exception as e:
        print(f"[ML] Error storing user behavior: {e}")


def analyze_user_behavior(email, api_key, current_data, request_headers=None):
    """Analyze user behavior with travel detection and device fingerprinting, skipping if recently unblocked (<5 hours)"""
    try:
        print(f"[Analysis] Analyzing behavior for {email}")
        
        # Get user account data to check unblocked_at
        user_account = user_accounts_col.find_one({'email': email, 'api_key': api_key})
        unblocked_at = user_account.get('unblocked_at', None)
        
        # Check if unblocked_at exists and is recent (less than 5 hours)
        if unblocked_at:
            current_time = datetime.now()
            time_since_unblocked = (current_time - unblocked_at).total_seconds() / 3600  # hours
            if time_since_unblocked < 5:
                print(f"[Analysis] Time since unblocked: {time_since_unblocked:.1f} hours - skipping all analysis")
                return False, "SKIPPED_DUE_TO_RECENT_UNBLOCK", {}
            else:
                print(f"[Analysis] Time since unblocked: {time_since_unblocked:.1f} hours - proceeding with analysis")
        else:
            print(f"[Analysis] No unblocked_at timestamp found - proceeding with analysis")
        
        # Extract device fingerprint
        user_agent = current_data.get('user_agent', '')
        device_hash, device_info = extract_device_fingerprint(user_agent, request_headers or {})
        
        # Get historical behavior data for this user (last 60 days for better travel analysis)
        historical_data = list(user_behavior_col.find({
            'email': email,
            'api_key': api_key,
            'timestamp': {'$gte': datetime.now() - timedelta(days=60)}
        }).sort('timestamp', 1))  # Sort by time ascending
        
        print(f"[Analysis] Found {len(historical_data)} historical records")
        
        if len(historical_data) < 3:
            print(f"[Analysis] Insufficient data for analysis ({len(historical_data)} records)")
            return False, "Insufficient data", {}
        
        # Enhanced anomaly detection with travel analysis
        current_location = current_data['location']
        current_time = datetime.now()
        
        # Check for rapid location changes (impossible travel)
        rapid_travel_detected = False
        travel_anomalies = []
        
        recent_logins = historical_data[-5:] if len(historical_data) >= 5 else historical_data
        
        for i, login in enumerate(recent_logins):
            time_diff = (current_time - login['timestamp']).total_seconds() / 3600  # hours
            
            if time_diff > 0:  # Only check if current login is after historical login
                is_feasible, distance, reason = calculate_travel_feasibility(
                    login['location'], current_location, time_diff
                )
                
                if not is_feasible and distance > 100:  # Only flag if significant distance
                    rapid_travel_detected = True
                    travel_anomalies.append({
                        'from_location': f"{login['location'].get('city', 'Unknown')}, {login['location'].get('country', 'Unknown')}",
                        'to_location': f"{current_location.get('city', 'Unknown')}, {current_location.get('country', 'Unknown')}",
                        'distance_km': distance,
                        'time_hours': time_diff,
                        'required_speed_kmh': distance / time_diff if time_diff > 0 else 0,
                        'reason': reason,
                        'previous_login': login['timestamp'].isoformat()
                    })
                    print(f"[Analysis] Impossible travel detected: {distance:.1f}km in {time_diff:.1f}h ({reason})")
        
        # Device fingerprint analysis
        device_change_detected = False
        device_anomalies = []
        
        # Check for device consistency
        recent_devices = [login.get('device_hash', 'unknown') for login in historical_data[-3:]]
        unique_recent_devices = set(recent_devices)
        
        if device_hash not in unique_recent_devices and len(unique_recent_devices) > 0:
            device_change_detected = True
            device_anomalies.append({
                'current_device': device_hash,
                'recent_devices': list(unique_recent_devices),
                'device_info': device_info
            })
            print(f"[Analysis] New device detected: {device_hash}")
        
        # Enhanced deviation analysis
        location_distance = 0
        hour_diff = 0
        size_diff = 0
        significant_deviations = 0
        
        if len(historical_data) >= 5:
            # Location analysis
            historical_locations = [(d['location']['latitude'], d['location']['longitude']) for d in historical_data]
            
            # Calculate average location
            avg_lat = np.mean([loc[0] for loc in historical_locations])
            avg_lon = np.mean([loc[1] for loc in historical_locations])
            
            # Calculate distance from average location
            current_coords = (current_data['location']['latitude'], current_data['location']['longitude'])
            avg_coords = (avg_lat, avg_lon)
            
            try:
                location_distance = geodesic(current_coords, avg_coords).kilometers
            except:
                # Fallback to simple distance calculation
                lat_diff = abs(current_data['location']['latitude'] - avg_lat)
                lon_diff = abs(current_data['location']['longitude'] - avg_lon)
                location_distance = np.sqrt(lat_diff**2 + lon_diff**2) * 111  # Rough km conversion
            
            # Time pattern analysis
            historical_hours = [d['hour_of_day'] for d in historical_data]
            avg_hour = np.mean(historical_hours)
            hour_diff = min(abs(current_data['hour_of_day'] - avg_hour), 
                          24 - abs(current_data['hour_of_day'] - avg_hour))  # Circular time
            
            # Payload size analysis
            historical_sizes = [d['payload_length'] for d in historical_data]
            avg_size = np.mean(historical_sizes)
            size_diff = abs(current_data['payload_length'] - avg_size) / max(avg_size, 1)
            
            # Determine significant deviations with travel consideration
            if location_distance > 500 and not rapid_travel_detected:  # Large distance but feasible travel
                significant_deviations += 0.5  # Partial deviation for legitimate travel
            elif location_distance > 200:  # Moderate distance
                significant_deviations += 1
                
            if hour_diff > 8:  # More than 8 hours difference (timezone consideration)
                significant_deviations += 1
                
            if size_diff > 0.7:  # 70% size difference
                significant_deviations += 1
        
        # Final anomaly determination
        is_anomaly = False
        anomaly_reasons = []
        
        # Critical: Impossible travel
        if rapid_travel_detected:
            is_anomaly = True
            anomaly_reasons.append("Impossible travel detected")
        
        # Medium: Device change + location change
        elif device_change_detected and location_distance > 1000:
            is_anomaly = True
            anomaly_reasons.append("New device from distant location")
        
        # Low: Only if very high deviations
        elif significant_deviations >= 3:
            is_anomaly = True
            anomaly_reasons.append("Multiple significant behavioral deviations")
        
        print(f"[Analysis] Final decision: {'ANOMALY' if is_anomaly else 'NORMAL'} - {', '.join(anomaly_reasons) if anomaly_reasons else 'Normal behavior'}")
        
        # Compile detailed anomaly information
        anomaly_details = {
            'location_distance_km': float(location_distance),
            'hour_deviation': float(hour_diff),
            'size_deviation': float(size_diff),
            'significant_deviations': float(significant_deviations),
            'historical_records': len(historical_data),
            'device_hash': device_hash,
            'device_change_detected': device_change_detected,
            'device_anomalies': device_anomalies,
            'rapid_travel_detected': rapid_travel_detected,
            'travel_anomalies': travel_anomalies,
            'anomaly_reasons': anomaly_reasons,
            'current_location': {
                'city': current_location.get('city', 'Unknown'),
                'country': current_location.get('country', 'Unknown'),
                'coordinates': [current_location.get('latitude', 0), current_location.get('longitude', 0)]
            }
        }
        
        return is_anomaly, "ANOMALY_DETECTED" if is_anomaly else "NORMAL", anomaly_details
        
    except Exception as e:
        print(f"[Analysis] Error in analysis: {e}")
        import traceback
        traceback.print_exc()
        return False, "ERROR", {"error": str(e)}

def store_user_behavior_enhanced(email, ip_address, location, payload_length, api_key, user_agent, device_hash, device_info):
    """Enhanced user behavior storage with device fingerprinting"""
    try:
        behavior_data = {
            'email': email,
            'ip_address': ip_address,
            'location': location,
            'payload_length': payload_length,
            'timestamp': datetime.now(),
            'api_key': api_key,
            'hour_of_day': datetime.now().hour,
            'day_of_week': datetime.now().weekday(),
            'user_agent': user_agent,
            'device_hash': device_hash,
            'device_info': device_info
        }
        
        print(f"[ML] Storing enhanced behavior data for {email} with device {device_hash}")
        result = user_behavior_col.insert_one(behavior_data)
        print(f"[ML] Enhanced behavior data stored with ID: {result.inserted_id}")
        
        # Update user account info with device tracking
        user_accounts_col.update_one(
            {'email': email, 'api_key': api_key},
            {
                '$set': {
                    'last_login': datetime.now(),
                    'last_ip': ip_address,
                    'last_location': location,
                    'last_device_hash': device_hash,
                    'last_user_agent': user_agent
                },
                '$inc': {'login_count': 1},
                '$addToSet': {'known_devices': device_hash}  # Track all known devices
            },
            upsert=True
        )
        print(f"[ML] User account updated for {email} with device tracking")
        
    except Exception as e:
        print(f"[ML] Error storing enhanced user behavior: {e}")

def send_enhanced_anomaly_notification(client_email, email, anomaly_details):
    """Send enhanced anomaly notification with travel and device details"""
    try:
        
        # Enhance anomaly details for email
        enhanced_details = {
            'email': email,
            'ip_address': anomaly_details.get('ip_address', 'Unknown'),
            'timestamp': datetime.now(),
            'location': anomaly_details.get('current_location', {}),
            'anomaly_details': anomaly_details,
            'travel_detected': anomaly_details.get('rapid_travel_detected', False),
            'device_change': anomaly_details.get('device_change_detected', False),
            'severity': 'critical' if anomaly_details.get('rapid_travel_detected') else 'high'
        }
        
        # Send email notification
        email_sent, provider = send_attack_notification_email(client_email, enhanced_details)
        
        if email_sent:
            print(f"[EMAIL] Enhanced anomaly notification sent successfully to {client_email} via {provider}")
            return True
        else:
            print(f"[EMAIL] Failed to send enhanced anomaly notification to {client_email}")
            return False
            
    except Exception as e:
        print(f"[EMAIL] Error sending enhanced anomaly notification: {e}")
        return False
    

def create_anomaly_alert(email, ip_address, location, anomaly_details, api_key):
    """
    Create an anomaly alert in the database and block the user's account.
    
    Args:
        email (str): User's email
        ip_address (str): Detected IP address
        location (dict): Location object (e.g., {'country': '', 'city': '', 'lat': ..., 'lon': ...})
        anomaly_details (dict): Details from ML anomaly detection
        api_key (str): API key for the user

    Returns:
        str or None: ID of the created alert or None if failed
    """
    try:
        alert_data = {
            'email': email,
            'ip_address': ip_address,
            'location': location,
            'anomaly_details': anomaly_details,
            'timestamp': datetime.now(),
            'api_key': api_key,
            'status': 'active',
            'severity': 'high',
            'auto_blocked': True
        }

        print(f"[ML] Creating anomaly alert for {email}")
        result = anomaly_alerts_col.insert_one(alert_data)
        alert_id = str(result.inserted_id)

        print(f"[ML] Alert created with ID: {alert_id}")

        # Block the associated account
        user_accounts_col.update_one(
            {'email': email, 'api_key': api_key},
            {'$set': {
                'blocked': True,
                'blocked_at': datetime.now(),
                'blocked_reason': 'Anomalous login behavior detected',
                'alert_id': alert_id
            }}
        )

        print(f"[ML] Account {email} has been blocked")

        return alert_id

    except Exception as e:
        print(f"[ML] Error creating anomaly alert: {e}")
        import traceback
        traceback.print_exc()
        return None


def is_account_blocked(email, api_key):
    """Check if account is blocked"""
    try:
        account = user_accounts_col.find_one({'email': email, 'api_key': api_key})
        is_blocked = account and account.get('blocked', False)
        if is_blocked:
            print(f"[ML] Account {email} is blocked")
        return is_blocked
    except Exception as e:
        print(f"[ML] Error checking account status: {e}")
        return False
    



@app.route('/analyst/complaint')
def complaint():
    if 'user_id' not in session:
        flash('You must be logged in to view this page.', 'danger')
        return redirect(url_for('login'))

    user_email = session['email']
    user_id = session['user_id']
    
    # Get user info
    user = users_collection.find_one({"_id": ObjectId(user_id)})
    user_info = {
        "name": user.get("organization", user_email.split("@")[0]),
        "email": user_email
    }
    
    # Get user's complaints
    user_complaints = list(complaints_col.find({
        "user_email": user_email
    }).sort("created_at", -1))
    
    # Format complaints for display
    formatted_complaints = []
    for complaint in user_complaints:
        formatted_complaint = {
            "id": str(complaint["_id"]),
            "title": complaint["title"],
            "description": complaint["description"],
            "category": complaint["category"],
            "priority": complaint["priority"],
            "status": complaint["status"],
            "created_at": complaint["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": complaint.get("updated_at", complaint["created_at"]).strftime("%Y-%m-%d %H:%M:%S"),
            "admin_response": complaint.get("admin_response", ""),
            "resolved_at": complaint.get("resolved_at", "").strftime("%Y-%m-%d %H:%M:%S") if complaint.get("resolved_at") else ""
        }
        formatted_complaints.append(formatted_complaint)
    
    return render_template('complaint.html', user=user_info, complaints=formatted_complaints)

@app.route('/api/complaints', methods=['POST'])
def create_complaint():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    user_id = session['user_id']
    
    data = request.get_json()
    
    # Validate required fields
    required_fields = ['title', 'description', 'category', 'priority']
    for field in required_fields:
        if not data.get(field):
            return jsonify({"error": f"{field.title()} is required"}), 400
    
    # Create complaint document
    complaint_data = {
        "user_email": user_email,
        "user_id": user_id,
        "title": data["title"].strip(),
        "description": data["description"].strip(),
        "category": data["category"],
        "priority": data["priority"],
        "status": "open",
        "created_at": datetime.now(),
        "updated_at": datetime.now(),
        "admin_response": "",
        "resolved_at": None
    }
    
    try:
        result = complaints_col.insert_one(complaint_data)
        return jsonify({
            "success": True,
            "message": "Complaint submitted successfully",
            "complaint_id": str(result.inserted_id)
        }), 201
    except Exception as e:
        return jsonify({"error": "Failed to create complaint"}), 500

@app.route('/api/complaints/<complaint_id>')
def get_complaint_details(complaint_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    
    try:
        complaint = complaints_col.find_one({
            "_id": ObjectId(complaint_id),
            "user_email": user_email
        })
        
        if not complaint:
            return jsonify({"error": "Complaint not found"}), 404
        
        complaint_details = {
            "id": str(complaint["_id"]),
            "title": complaint["title"],
            "description": complaint["description"],
            "category": complaint["category"],
            "priority": complaint["priority"],
            "status": complaint["status"],
            "created_at": complaint["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": complaint.get("updated_at", complaint["created_at"]).strftime("%Y-%m-%d %H:%M:%S"),
            "admin_response": complaint.get("admin_response", ""),
            "resolved_at": complaint.get("resolved_at", "").strftime("%Y-%m-%d %H:%M:%S") if complaint.get("resolved_at") else ""
        }
        
        return jsonify(complaint_details)
        
    except Exception as e:
        return jsonify({"error": "Invalid complaint ID"}), 400

@app.route('/api/complaints/<complaint_id>', methods=['PUT'])
def update_complaint(complaint_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    data = request.get_json()
    
    try:
        # Only allow users to update their own complaints and only if status is 'open'
        complaint = complaints_col.find_one({
            "_id": ObjectId(complaint_id),
            "user_email": user_email,
            "status": "open"
        })
        
        if not complaint:
            return jsonify({"error": "Complaint not found or cannot be updated"}), 404
        
        update_data = {
            "updated_at": datetime.now()
        }
        
        # Allow updating title, description, category, priority
        allowed_fields = ['title', 'description', 'category', 'priority']
        for field in allowed_fields:
            if field in data:
                update_data[field] = data[field].strip() if isinstance(data[field], str) else data[field]
        
        result = complaints_col.update_one(
            {"_id": ObjectId(complaint_id)},
            {"$set": update_data}
        )
        
        if result.modified_count > 0:
            return jsonify({"success": True, "message": "Complaint updated successfully"})
        else:
            return jsonify({"error": "No changes made"}), 400
            
    except Exception as e:
        return jsonify({"error": "Failed to update complaint"}), 500

@app.route('/api/complaints/<complaint_id>', methods=['DELETE'])
def delete_complaint(complaint_id):
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    
    try:
        # Only allow users to delete their own complaints and only if status is 'open'
        result = complaints_col.delete_one({
            "_id": ObjectId(complaint_id),
            "user_email": user_email,
            "status": "open"
        })
        
        if result.deleted_count > 0:
            return jsonify({"success": True, "message": "Complaint deleted successfully"})
        else:
            return jsonify({"error": "Complaint not found or cannot be deleted"}), 404
            
    except Exception as e:
        return jsonify({"error": "Failed to delete complaint"}), 500

@app.route('/api/complaints')
def get_user_complaints():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    
    # Get pagination parameters
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 10))
    status_filter = request.args.get('status', 'all')
    category_filter = request.args.get('category', 'all')
    
    # Build query
    query = {"user_email": user_email}
    if status_filter != 'all':
        query['status'] = status_filter
    if category_filter != 'all':
        query['category'] = category_filter
    
    # Get total count for pagination
    total_complaints = complaints_col.count_documents(query)
    
    # Get complaints with pagination
    skip = (page - 1) * per_page
    complaints_cursor = complaints_col.find(query).sort("created_at", -1).skip(skip).limit(per_page)
    
    complaints = []
    for complaint in complaints_cursor:
        formatted_complaint = {
            "id": str(complaint["_id"]),
            "title": complaint["title"],
            "description": complaint["description"][:100] + "..." if len(complaint["description"]) > 100 else complaint["description"],
            "category": complaint["category"],
            "priority": complaint["priority"],
            "status": complaint["status"],
            "created_at": complaint["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": complaint.get("updated_at", complaint["created_at"]).strftime("%Y-%m-%d %H:%M:%S")
        }
        complaints.append(formatted_complaint)
    
    # Calculate pagination info
    total_pages = (total_complaints + per_page - 1) // per_page
    has_prev = page > 1
    has_next = page < total_pages
    
    return jsonify({
        "complaints": complaints,
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total_complaints,
            "total_pages": total_pages,
            "has_prev": has_prev,
            "has_next": has_next
        }
    })

@app.route('/api/complaint-stats')
def get_complaint_stats():
    if 'user_id' not in session:
        return jsonify({"error": "Unauthorized"}), 401
    
    user_email = session['email']
    
    # Get complaint statistics
    total_complaints = complaints_col.count_documents({"user_email": user_email})
    open_complaints = complaints_col.count_documents({"user_email": user_email, "status": "open"})
    in_progress_complaints = complaints_col.count_documents({"user_email": user_email, "status": "in_progress"})
    resolved_complaints = complaints_col.count_documents({"user_email": user_email, "status": "resolved"})
    closed_complaints = complaints_col.count_documents({"user_email": user_email, "status": "closed"})
    
    # Get recent activity (last 7 days)
    week_ago = datetime.now() - timedelta(days=7)
    recent_complaints = complaints_col.count_documents({
        "user_email": user_email,
        "created_at": {"$gte": week_ago}
    })
    
    return jsonify({
        "total_complaints": total_complaints,
        "open_complaints": open_complaints,
        "in_progress_complaints": in_progress_complaints,
        "resolved_complaints": resolved_complaints,
        "closed_complaints": closed_complaints,
        "recent_complaints": recent_complaints
    })

@app.route('/admin/complaints')
def admin_complaints():
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    
    # Get all complaints for admin view
    complaints = list(complaints_col.find({}).sort("created_at", -1))
    
    formatted_complaints = []
    for complaint in complaints:
        formatted_complaint = {
            "id": str(complaint["_id"]),
            "user_email": complaint["user_email"],
            "title": complaint["title"],
            "description": complaint["description"],
            "category": complaint["category"],
            "priority": complaint["priority"],
            "status": complaint["status"],
            "created_at": complaint["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": complaint.get("updated_at", complaint["created_at"]).strftime("%Y-%m-%d %H:%M:%S"),
            "admin_response": complaint.get("admin_response", "")
        }
        formatted_complaints.append(formatted_complaint)
    
    return render_template('admin_complaints.html', complaints=formatted_complaints)

@app.route('/api/admin/complaints/<complaint_id>/respond', methods=['POST'])
def admin_respond_to_complaint(complaint_id):
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    data = request.get_json()
    admin_response = data.get('response', '').strip()
    new_status = data.get('status', 'in_progress')
    
    if not admin_response:
        return jsonify({"error": "Response is required"}), 400
    
    try:
        update_data = {
            "admin_response": admin_response,
            "status": new_status,
            "updated_at": datetime.now()
        }
        
        if new_status in ['resolved', 'closed']:
            update_data["resolved_at"] = datetime.now()
        
        result = complaints_col.update_one(
            {"_id": ObjectId(complaint_id)},
            {"$set": update_data}
        )
        
        if result.modified_count > 0:
            return jsonify({"success": True, "message": "Response added successfully"})
        else:
            return jsonify({"error": "Complaint not found"}), 404
            
    except Exception as e:
        return jsonify({"error": "Failed to add response"}), 500
    
@app.route('/api/admin/complaint-stats')
def get_admin_complaint_stats():
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    # Get complaint statistics for all users
    total_complaints = complaints_col.count_documents({})
    open_complaints = complaints_col.count_documents({"status": "open"})
    in_progress_complaints = complaints_col.count_documents({"status": "in_progress"})
    resolved_complaints = complaints_col.count_documents({"status": "resolved"})
    closed_complaints = complaints_col.count_documents({"status": "closed"})
    
    # Get recent activity (last 7 days)
    week_ago = datetime.now() - timedelta(days=7)
    recent_complaints = complaints_col.count_documents({
        "created_at": {"$gte": week_ago}
    })
    
    return jsonify({
        "total_complaints": total_complaints,
        "open_complaints": open_complaints,
        "in_progress_complaints": in_progress_complaints,
        "resolved_complaints": resolved_complaints,
        "closed_complaints": closed_complaints,
        "recent_complaints": recent_complaints
    })

@app.route('/api/admin/complaints')
def get_admin_complaints():
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    # Get pagination and filter parameters
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 10))
    status_filter = request.args.get('status', 'all')
    category_filter = request.args.get('category', 'all')
    priority_filter = request.args.get('priority', 'all')
    
    # Build query
    query = {}
    if status_filter != 'all':
        query['status'] = status_filter
    if category_filter != 'all':
        query['category'] = category_filter
    if priority_filter != 'all':
        query['priority'] = priority_filter
    
    # Get total count for pagination
    total_complaints = complaints_col.count_documents(query)
    
    # Get complaints with pagination
    skip = (page - 1) * per_page
    complaints_cursor = complaints_col.find(query).sort("created_at", -1).skip(skip).limit(per_page)
    
    complaints = []
    for complaint in complaints_cursor:
        formatted_complaint = {
            "id": str(complaint["_id"]),
            "user_email": complaint["user_email"],
            "title": complaint["title"],
            "description": complaint["description"][:100] + "..." if len(complaint["description"]) > 100 else complaint["description"],
            "category": complaint["category"],
            "priority": complaint["priority"],
            "status": complaint["status"],
            "created_at": complaint["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": complaint.get("updated_at", complaint["created_at"]).strftime("%Y-%m-%d %H:%M:%S"),
            "admin_response": complaint.get("admin_response", "")
        }
        complaints.append(formatted_complaint)
    
    # Calculate pagination info
    total_pages = (total_complaints + per_page - 1) // per_page
    has_prev = page > 1
    has_next = page < total_pages
    
    return jsonify({
        "complaints": complaints,
        "pagination": {
            "page": page,
            "per_page": per_page,
            "total": total_complaints,
            "total_pages": total_pages,
            "has_prev": has_prev,
            "has_next": has_next
        }
    })

@app.route('/api/admin/complaints/<complaint_id>')
def get_admin_complaint_details(complaint_id):
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        complaint = complaints_col.find_one({"_id": ObjectId(complaint_id)})
        
        if not complaint:
            return jsonify({"error": "Complaint not found"}), 404
        
        complaint_details = {
            "id": str(complaint["_id"]),
            "user_email": complaint["user_email"],
            "title": complaint["title"],
            "description": complaint["description"],
            "category": complaint["category"],
            "priority": complaint["priority"],
            "status": complaint["status"],
            "created_at": complaint["created_at"].strftime("%Y-%m-%d %H:%M:%S"),
            "updated_at": complaint.get("updated_at", complaint["created_at"]).strftime("%Y-%m-%d %H:%M:%S"),
            "admin_response": complaint.get("admin_response", ""),
            "resolved_at": complaint.get("resolved_at", "").strftime("%Y-%m-%d %H:%M:%S") if complaint.get("resolved_at") else ""
        }
        
        return jsonify(complaint_details)
        
    except Exception as e:
        return jsonify({"error": "Invalid complaint ID"}), 400
    


def calculate_percentage_change(current, previous):
    """Calculate percentage change between two values"""
    if previous == 0:
        return 100 if current > 0 else 0
    return round(((current - previous) / previous) * 100, 1)

# Complete set of admin routes - add these to your main app.py file

# Admin Rules Management Route
@app.route('/admin/rules')
def admin_rules():
    """Admin rules management page"""
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    
    return render_template('admin_rules.html')

# Admin Rules Statistics API
@app.route('/api/admin/rules-stats')
def get_admin_rules_stats():
    """API endpoint for admin rules statistics"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Count total security rules across all users
        total_rules = security_rules_col.count_documents({})
        
        # Count active rules
        active_rules = security_rules_col.count_documents({"enabled": True})
        
        # Count users with custom rules
        users_with_rules = len(security_rules_col.distinct("api_key"))
        
        # Count blocked IPs
        blocked_ips = blocked_ips_col.count_documents({"status": "active"})
        
        return jsonify({
            "total_rules": total_rules,
            "active_rules": active_rules,
            "custom_rules": users_with_rules,
            "blocked_ips": blocked_ips
        })
        
    except Exception as e:
        print(f"Error getting rules stats: {e}")
        return jsonify({
            "total_rules": 0,
            "active_rules": 0,
            "custom_rules": 0,
            "blocked_ips": 0
        })

# Admin Users Rules API
@app.route('/api/admin/users-rules')
def get_admin_users_rules():
    """API endpoint for admin users rules management"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 10))
        status_filter = request.args.get('status', 'all')
        plan_filter = request.args.get('plan', 'all')
        rules_filter = request.args.get('rules', 'all')
        search = request.args.get('search', '')
        
        # Build user query
        user_query = {}
        if search:
            user_query = {
                "$or": [
                    {"email": {"$regex": search, "$options": "i"}},
                    {"organization": {"$regex": search, "$options": "i"}}
                ]
            }
        if status_filter != 'all':
            user_query['status'] = status_filter

        # Get total count for pagination
        total_users = users_collection.count_documents(user_query)
        
        # Get users with pagination
        skip = (page - 1) * per_page
        users = list(users_collection.find(user_query).skip(skip).limit(per_page))

        enhanced_users = []
        for user in users:
            api_key_data = api_keys_col.find_one({"email": user["email"]})
            
            if not api_key_data:
                # Include users without API keys
                enhanced_user = {
                    'id': str(user['_id']),
                    'email': user['email'],
                    'organization': user.get('organization', 'N/A'),
                    'plan': 'No API Key',
                    'status': user.get('status', 'unblocked'),
                    'rules_count': 0,
                    'custom_rules': 0,
                    'last_updated': 'Never'
                }
                enhanced_users.append(enhanced_user)
                continue
            
            # Get rules count for this user
            rules_count = security_rules_col.count_documents({"api_key": api_key_data["api_key"]})
            active_rules_count = security_rules_col.count_documents({
                "api_key": api_key_data["api_key"],
                "enabled": True
            })
            
            plan = api_key_data.get('plan_name', 'Free')
            
            # Apply plan filter
            if plan_filter != 'all' and plan != plan_filter:
                continue
            
            # Apply rules filter
            if rules_filter == 'custom' and rules_count == 0:
                continue
            elif rules_filter == 'default' and rules_count > 0:
                continue
            
            # Get last rule update time
            last_rule = security_rules_col.find_one(
                {"api_key": api_key_data["api_key"]},
                sort=[("updated_at", -1)]
            )
            last_updated = "Never"
            if last_rule and last_rule.get('updated_at'):
                if isinstance(last_rule['updated_at'], datetime):
                    last_updated = last_rule['updated_at'].strftime("%Y-%m-%d %H:%M:%S")
                else:
                    last_updated = str(last_rule['updated_at'])
            
            enhanced_user = {
                'id': str(user['_id']),
                'email': user['email'],
                'organization': user.get('organization', 'N/A'),
                'plan': plan,
                'status': user.get('status', 'unblocked'),
                'rules_count': rules_count,
                'custom_rules': active_rules_count,
                'last_updated': last_updated
            }
            enhanced_users.append(enhanced_user)

        # Calculate pagination info
        total_pages = (len(enhanced_users) + per_page - 1) // per_page if enhanced_users else 1

        return jsonify({
            "users": enhanced_users,
            "pagination": {
                "page": page,
                "per_page": per_page,
                "total": len(enhanced_users),
                "total_pages": total_pages,
                "has_prev": page > 1,
                "has_next": page < total_pages
            }
        })
        
    except Exception as e:
        print(f"Error getting admin users rules: {e}")
        return jsonify({"error": "Failed to load users", "details": str(e)}), 500

# Get specific user's rules
@app.route('/api/admin/users/<user_id>/rules')
def get_admin_user_rules(user_id):
    """Get specific user's rules configuration for admin"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Get user info
        user = users_collection.find_one({"_id": ObjectId(user_id)})
        if not user:
            return jsonify({"error": "User not found"}), 404
        
        api_key_data = api_keys_col.find_one({"email": user["email"]})
        if not api_key_data:
            return jsonify({"error": "User has no API key"}), 404
        
        # Prepare user info
        user_info = {
            "email": user["email"],
            "organization": user.get("organization", "N/A"),
            "plan": api_key_data.get('plan_name', 'Free'),
            "status": user.get("status", "unblocked")
        }
        
        # Get user's security rules
        rules = list(security_rules_col.find({"api_key": api_key_data["api_key"]}))
        
        # Format rules for frontend
        formatted_rules = []
        for rule in rules:
            formatted_rule = {
                "id": str(rule["_id"]),
                "name": rule.get("rule_name", "Unnamed Rule"),
                "type": rule.get("attack_type", "Unknown"),
                "description": rule.get("description", "No description"),
                "severity": rule.get("severity", "medium"),
                "enabled": rule.get("enabled", True),
                "patterns": rule.get("patterns", []),
                "action": rule.get("action", "log"),
                "created_at": rule.get("created_at", "").strftime("%Y-%m-%d %H:%M:%S") if isinstance(rule.get("created_at"), datetime) else str(rule.get("created_at", "")),
                "updated_at": rule.get("updated_at", "").strftime("%Y-%m-%d %H:%M:%S") if isinstance(rule.get("updated_at"), datetime) else str(rule.get("updated_at", ""))
            }
            formatted_rules.append(formatted_rule)
        
        return jsonify({
            "user": user_info,
            "rules": formatted_rules
        })
        
    except Exception as e:
        print(f"Error getting admin user rules: {e}")
        return jsonify({"error": str(e)}), 500

# Update user's rules
@app.route('/api/admin/users/<user_id>/rules', methods=['PUT'])
def update_admin_user_rules(user_id):
    """Update specific user's rules from admin interface"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Get user info
        user = users_collection.find_one({"_id": ObjectId(user_id)})
        if not user:
            return jsonify({"error": "User not found"}), 404
        
        api_key_data = api_keys_col.find_one({"email": user["email"]})
        if not api_key_data:
            return jsonify({"error": "User has no API key"}), 404
        
        data = request.get_json()
        rules = data.get('rules', [])
        
        # Update each rule's enabled status
        updated_count = 0
        for rule_update in rules:
            rule_id = rule_update.get('id')
            enabled = rule_update.get('enabled', True)
            
            if rule_id:
                try:
                    result = security_rules_col.update_one(
                        {
                            "_id": ObjectId(rule_id),
                            "api_key": api_key_data["api_key"]
                        },
                        {
                            "$set": {
                                "enabled": enabled,
                                "updated_at": datetime.now()
                            }
                        }
                    )
                    if result.modified_count > 0:
                        updated_count += 1
                except Exception as e:
                    print(f"Error updating rule {rule_id}: {e}")
        
        return jsonify({
            "success": True, 
            "message": f"Updated {updated_count} rules successfully"
        })
        
    except Exception as e:
        print(f"Error updating admin user rules: {e}")
        return jsonify({"error": str(e)}), 500

# Reset user's rules
@app.route('/api/admin/users/<user_id>/rules/reset', methods=['POST'])
def reset_admin_user_rules(user_id):
    """Reset specific user's rules from admin interface"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Get user info
        user = users_collection.find_one({"_id": ObjectId(user_id)})
        if not user:
            return jsonify({"error": "User not found"}), 404
        
        api_key_data = api_keys_col.find_one({"email": user["email"]})
        if not api_key_data:
            return jsonify({"error": "User has no API key"}), 404
        
        # Reset all user's rules to default (disable all custom rules)
        result = security_rules_col.update_many(
            {"api_key": api_key_data["api_key"]},
            {
                "$set": {
                    "enabled": False,
                    "updated_at": datetime.now()
                }
            }
        )
        
        return jsonify({
            "success": True, 
            "message": f"Reset {result.modified_count} rules to default"
        })
        
    except Exception as e:
        print(f"Error resetting admin user rules: {e}")
        return jsonify({"error": str(e)}), 500

# Add new rule
@app.route('/api/rules', methods=['POST'])
def add_global_rule():
    """Add a new rule for a specific user"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['user_email', 'rule_name', 'attack_type', 'severity']
        for field in required_fields:
            if not data.get(field):
                return jsonify({"error": f"{field.replace('_', ' ').title()} is required"}), 400
        
        # Get user's API key
        api_key_data = api_keys_col.find_one({"email": data["user_email"]})
        if not api_key_data:
            return jsonify({"error": "User not found or has no API key"}), 404
        
        # Parse patterns if provided
        patterns = []
        if data.get("patterns"):
            try:
                if isinstance(data["patterns"], str):
                    patterns = [p.strip() for p in data["patterns"].split(',') if p.strip()]
                elif isinstance(data["patterns"], list):
                    patterns = data["patterns"]
            except:
                patterns = []
        
        # Create rule document
        rule_doc = {
            "api_key": api_key_data["api_key"],
            "rule_name": data["rule_name"],
            "attack_type": data["attack_type"],
            "description": data.get("description", ""),
            "patterns": patterns,
            "severity": data["severity"],
            "action": data.get("action", "log"),
            "enabled": True,
            "created_at": datetime.now(),
            "updated_at": datetime.now()
        }
        
        result = security_rules_col.insert_one(rule_doc)
        
        return jsonify({
            "success": True,
            "message": "Rule added successfully",
            "rule_id": str(result.inserted_id)
        })
        
    except Exception as e:
        print(f"Error adding rule: {e}")
        return jsonify({"error": str(e)}), 500

# Delete rule
@app.route('/api/admin/rules/<rule_id>', methods=['DELETE'])
def delete_admin_rule(rule_id):
    """Delete a specific rule from admin interface"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        result = security_rules_col.delete_one({"_id": ObjectId(rule_id)})
        
        if result.deleted_count > 0:
            return jsonify({"success": True, "message": "Rule deleted successfully"})
        else:
            return jsonify({"error": "Rule not found"}), 404
        
    except Exception as e:
        print(f"Error deleting admin rule: {e}")
        return jsonify({"error": str(e)}), 500

# Export rules
@app.route('/api/export-rules')
def export_rules():
    """Export rules configuration"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        from flask import make_response
        import csv
        import io
        
        format_type = request.args.get('format', 'json')
        
        # Get all users with their rules
        users = list(users_collection.find({}))
        export_data = []
        
        for user in users:
            api_key_data = api_keys_col.find_one({"email": user["email"]})
            if not api_key_data:
                continue
            
            # Get user's rules
            rules = list(security_rules_col.find({"api_key": api_key_data["api_key"]}))
            
            user_export = {
                "email": user["email"],
                "organization": user.get("organization", "N/A"),
                "status": user.get("status", "unblocked"),
                "plan": api_key_data.get("plan_name", "Free"),
                "rules_count": len(rules),
                "active_rules": len([r for r in rules if r.get("enabled", True)]),
                "rules": []
            }
            
            for rule in rules:
                rule_export = {
                    "name": rule.get("rule_name", ""),
                    "type": rule.get("attack_type", ""),
                    "severity": rule.get("severity", ""),
                    "enabled": rule.get("enabled", True),
                    "action": rule.get("action", ""),
                    "patterns": rule.get("patterns", [])
                }
                user_export["rules"].append(rule_export)
            
            export_data.append(user_export)
        
        if format_type == 'json':
            response = make_response(json.dumps(export_data, indent=2, default=str))
            response.headers['Content-Type'] = 'application/json'
            response.headers['Content-Disposition'] = 'attachment; filename=user_rules_export.json'
        else:
            # CSV format
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write header
            writer.writerow(['Email', 'Organization', 'Status', 'Plan', 'Total Rules', 'Active Rules'])
            
            # Write data
            for user_data in export_data:
                writer.writerow([
                    user_data['email'],
                    user_data['organization'],
                    user_data['status'],
                    user_data['plan'],
                    user_data['rules_count'],
                    user_data['active_rules']
                ])
            
            response = make_response(output.getvalue())
            response.headers['Content-Type'] = 'text/csv'
            response.headers['Content-Disposition'] = 'attachment; filename=user_rules_export.csv'
        
        return response
        
    except Exception as e:
        print(f"Error exporting rules: {e}")
        return jsonify({"error": str(e)}), 500

# View user logs
@app.route('/admin/users/<user_id>/logs')
def admin_user_logs(user_id):
    """Admin page to view specific user's logs"""
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    
    try:
        # Get user info
        user = users_collection.find_one({"_id": ObjectId(user_id)})
        if not user:
            flash('User not found.', 'error')
            return redirect(url_for('admin_dashboard'))
        
        api_key_data = api_keys_col.find_one({"email": user["email"]})
        if not api_key_data:
            flash('User has no API key.', 'error')
            return redirect(url_for('admin_dashboard'))
        
        # Get recent logs for this user (last 100)
        logs = list(logs_collection.find({
            "api_key": api_key_data["api_key"]
        }).sort("timestamp", -1).limit(100))
        
        formatted_logs = []
        for log in logs:
            timestamp = log.get("timestamp")
            if isinstance(timestamp, datetime):
                timestamp_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
            else:
                timestamp_str = str(timestamp) if timestamp else "N/A"
            
            formatted_log = {
                "id": str(log.get("_id", "")),
                "timestamp": timestamp_str,
                "ip": log.get("ip_address", "N/A"),
                "attack_type": log.get("attack_type", "N/A"),
                "url": log.get("url_accessed", "N/A"),
                "status": log.get("status", "unknown").title(),
                "request_type": log.get("request_method", "N/A"),
                "user_agent": log.get("user_agent", "N/A"),
                "payload": log.get("attack_payload"),
                "attack_details": log.get("attack_details", {}),
                "action_taken": log.get("action_taken", "N/A")
            }
            formatted_logs.append(formatted_log)
        
        user_info = {
            "id": str(user["_id"]),
            "email": user["email"],
            "organization": user.get("organization", "N/A"),
            "plan": api_key_data.get("plan_name", "Free"),
            "status": user.get("status", "unblocked")
        }
        
        return render_template("admin_user_logs.html", 
                             user=user_info, 
                             logs=formatted_logs,
                             total_logs=len(formatted_logs))
        
    except Exception as e:
        print(f"Error getting user logs: {e}")
        flash('Error loading user logs.', 'error')
        return redirect(url_for('admin_dashboard'))

# Add these API endpoints to your main Flask app (app.py)

@app.route('/api/admin/rules/<rule_id>', methods=['GET'])
def get_admin_rule(rule_id):
    """Get specific rule details for editing"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Get rule details
        rule = security_rules_col.find_one({"_id": ObjectId(rule_id)})
        if not rule:
            return jsonify({"error": "Rule not found"}), 404
        
        # Format rule for frontend
        formatted_rule = {
            "id": str(rule["_id"]),
            "name": rule.get("rule_name", ""),
            "type": rule.get("attack_type", ""),
            "description": rule.get("description", ""),
            "severity": rule.get("severity", "medium"),
            "enabled": rule.get("enabled", True),
            "patterns": rule.get("patterns", []),
            "action": rule.get("action", "log"),
            "api_key": rule.get("api_key", ""),
            "created_at": rule.get("created_at", "").strftime("%Y-%m-%d %H:%M:%S") if isinstance(rule.get("created_at"), datetime) else str(rule.get("created_at", "")),
            "updated_at": rule.get("updated_at", "").strftime("%Y-%m-%d %H:%M:%S") if isinstance(rule.get("updated_at"), datetime) else str(rule.get("updated_at", ""))
        }
        
        return jsonify({
            "success": True,
            "rule": formatted_rule
        })
        
    except Exception as e:
        print(f"Error getting admin rule: {e}")
        return jsonify({"error": str(e)}), 500

@app.route('/api/admin/rules/<rule_id>', methods=['PUT'])
def update_admin_rule(rule_id):
    """Update a specific rule from admin interface"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        data = request.get_json()
        
        # Validate required fields
        required_fields = ['rule_name', 'attack_type', 'severity', 'action']
        for field in required_fields:
            if not data.get(field):
                return jsonify({"error": f"{field.replace('_', ' ').title()} is required"}), 400
        
        # Parse patterns if provided
        patterns = []
        if data.get("patterns"):
            try:
                if isinstance(data["patterns"], str):
                    patterns = [p.strip() for p in data["patterns"].split(',') if p.strip()]
                elif isinstance(data["patterns"], list):
                    patterns = data["patterns"]
            except:
                patterns = []
        
        # Update rule document
        update_doc = {
            "rule_name": data["rule_name"],
            "attack_type": data["attack_type"],
            "description": data.get("description", ""),
            "patterns": patterns,
            "severity": data["severity"],
            "action": data["action"],
            "enabled": data.get("enabled", True),
            "updated_at": datetime.now()
        }
        
        result = security_rules_col.update_one(
            {"_id": ObjectId(rule_id)},
            {"$set": update_doc}
        )
        
        if result.modified_count > 0:
            return jsonify({
                "success": True,
                "message": "Rule updated successfully"
            })
        elif result.matched_count > 0:
            return jsonify({
                "success": True,
                "message": "Rule was already up to date"
            })
        else:
            return jsonify({"error": "Rule not found"}), 404
        
    except Exception as e:
        print(f"Error updating admin rule: {e}")
        return jsonify({"error": str(e)}), 500

# Enhanced rule validation function
def validate_rule_patterns(patterns, attack_type):
    """Validate rule patterns based on attack type"""
    if not patterns:
        return True, "No patterns to validate"
    
    validation_rules = {
        'SQLi': [
            r'union\s+select',
            r'or\s+1\s*=\s*1',
            r'drop\s+table',
            r'insert\s+into',
            r'delete\s+from'
        ],
        'XSS': [
            r'<script',
            r'javascript:',
            r'onerror\s*=',
            r'onload\s*=',
            r'alert\s*\('
        ],
        'Path Traversal': [
            r'\.\./\.\.',
            r'\.\.\\\.\.\\',
            r'/etc/passwd',
            r'\\windows\\system32'
        ],
        'Command Injection': [
            r';\s*cat\s+',
            r';\s*ls\s+',
            r';\s*rm\s+',
            r'`.*`',
            r'\$$$.*$$'
        ]
    }
    
    # Basic pattern validation
    try:
        import re
        for pattern in patterns:
            if pattern.strip():
                # Try to compile as regex to check validity
                re.compile(pattern, re.IGNORECASE)
        return True, "Patterns are valid"
    except re.error as e:
        return False, f"Invalid regex pattern: {str(e)}"

@app.route('/api/admin/rules/<rule_id>/validate', methods=['POST'])
def validate_admin_rule(rule_id):
    """Validate rule patterns and configuration"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        data = request.get_json()
        patterns = data.get('patterns', [])
        attack_type = data.get('attack_type', '')
        
        # Parse patterns if string
        if isinstance(patterns, str):
            patterns = [p.strip() for p in patterns.split(',') if p.strip()]
        
        # Validate patterns
        is_valid, message = validate_rule_patterns(patterns, attack_type)
        
        return jsonify({
            "valid": is_valid,
            "message": message,
            "suggestions": get_pattern_suggestions(attack_type) if not is_valid else []
        })
        
    except Exception as e:
        print(f"Error validating rule: {e}")
        return jsonify({"error": str(e)}), 500

def get_pattern_suggestions(attack_type):
    """Get pattern suggestions based on attack type"""
    suggestions = {
        'SQLi': [
            "union\\s+select",
            "or\\s+1\\s*=\\s*1",
            "drop\\s+table",
            "'\\s*or\\s*'1'\\s*=\\s*'1",
            "admin'\\s*--"
        ],
        'XSS': [
            "<script[^>]*>",
            "javascript:",
            "onerror\\s*=",
            "onload\\s*=",
            "alert\\s*\\("
        ],
        'CSRF': [
            "csrf_token",
            "authenticity_token",
            "X-CSRF-Token"
        ],
        'Path Traversal': [
            "\\.\\./\\.\\.",
            "\\.\\.\\\\\\.\\.",
            "/etc/passwd",
            "\\\\windows\\\\system32"
        ],
        'Command Injection': [
            ";\\s*cat\\s+",
            ";\\s*ls\\s+",
            ";\\s*rm\\s+",
            "`[^`]*`",
            "\\$\$$[^)]*\$$"
        ],
        'File Upload': [
            "\\.php$",
            "\\.jsp$",
            "\\.asp$",
            "\\.exe$",
            "Content-Type:\\s*application/x-"
        ],
        'Brute Force': [
            "login",
            "password",
            "admin",
            "root",
            "user"
        ]
    }
    
    return suggestions.get(attack_type, [])

@app.route('/api/admin/rules/bulk-update', methods=['POST'])
def bulk_update_rules():
    """Bulk update multiple rules"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        data = request.get_json()
        rule_updates = data.get('rules', [])
        action = data.get('action', 'update')  # update, enable, disable, delete
        
        updated_count = 0
        errors = []
        
        for rule_update in rule_updates:
            rule_id = rule_update.get('id')
            if not rule_id:
                continue
                
            try:
                if action == 'enable':
                    result = security_rules_col.update_one(
                        {"_id": ObjectId(rule_id)},
                        {"$set": {"enabled": True, "updated_at": datetime.now()}}
                    )
                elif action == 'disable':
                    result = security_rules_col.update_one(
                        {"_id": ObjectId(rule_id)},
                        {"$set": {"enabled": False, "updated_at": datetime.now()}}
                    )
                elif action == 'delete':
                    result = security_rules_col.delete_one({"_id": ObjectId(rule_id)})
                else:  # update
                    update_doc = {
                        "updated_at": datetime.now()
                    }
                    # Add other fields from rule_update if present
                    for field in ['rule_name', 'attack_type', 'description', 'severity', 'action', 'enabled']:
                        if field in rule_update:
                            update_doc[field] = rule_update[field]
                    
                    result = security_rules_col.update_one(
                        {"_id": ObjectId(rule_id)},
                        {"$set": update_doc}
                    )
                
                if result.modified_count > 0 or (action == 'delete' and result.deleted_count > 0):
                    updated_count += 1
                    
            except Exception as e:
                errors.append(f"Rule {rule_id}: {str(e)}")
        
        return jsonify({
            "success": True,
            "message": f"Bulk {action} completed",
            "updated_count": updated_count,
            "errors": errors
        })
        
    except Exception as e:
        print(f"Error in bulk update: {e}")
        return jsonify({"error": str(e)}), 500
    



@app.route('/analyst/settings', methods=['GET'])
def analyst_settings():
    if 'email' not in session or session.get('role') != 'analyst':
        return redirect(url_for('login'))

    user = users_collection.find_one({"email": session['email']})
    return render_template('settings.html', user=user)

@app.route('/analyst/settings/update', methods=['POST'])
def update_analyst_settings():
    if 'email' not in session or session.get('role') != 'analyst':
        return redirect(url_for('login'))

    new_email = request.form.get('email')
    new_org = request.form.get('organization')
    new_password = request.form.get('password')

    update_data = {
        "email": new_email,
        "organization": new_org
    }

    if new_password.strip():
        update_data["password"] = new_password,

    result = users_collection.update_one(
        {"email": session['email']},
        {"$set": update_data}
    )

    # Update session email if changed
    session['email'] = new_email

    flash("Account settings updated successfully.", "success")
    return redirect(url_for('analyst_settings'))





@app.route('/admin/reports')
def admin_reports():
    """Admin reports page"""
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    
    return render_template('admin_reports.html')

@app.route('/api/admin/reports/stats')
def get_admin_reports_stats():
    """Get comprehensive admin statistics for reports"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Calculate current month stats
        current_month_start = datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        last_month_start = (current_month_start - timedelta(days=1)).replace(day=1)
        
        # Get total users
        total_users = users_collection.count_documents({})
        
        # Get total API keys
        total_api_keys = api_keys_col.count_documents({})
        
        # Get total API calls (last 30 days)
        thirty_days_ago = datetime.now() - timedelta(days=30)
        total_api_calls = api_calls_col.count_documents({
            "timestamp": {"$gte": thirty_days_ago}
        })
        
        # Get attacks blocked (last 30 days)
        attacks_blocked = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": thirty_days_ago}
        })
        
        # Calculate growth rates
        # Users growth
        current_month_users = users_collection.count_documents({
            "created_at": {"$gte": current_month_start.strftime("%Y-%m-%d")}
        }) if users_collection.find_one({}, {"created_at": 1}) else 0
        
        last_month_users = users_collection.count_documents({
            "created_at": {
                "$gte": last_month_start.strftime("%Y-%m-%d"), 
                "$lt": current_month_start.strftime("%Y-%m-%d")
            }
        }) if users_collection.find_one({}, {"created_at": 1}) else 0
        
        user_growth = calculate_percentage_change(current_month_users, last_month_users)
        
        # API calls growth
        current_month_calls = api_calls_col.count_documents({
            "timestamp": {"$gte": current_month_start}
        })
        last_month_calls = api_calls_col.count_documents({
            "timestamp": {"$gte": last_month_start, "$lt": current_month_start}
        })
        
        api_calls_growth = calculate_percentage_change(current_month_calls, last_month_calls)
        
        # Attacks growth
        current_month_attacks = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": current_month_start}
        })
        last_month_attacks = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": last_month_start, "$lt": current_month_start}
        })
        
        attacks_growth = calculate_percentage_change(current_month_attacks, last_month_attacks)
        
        # API keys growth
        current_month_keys = api_keys_col.count_documents({
            "created_at": {"$gte": current_month_start.strftime("%Y-%m-%d %H:%M:%S")}
        }) if api_keys_col.find_one({}, {"created_at": 1}) else 0
        
        last_month_keys = api_keys_col.count_documents({
            "created_at": {
                "$gte": last_month_start.strftime("%Y-%m-%d %H:%M:%S"),
                "$lt": current_month_start.strftime("%Y-%m-%d %H:%M:%S")
            }
        }) if api_keys_col.find_one({}, {"created_at": 1}) else 0
        
        keys_growth = calculate_percentage_change(current_month_keys, last_month_keys)
        
        return jsonify({
            'total_users': total_users,
            'total_api_keys': total_api_keys,
            'total_api_calls': total_api_calls,
            'attacks_blocked': attacks_blocked,
            'user_growth': user_growth,
            'api_calls_growth': api_calls_growth,
            'attacks_growth': attacks_growth,
            'keys_growth': keys_growth
        })
        
    except Exception as e:
        print(f"Error getting admin reports stats: {e}")
        return jsonify({
            'total_users': 0,
            'total_api_keys': 0,
            'total_api_calls': 0,
            'attacks_blocked': 0,
            'user_growth': 0,
            'api_calls_growth': 0,
            'attacks_growth': 0,
            'keys_growth': 0
        })

@app.route('/api/admin/reports/attacks-data')
def get_attacks_data():
    """Get attacks data for charts"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        period = request.args.get('period', '30d')
        chart_type = request.args.get('type', 'attacks')
        
        # Calculate date range
        if period == '24h':
            start_date = datetime.now() - timedelta(hours=24)
            date_format = '%H:00'
            group_by = {
                "year": {"$year": "$timestamp"},
                "month": {"$month": "$timestamp"},
                "day": {"$dayOfMonth": "$timestamp"},
                "hour": {"$hour": "$timestamp"}
            }
        elif period == '7d':
            start_date = datetime.now() - timedelta(days=7)
            date_format = '%m-%d'
            group_by = {
                "year": {"$year": "$timestamp"},
                "month": {"$month": "$timestamp"},
                "day": {"$dayOfMonth": "$timestamp"}
            }
        elif period == '30d':
            start_date = datetime.now() - timedelta(days=30)
            date_format = '%m-%d'
            group_by = {
                "year": {"$year": "$timestamp"},
                "month": {"$month": "$timestamp"},
                "day": {"$dayOfMonth": "$timestamp"}
            }
        else:  # 90d
            start_date = datetime.now() - timedelta(days=90)
            date_format = '%m-%d'
            group_by = {
                "year": {"$year": "$timestamp"},
                "month": {"$month": "$timestamp"},
                "day": {"$dayOfMonth": "$timestamp"}
            }
        
        # Aggregation pipeline for attacks data
        pipeline = [
            {
                "$match": {
                    "timestamp": {"$gte": start_date}
                }
            },
            {
                "$group": {
                    "_id": group_by,
                    "total": {"$sum": 1},
                    "blocked": {
                        "$sum": {
                            "$cond": [
                                {"$eq": ["$status", "malicious"]}, 1, 0
                            ]
                        }
                    },
                    "allowed": {
                        "$sum": {
                            "$cond": [
                                {"$ne": ["$status", "malicious"]}, 1, 0
                            ]
                        }
                    }
                }
            },
            {
                "$sort": {
                    "_id.year": 1,
                    "_id.month": 1,
                    "_id.day": 1,
                    "_id.hour": 1
                }
            }
        ]
        
        results = list(logs_collection.aggregate(pipeline))
        
        # Format results
        formatted_data = []
        for result in results:
            date_id = result["_id"]
            
            if period == '24h':
                date_obj = datetime(date_id["year"], date_id["month"], date_id["day"], date_id["hour"])
                date_str = date_obj.strftime('%Y-%m-%d %H:00')
            else:
                date_obj = datetime(date_id["year"], date_id["month"], date_id["day"])
                date_str = date_obj.strftime('%Y-%m-%d')
            
            formatted_data.append({
                "date": date_str,
                "total": result["total"],
                "blocked": result["blocked"],
                "allowed": result["allowed"]
            })
        
        return jsonify(formatted_data)
        
    except Exception as e:
        print(f"Error getting attacks data: {e}")
        return jsonify([])

@app.route('/api/admin/reports/attack-types')
def get_attack_types_distribution():
    """Get attack types distribution for pie chart"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        period = request.args.get('period', '30d')
        
        # Calculate date range
        if period == '7d':
            start_date = datetime.now() - timedelta(days=7)
        elif period == '30d':
            start_date = datetime.now() - timedelta(days=30)
        else:  # 90d
            start_date = datetime.now() - timedelta(days=90)
        
        # Aggregation pipeline for attack types
        pipeline = [
            {
                "$match": {
                    "status": "malicious",
                    "timestamp": {"$gte": start_date},
                    "attack_type": {"$ne": None, "$ne": ""}
                }
            },
            {
                "$group": {
                    "_id": "$attack_type",
                    "count": {"$sum": 1}
                }
            },
            {
                "$sort": {"count": -1}
            },
            {
                "$limit": 10
            }
        ]
        
        results = list(logs_collection.aggregate(pipeline))
        
        # Format results
        formatted_data = []
        for result in results:
            formatted_data.append({
                "type": result["_id"] or "Unknown",
                "count": result["count"]
            })
        
        return jsonify(formatted_data)
        
    except Exception as e:
        print(f"Error getting attack types distribution: {e}")
        return jsonify([])

@app.route('/api/admin/reports/top-attackers')
def get_top_attackers():
    """Get top attacking IP addresses"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        period = request.args.get('period', '30d')
        limit = int(request.args.get('limit', 10))
        
        # Calculate date range
        if period == '7d':
            start_date = datetime.now() - timedelta(days=7)
        elif period == '30d':
            start_date = datetime.now() - timedelta(days=30)
        else:  # 90d
            start_date = datetime.now() - timedelta(days=90)
        
        # Aggregation pipeline for top attackers
        pipeline = [
            {
                "$match": {
                    "status": "malicious",
                    "timestamp": {"$gte": start_date},
                    "ip_address": {"$ne": None, "$ne": ""}
                }
            },
            {
                "$group": {
                    "_id": "$ip_address",
                    "count": {"$sum": 1},
                    "attack_types": {"$addToSet": "$attack_type"},
                    "last_attack": {"$max": "$timestamp"}
                }
            },
            {
                "$sort": {"count": -1}
            },
            {
                "$limit": limit
            }
        ]
        
        results = list(logs_collection.aggregate(pipeline))
        
        # Format results and check if IPs are blocked
        formatted_data = []
        for result in results:
            ip_address = result["_id"]
            
            # Check if IP is currently blocked
            is_blocked = blocked_ips_col.find_one({
                "ip_address": ip_address,
                "status": "active"
            }) is not None
            
            # Get location info (you can integrate with your existing get_ip_location function)
            location_info = get_ip_location(ip_address)
            
            formatted_data.append({
                "ip": ip_address,
                "attacks": result["count"],
                "attack_types": result["attack_types"],
                "last_attack": result["last_attack"].isoformat() if result["last_attack"] else None,
                "blocked": is_blocked,
                "country": location_info.get("country", "Unknown"),
                "city": location_info.get("city", "Unknown")
            })
        
        return jsonify(formatted_data)
        
    except Exception as e:
        print(f"Error getting top attackers: {e}")
        return jsonify([])

@app.route('/api/admin/reports/hourly-pattern')
def get_hourly_attack_pattern():
    """Get 24-hour attack pattern"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Get attacks for the last 7 days grouped by hour
        seven_days_ago = datetime.now() - timedelta(days=7)
        
        pipeline = [
            {
                "$match": {
                    "status": "malicious",
                    "timestamp": {"$gte": seven_days_ago}
                }
            },
            {
                "$group": {
                    "_id": {"$hour": "$timestamp"},
                    "count": {"$sum": 1}
                }
            },
            {
                "$sort": {"_id": 1}
            }
        ]
        
        results = list(logs_collection.aggregate(pipeline))
        
        # Create 24-hour data (fill missing hours with 0)
        hourly_data = {i: 0 for i in range(24)}
        for result in results:
            hourly_data[result["_id"]] = result["count"]
        
        # Format for frontend
        formatted_data = []
        for hour in range(24):
            formatted_data.append({
                "hour": f"{hour:02d}:00",
                "attacks": hourly_data[hour]
            })
        
        return jsonify(formatted_data)
        
    except Exception as e:
        print(f"Error getting hourly attack pattern: {e}")
        return jsonify([])

@app.route('/api/admin/reports/security-summary')
def get_security_summary():
    """Get security summary metrics"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Last 30 days
        thirty_days_ago = datetime.now() - timedelta(days=30)
        
        # Total requests
        total_requests = logs_collection.count_documents({
            "timestamp": {"$gte": thirty_days_ago}
        })
        
        # Malicious requests
        malicious_requests = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": thirty_days_ago}
        })
        
        # Blocked requests
        blocked_requests = logs_collection.count_documents({
            "action_taken": "block_ip",
            "timestamp": {"$gte": thirty_days_ago}
        })
        
        # Calculate protection rate
        protection_rate = (blocked_requests / malicious_requests * 100) if malicious_requests > 0 else 100
        
        # Calculate average response time (simulated - you can implement actual measurement)
        avg_response_time = 0.3  # seconds
        
        # Determine risk level based on recent activity
        recent_attacks = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": datetime.now() - timedelta(hours=24)}
        })
        
        if recent_attacks > 100:
            risk_level = "High"
        elif recent_attacks > 50:
            risk_level = "Medium"
        else:
            risk_level = "Low"
        
        return jsonify({
            "total_requests": total_requests,
            "malicious_requests": malicious_requests,
            "blocked_requests": blocked_requests,
            "protection_rate": round(protection_rate, 1),
            "avg_response_time": avg_response_time,
            "risk_level": risk_level,
            "recent_attacks_24h": recent_attacks
        })
        
    except Exception as e:
        print(f"Error getting security summary: {e}")
        return jsonify({
            "total_requests": 0,
            "malicious_requests": 0,
            "blocked_requests": 0,
            "protection_rate": 0,
            "avg_response_time": 0,
            "risk_level": "Unknown",
            "recent_attacks_24h": 0
        })

@app.route('/api/admin/reports/export')
def admin_export_reports():
    """Export reports data"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        format_type = request.args.get('format', 'json')
        period = request.args.get('period', '30d')
        
        # Get comprehensive report data
        stats_response = get_admin_reports_stats()
        stats_data = stats_response.get_json()
        
        attacks_response = get_attacks_data()
        attacks_data = attacks_response.get_json()
        
        types_response = get_attack_types_distribution()
        types_data = types_response.get_json()
        
        attackers_response = get_top_attackers()
        attackers_data = attackers_response.get_json()
        
        summary_response = get_security_summary()
        summary_data = summary_response.get_json()
        
        # Compile report
        report_data = {
            "generated_at": datetime.now().isoformat(),
            "period": period,
            "statistics": stats_data,
            "attacks_timeline": attacks_data,
            "attack_types": types_data,
            "top_attackers": attackers_data,
            "security_summary": summary_data
        }
        
        if format_type == 'json':
            response = app.response_class(
                json.dumps(report_data, indent=2, default=str),
                mimetype='application/json',
                headers={"Content-Disposition": f"attachment;filename=security_report_{datetime.now().strftime('%Y%m%d')}.json"}
            )
            return response
        
        elif format_type == 'csv':
            import csv
            import io
            
            output = io.StringIO()
            writer = csv.writer(output)
            
            # Write statistics
            writer.writerow(['Metric', 'Value'])
            writer.writerow(['Total Users', stats_data.get('total_users', 0)])
            writer.writerow(['Total API Keys', stats_data.get('total_api_keys', 0)])
            writer.writerow(['Total API Calls', stats_data.get('total_api_calls', 0)])
            writer.writerow(['Attacks Blocked', stats_data.get('attacks_blocked', 0)])
            writer.writerow(['Protection Rate', f"{summary_data.get('protection_rate', 0)}%"])
            writer.writerow(['Risk Level', summary_data.get('risk_level', 'Unknown')])
            writer.writerow([])
            
            # Write attack types
            writer.writerow(['Attack Type', 'Count'])
            for attack_type in types_data:
                writer.writerow([attack_type['type'], attack_type['count']])
            
            response = app.response_class(
                output.getvalue(),
                mimetype='text/csv',
                headers={"Content-Disposition": f"attachment;filename=security_report_{datetime.now().strftime('%Y%m%d')}.csv"}
            )
            return response
        
        else:
            return jsonify({"error": "Unsupported format"}), 400
            
    except Exception as e:
        print(f"Error exporting reports: {e}")
        return jsonify({"error": "Export failed"}), 500

def calculate_percentage_change(current, previous):
    """Calculate percentage change between two values"""
    if previous == 0:
        return 100 if current > 0 else 0
    return round(((current - previous) / previous) * 100, 1)


@app.route('/api/admin/stats')
def get_admin_stats_api():
    """Enhanced API endpoint for admin dashboard statistics"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        # Calculate current month stats
        current_month_start = datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        last_month_start = (current_month_start - timedelta(days=1)).replace(day=1)
        
        # User statistics
        total_users = users_collection.count_documents({})
        premium_users = api_keys_col.count_documents({"plan_name": {"$ne": "Free"}})
        monthly_revenue = premium_users * 29  # Assuming $29/month for premium
        
        # User growth calculation
        current_month_users = users_collection.count_documents({
            "created_at": {"$gte": current_month_start.strftime("%Y-%m-%d")}
        }) if users_collection.find_one({}, {"created_at": 1}) else 0
        
        last_month_users = users_collection.count_documents({
            "created_at": {"$gte": last_month_start.strftime("%Y-%m-%d"), 
                          "$lt": current_month_start.strftime("%Y-%m-%d")}
        }) if users_collection.find_one({}, {"created_at": 1}) else 0
        
        user_growth = calculate_percentage_change(current_month_users, last_month_users)
        
        # Security stats
        total_malicious_logs = logs_collection.count_documents({"status": "malicious"})
        current_month_threats = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": current_month_start}
        })
        last_month_threats = logs_collection.count_documents({
            "status": "malicious", 
            "timestamp": {"$gte": last_month_start, "$lt": current_month_start}
        })
        threat_growth = calculate_percentage_change(current_month_threats, last_month_threats)
        
        # API Keys stats
        total_api_keys = api_keys_col.count_documents({})
        
        # API Calls stats (last 30 days)
        thirty_days_ago = datetime.now() - timedelta(days=30)
        total_api_calls = api_calls_col.count_documents({
            "timestamp": {"$gte": thirty_days_ago}
        })
        
        return jsonify({
            'monthly_revenue': monthly_revenue,
            'revenue_growth': user_growth,  # Using user growth as proxy
            'total_users': total_users,
            'user_growth': user_growth,
            'total_malicious_logs': total_malicious_logs,
            'threat_growth': threat_growth,
            'total_api_keys': total_api_keys,
            'total_api_calls': total_api_calls,
            'attacks_blocked': total_malicious_logs,
            'log_growth': 0  # Placeholder
        })
        
    except Exception as e:
        print(f"Error getting admin stats: {e}")
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    app.run(host='127.0.0.1', port=5001, debug=True)


