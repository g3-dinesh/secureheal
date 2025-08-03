from flask import Blueprint, render_template, request, jsonify, session, redirect, url_for, flash
from datetime import datetime, timedelta
from bson.objectid import ObjectId
import json
from collections import defaultdict

# Create admin blueprint
admin_bp = Blueprint('admin', __name__, url_prefix='/admin')

# Database collections (these would be imported from your main app)
# from your_main_app import db, users_collection, api_keys_col, logs_collection, etc.

@admin_bp.route('/dashboard')
def admin_dashboard():
    """Main admin dashboard route"""
    if 'email' not in session or session.get('role') != 'admin':
        flash('Admin access required.', 'error')
        return redirect(url_for('login'))
    
    # Get dashboard data
    dashboard_data = get_admin_dashboard_data()
    
    return render_template('admin_dashboard.html', **dashboard_data)

@admin_bp.route('/api/stats')
def get_admin_stats():
    """API endpoint for real-time admin statistics"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        stats = calculate_real_time_stats()
        return jsonify(stats)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@admin_bp.route('/api/revenue-analytics')
def get_revenue_analytics():
    """API endpoint for revenue analytics data"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    period = request.args.get('period', 'month')
    
    try:
        revenue_data = calculate_revenue_analytics(period)
        return jsonify(revenue_data)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@admin_bp.route('/users')
def manage_users():
    """User management page"""
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    
    # Get pagination parameters
    page = int(request.args.get('page', 1))
    per_page = int(request.args.get('per_page', 20))
    search = request.args.get('search', '')
    
    users_data = get_users_data(page, per_page, search)
    
    return render_template('admin_users.html', **users_data)

@admin_bp.route('/analytics')
def analytics_overview():
    """Analytics overview page"""
    if 'email' not in session or session.get('role') != 'admin':
        return redirect(url_for('login'))
    
    analytics_data = get_analytics_data()
    
    return render_template('admin_analytics.html', **analytics_data)

def get_admin_dashboard_data():
    """Calculate all data needed for admin dashboard"""
    try:
        # Import database collections (adjust imports based on your app structure)
        from app import (users_collection, api_keys_col, logs_collection, 
                        blocked_ips_col, anomaly_alerts_col)
        
        # Calculate current month stats
        current_month_start = datetime.now().replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        last_month_start = (current_month_start - timedelta(days=1)).replace(day=1)
        
        # Revenue calculations (simulated - adjust based on your pricing model)
        total_users = users_collection.count_documents({})
        premium_users = api_keys_col.count_documents({"plan_name": {"$ne": "Free"}})
        monthly_revenue = premium_users * 29  # Assuming $29/month for premium
        
        # User growth calculation
        current_month_users = users_collection.count_documents({
            "created_at": {"$gte": current_month_start}
        })
        last_month_users = users_collection.count_documents({
            "created_at": {"$gte": last_month_start, "$lt": current_month_start}
        })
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
        current_month_keys = api_keys_col.count_documents({
            "created_at": {"$gte": current_month_start.strftime("%Y-%m-%d")}
        })
        last_month_keys = api_keys_col.count_documents({
            "created_at": {"$gte": last_month_start.strftime("%Y-%m-%d"), 
                          "$lt": current_month_start.strftime("%Y-%m-%d")}
        })
        log_growth = calculate_percentage_change(current_month_keys, last_month_keys)
        
        # Revenue growth (simulated)
        last_month_premium = api_keys_col.count_documents({
            "plan_name": {"$ne": "Free"},
            "created_at": {"$gte": last_month_start.strftime("%Y-%m-%d"), 
                          "$lt": current_month_start.strftime("%Y-%m-%d")}
        })
        last_month_revenue = last_month_premium * 29
        revenue_growth = calculate_percentage_change(monthly_revenue, last_month_revenue)
        
        # Chart data
        revenue_data, revenue_labels = generate_revenue_chart_data()
        user_activity_data, user_activity_labels = generate_user_activity_chart_data()
        threat_data, threat_labels = generate_threat_chart_data()
        
        # Recent alerts
        recent_alerts = generate_recent_alerts()
        
        # Top customers
        top_customers = get_top_customers()
        
        return {
            'user': {
                'name': 'Administrator',
                'role': 'Super Admin'
            },
            'monthly_revenue': monthly_revenue,
            'revenue_growth': revenue_growth,
            'total_users': total_users,
            'user_growth': user_growth,
            'total_malicious_logs': total_malicious_logs,
            'threat_growth': threat_growth,
            'total_api_keys': total_api_keys,
            'log_growth': log_growth,
            'revenue_data': revenue_data,
            'revenue_labels': revenue_labels,
            'user_activity_data': user_activity_data,
            'user_activity_labels': user_activity_labels,
            'threat_data': threat_data,
            'threat_labels': threat_labels,
            'recent_alerts': recent_alerts,
            'top_customers': top_customers
        }
        
    except Exception as e:
        print(f"Error getting admin dashboard data: {e}")
        return get_default_dashboard_data()

def calculate_real_time_stats():
    """Calculate real-time statistics for admin dashboard"""
    try:
        from app import users_collection, api_calls_col, logs_collection
        
        today = datetime.now().replace(hour=0, minute=0, second=0, microsecond=0)
        
        # Active users (users with API calls in last 24 hours)
        active_users = len(api_calls_col.distinct("api_key", {
            "timestamp": {"$gte": today}
        }))
        
        # API calls today
        api_calls_today = api_calls_col.count_documents({
            "timestamp": {"$gte": today}
        })
        
        # Threats blocked today
        threats_blocked_today = logs_collection.count_documents({
            "status": "malicious",
            "action_taken": "block_ip",
            "timestamp": {"$gte": today}
        })
        
        return {
            'active_users': active_users,
            'api_calls_today': api_calls_today,
            'threats_blocked_today': threats_blocked_today
        }
        
    except Exception as e:
        print(f"Error calculating real-time stats: {e}")
        return {
            'active_users': 0,
            'api_calls_today': 0,
            'threats_blocked_today': 0
        }

def calculate_revenue_analytics(period):
    """Calculate revenue analytics for different time periods"""
    try:
        from app import api_keys_col
        
        now = datetime.now()
        
        if period == 'month':
            # Last 12 months
            labels = []
            data = []
            for i in range(12):
                month_start = (now.replace(day=1) - timedelta(days=30*i)).replace(day=1)
                month_end = (month_start + timedelta(days=32)).replace(day=1) - timedelta(days=1)
                
                premium_count = api_keys_col.count_documents({
                    "plan_name": {"$ne": "Free"},
                    "created_at": {
                        "$gte": month_start.strftime("%Y-%m-%d"),
                        "$lte": month_end.strftime("%Y-%m-%d")
                    }
                })
                
                labels.insert(0, month_start.strftime("%b %Y"))
                data.insert(0, premium_count * 29)  # $29 per premium user
                
        elif period == 'quarter':
            # Last 4 quarters
            labels = []
            data = []
            for i in range(4):
                quarter_start = now - timedelta(days=90*i)
                quarter_end = quarter_start + timedelta(days=90)
                
                premium_count = api_keys_col.count_documents({
                    "plan_name": {"$ne": "Free"},
                    "created_at": {
                        "$gte": quarter_start.strftime("%Y-%m-%d"),
                        "$lte": quarter_end.strftime("%Y-%m-%d")
                    }
                })
                
                labels.insert(0, f"Q{4-i} {quarter_start.year}")
                data.insert(0, premium_count * 29 * 3)  # Quarterly revenue
                
        else:  # year
            # Last 3 years
            labels = []
            data = []
            for i in range(3):
                year = now.year - i
                year_start = datetime(year, 1, 1)
                year_end = datetime(year, 12, 31)
                
                premium_count = api_keys_col.count_documents({
                    "plan_name": {"$ne": "Free"},
                    "created_at": {
                        "$gte": year_start.strftime("%Y-%m-%d"),
                        "$lte": year_end.strftime("%Y-%m-%d")
                    }
                })
                
                labels.insert(0, str(year))
                data.insert(0, premium_count * 29 * 12)  # Annual revenue
        
        return {
            'labels': labels,
            'data': data
        }
        
    except Exception as e:
        print(f"Error calculating revenue analytics: {e}")
        return {'labels': [], 'data': []}

def get_users_data(page, per_page, search):
    """Get paginated users data for admin management"""
    try:
        from app import users_collection, api_keys_col
        
        # Build query
        query = {}
        if search:
            query = {
                "$or": [
                    {"email": {"$regex": search, "$options": "i"}},
                    {"organization": {"$regex": search, "$options": "i"}}
                ]
            }
        
        # Get total count
        total_users = users_collection.count_documents(query)
        
        # Get paginated users
        skip = (page - 1) * per_page
        users = list(users_collection.find(query).skip(skip).limit(per_page))
        
        # Enhance user data with API key info
        enhanced_users = []
        for user in users:
            api_key_data = api_keys_col.find_one({"email": user["email"]})
            
            enhanced_user = {
                'id': str(user['_id']),
                'email': user['email'],
                'organization': user.get('organization', 'N/A'),
                'created_at': user.get('created_at', 'N/A'),
                'plan': api_key_data.get('plan_name', 'Free') if api_key_data else 'No API Key',
                'status': user.get('status', 'unblocked').capitalize(),  # Use status from users collection
                'last_used': api_key_data.get('last_used_at', 'Never') if api_key_data else 'Never',
                'usage_count': api_key_data.get('usage_count', 0) if api_key_data else 0
            }
            enhanced_users.append(enhanced_user)
        
        # Calculate pagination info
        total_pages = (total_users + per_page - 1) // per_page
        
        return {
            'users': enhanced_users,
            'total_users': total_users,
            'page': page,
            'per_page': per_page,
            'total_pages': total_pages,
            'has_prev': page > 1,
            'has_next': page < total_pages,
            'search': search
        }
        
    except Exception as e:
        print(f"Error getting users data: {e}")
        return {
            'users': [],
            'total_users': 0,
            'page': 1,
            'per_page': per_page,
            'total_pages': 0,
            'has_prev': False,
            'has_next': False,
            'search': search
        }

def generate_revenue_chart_data():
    """Generate revenue chart data for the last 12 months"""
    try:
        from app import api_keys_col
        
        labels = []
        data = []
        
        for i in range(12):
            month_date = datetime.now() - timedelta(days=30*i)
            month_start = month_date.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
            month_end = (month_start + timedelta(days=32)).replace(day=1) - timedelta(days=1)
            
            # Count premium users for this month
            premium_count = api_keys_col.count_documents({
                "plan_name": {"$ne": "Free"},
                "created_at": {
                    "$gte": month_start.strftime("%Y-%m-%d"),
                    "$lte": month_end.strftime("%Y-%m-%d")
                }
            })
            
            labels.insert(0, month_start.strftime("%b"))
            data.insert(0, premium_count * 29)  # $29 per premium user
        
        return data, labels
        
    except Exception as e:
        print(f"Error generating revenue chart data: {e}")
        return [0] * 12, ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 
                         'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']

def generate_user_activity_chart_data():
    """Generate user activity chart data for the last 7 days"""
    try:
        from app import api_calls_col
        
        labels = []
        data = []
        
        for i in range(7):
            day = datetime.now() - timedelta(days=i)
            day_start = day.replace(hour=0, minute=0, second=0, microsecond=0)
            day_end = day_start + timedelta(days=1)
            
            # Count API calls for this day
            calls_count = api_calls_col.count_documents({
                "timestamp": {"$gte": day_start, "$lt": day_end}
            })
            
            labels.insert(0, day.strftime("%a"))
            data.insert(0, calls_count)
        
        return data, labels
        
    except Exception as e:
        print(f"Error generating user activity chart data: {e}")
        return [0] * 7, ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']

def generate_threat_chart_data():
    """Generate threat detection chart data"""
    try:
        from app import logs_collection
        
        # Get threat distribution by attack type
        pipeline = [
            {"$match": {"status": "malicious", "attack_type": {"$ne": None}}},
            {"$group": {"_id": "$attack_type", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": 7}
        ]
        
        results = list(logs_collection.aggregate(pipeline))
        
        labels = [result["_id"] for result in results]
        data = [result["count"] for result in results]
        
        return data, labels
        
    except Exception as e:
        print(f"Error generating threat chart data: {e}")
        return [0], ['No Data']

def generate_recent_alerts():
    """Generate recent system alerts for admin dashboard"""
    try:
        from app import logs_collection, blocked_ips_col, anomaly_alerts_col
        
        alerts = []
        
        # Security alerts from recent malicious logs
        recent_attacks = logs_collection.find({
            "status": "malicious",
            "timestamp": {"$gte": datetime.now() - timedelta(hours=24)}
        }).sort("timestamp", -1).limit(3)
        
        for attack in recent_attacks:
            alerts.append({
                'type': 'security',
                'message': f'Security Threat Detected',
                'details': f'{attack.get("attack_type", "Unknown")} attack from {attack.get("ip_address", "Unknown IP")}',
                'timestamp': format_time_ago(attack.get("timestamp", datetime.now()))
            })
        
        # Performance alerts (simulated)
        alerts.append({
            'type': 'performance',
            'message': 'High API Usage Detected',
            'details': 'API calls increased by 150% in the last hour',
            'timestamp': '15 minutes ago'
        })
        
        # System alerts
        alerts.append({
            'type': 'system',
            'message': 'Database Backup Completed',
            'details': 'Scheduled backup completed successfully',
            'timestamp': '2 hours ago'
        })
        
        return alerts[:5]  # Return top 5 alerts
        
    except Exception as e:
        print(f"Error generating recent alerts: {e}")
        return []

def get_top_customers():
    """Get top customers by API usage"""
    try:
        from app import users_collection, api_keys_col, api_calls_col
        
        # Get API keys with highest usage
        top_api_keys = api_keys_col.find({}).sort("usage_count", -1).limit(10)
        
        customers = []
        for api_key_data in top_api_keys:
            user = users_collection.find_one({"email": api_key_data["email"]})
            if user:
                customers.append({
                    'name': user.get('organization', user['email'].split('@')[0]),
                    'email': user['email'],
                    'api_calls': api_key_data.get('usage_count', 0),
                    'plan': api_key_data.get('plan_name', 'Free'),
                    'last_activity': api_key_data.get('last_used_at', 'Never')
                })
        
        return customers
        
    except Exception as e:
        print(f"Error getting top customers: {e}")
        return []

def calculate_percentage_change(current, previous):
    """Calculate percentage change between two values"""
    if previous == 0:
        return 100 if current > 0 else 0
    return round(((current - previous) / previous) * 100, 1)

def format_time_ago(timestamp):
    """Format timestamp as time ago string"""
    if isinstance(timestamp, str):
        return timestamp
    
    try:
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
    except:
        return "Recently"

def get_default_dashboard_data():
    """Return default dashboard data when database is unavailable"""
    return {
        'user': {'name': 'Administrator', 'role': 'Super Admin'},
        'monthly_revenue': 0,
        'revenue_growth': 0,
        'total_users': 0,
        'user_growth': 0,
        'total_malicious_logs': 0,
        'threat_growth': 0,
        'total_api_keys': 0,
        'log_growth': 0,
        'revenue_data': [0] * 12,
        'revenue_labels': ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 
                          'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'],
        'user_activity_data': [0] * 7,
        'user_activity_labels': ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
        'threat_data': [0],
        'threat_labels': ['No Data'],
        'recent_alerts': [],
        'top_customers': []
    }

def get_analytics_data():
    """Get comprehensive analytics data for admin"""
    try:
        from app import logs_collection, users_collection, api_keys_col, api_calls_col
        
        # Time-based analytics
        now = datetime.now()
        last_30_days = now - timedelta(days=30)
        
        # User analytics
        total_users = users_collection.count_documents({})
        new_users_30d = users_collection.count_documents({
            "created_at": {"$gte": last_30_days.strftime("%Y-%m-%d")}
        })
        
        # API analytics
        total_api_calls = api_calls_col.count_documents({})
        api_calls_30d = api_calls_col.count_documents({
            "timestamp": {"$gte": last_30_days}
        })
        
        # Security analytics
        total_threats = logs_collection.count_documents({"status": "malicious"})
        threats_30d = logs_collection.count_documents({
            "status": "malicious",
            "timestamp": {"$gte": last_30_days}
        })
        
        # Geographic distribution
        geo_data = get_geographic_distribution()
        
        # Attack trends
        attack_trends = get_attack_trends()
        
        return {
            'total_users': total_users,
            'new_users_30d': new_users_30d,
            'total_api_calls': total_api_calls,
            'api_calls_30d': api_calls_30d,
            'total_threats': total_threats,
            'threats_30d': threats_30d,
            'geo_data': geo_data,
            'attack_trends': attack_trends
        }
        
    except Exception as e:
        print(f"Error getting analytics data: {e}")
        return {}

def get_geographic_distribution():
    """Get geographic distribution of users/threats"""
    # This would integrate with your IP location data
    # Placeholder implementation
    return {
        'countries': ['US', 'UK', 'DE', 'FR', 'CA'],
        'counts': [45, 23, 18, 12, 8]
    }

def get_attack_trends():
    """Get attack trends over time"""
    try:
        from app import logs_collection
        
        # Get daily attack counts for last 30 days
        trends = []
        for i in range(30):
            day = datetime.now() - timedelta(days=i)
            day_start = day.replace(hour=0, minute=0, second=0, microsecond=0)
            day_end = day_start + timedelta(days=1)
            
            count = logs_collection.count_documents({
                "status": "malicious",
                "timestamp": {"$gte": day_start, "$lt": day_end}
            })
            
            trends.insert(0, {
                'date': day.strftime("%Y-%m-%d"),
                'count': count
            })
        
        return trends
        
    except Exception as e:
        print(f"Error getting attack trends: {e}")
        return []

@admin_bp.route('/users/<user_id>/block', methods=['POST'])
def block_user(user_id):
    """Block a user by setting status to 'blocked'"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        from app import users_collection
        result = users_collection.update_one(
            {"_id": ObjectId(user_id)},
            {"$set": {"status": "blocked"}}
        )
        
        if result.modified_count > 0:
            return jsonify({"message": "User blocked successfully"})
        else:
            return jsonify({"error": "User not found or already blocked"}), 404
    except Exception as e:
        return jsonify({"error": f"Failed to block user: {str(e)}"}), 500

@admin_bp.route('/users/<user_id>/unblock', methods=['POST'])
def unblock_user(user_id):
    """Unblock a user by setting status to 'unblocked'"""
    if 'email' not in session or session.get('role') != 'admin':
        return jsonify({"error": "Unauthorized"}), 401
    
    try:
        from app import users_collection
        result = users_collection.update_one(
            {"_id": ObjectId(user_id)},
            {"$set": {"status": "unblocked"}}
        )
        
        if result.modified_count > 0:
            return jsonify({"message": "User unblocked successfully"})
        else:
            return jsonify({"error": "User not found or already unblocked"}), 404
    except Exception as e:
        return jsonify({"error": f"Failed to unblock user: {str(e)}"}), 500
    


