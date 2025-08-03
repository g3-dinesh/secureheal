import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime
import os
import ssl
import logging

# Set up logging for email debugging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def send_attack_notification_email(client_email, attack_details):
    """
    Send email notification to client when an attack is detected with multiple fallback options
    
    Args:
        client_email (str): Client's email address
        attack_details (dict): Details about the detected attack
    """
    
    # Try multiple email providers in order of preference
    email_providers = [

        {
    'name': 'SendGrid',
    'smtp_server': 'smtp.sendgrid.net',
    'smtp_port': 2525,  # changed from 587
    'sender_email': os.getenv('SENDGRID_SENDER_EMAIL', ''),
    'sender_password': os.getenv('SENDGRID_API_KEY', ''),
    'use_tls': True
}
    ]
    
    # Try each provider until one works
    for provider in email_providers:
            
        try:
            
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"🚨 SECURITY ALERT: {attack_details.get('attack_type', 'Anomaly Attack')} Detected"
            msg['From'] = f"SecureHeal Security Team <{provider['sender_email']}>"
            msg['To'] = client_email
            
            # Create HTML and text content
            html_content = create_attack_email_template(attack_details)
            text_content = create_plain_text_email(attack_details)
            
            # Attach both versions
            part1 = MIMEText(text_content, 'plain')
            part2 = MIMEText(html_content, 'html')
            
            msg.attach(part1)
            msg.attach(part2)
            
            # Create SSL context
            context = ssl.create_default_context()
            
            # Send email with timeout and proper error handling
            with smtplib.SMTP(provider['smtp_server'], provider['smtp_port'], timeout=30) as server:
                if provider['use_tls']:
                    server.starttls(context=context)
                
                server.login('apikey', provider['sender_password'])
                text = msg.as_string()
                server.sendmail(provider['sender_email'], client_email, text)
                
                logger.info(f"[EMAIL] Attack notification sent successfully via {provider['name']} to {client_email}")
                return True, provider['name']
                
        except smtplib.SMTPAuthenticationError as e:
            logger.error(f"[EMAIL] Authentication failed for {provider['name']}: {str(e)}")
            continue
        except smtplib.SMTPConnectError as e:
            logger.error(f"[EMAIL] Connection failed for {provider['name']}: {str(e)}")
            continue
        except smtplib.SMTPException as e:
            logger.error(f"[EMAIL] SMTP error for {provider['name']}: {str(e)}")
            continue
        except Exception as e:
            logger.error(f"[EMAIL] Unexpected error for {provider['name']}: {str(e)}")
    
    
    # If all providers failed, try a simple local SMTP fallback


def create_simple_text_alert(attack_details):
    """Create a simple text alert for fallback scenarios"""
    attack_type = attack_details.get('attack_type', 'Unknown Attack')
    ip_address = attack_details.get('ip_address', 'Unknown')
    timestamp = attack_details.get('timestamp', datetime.now())
    
    if isinstance(timestamp, datetime):
        formatted_time = timestamp.strftime("%Y-%m-%d %H:%M:%S")
    else:
        formatted_time = str(timestamp)
    
    return f"""
SECUREHEAL SECURITY ALERT

Attack Type: {attack_type}
Source IP: {ip_address}
Time: {formatted_time}

A security threat has been detected and blocked by SecureHeal.
Please check your dashboard for more details.

SecureHeal Security Team
"""

def create_attack_email_template(attack_details):
    """Create professional HTML email template for attack notifications"""
    
    # Extract details with defaults
    attack_type = attack_details.get('attack_type', 'Anomaly Attack')
    ip_address = attack_details.get('ip_address', 'Unknown')
    timestamp = attack_details.get('timestamp', datetime.now())
    url_accessed = attack_details.get('url_accessed', 'login')
    action_taken = attack_details.get('action_taken', 'Unknown')
    attack_payload = attack_details.get('attack_payload', 'Not available')
    user_agent = attack_details.get('user_agent', 'Unknown')
    location = attack_details.get('location', {})
    severity = attack_details.get('severity', 'medium')
    
    # Format timestamp
    if isinstance(timestamp, datetime):
        formatted_time = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        formatted_time = str(timestamp)
    
    # Determine severity color and icon
    severity_colors = {
        'critical': '#dc3545',
        'high': '#fd7e14', 
        'medium': '#ffc107',
        'low': '#28a745'
    }
    
    severity_icons = {
        'critical': '🔴',
        'high': '🟠',
        'medium': '🟡', 
        'low': '🟢'
    }
    
    severity_color = severity_colors.get(severity.lower(), '#ffc107')
    severity_icon = severity_icons.get(severity.lower(), '🟡')
    
    # Format location
    location_str = "Unknown"
    if location:
        city = location.get('city', '')
        country = location.get('country', '')
        if city and country:
            location_str = f"{city}, {country}"
        elif country:
            location_str = country
    
    # Truncate payload for display
    display_payload = attack_payload[:200] + "..." if len(str(attack_payload)) > 200 else str(attack_payload)
    
    html_template = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Security Alert - SecureHeal</title>
        <style>
            body {{
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                line-height: 1.6;
                color: #333;
                max-width: 600px;
                margin: 0 auto;
                padding: 20px;
                background-color: #f8f9fa;
            }}
            .container {{
                background-color: white;
                border-radius: 10px;
                box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
                overflow: hidden;
            }}
            .header {{
                background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
                color: white;
                padding: 30px 20px;
                text-align: center;
            }}
            .header h1 {{
                margin: 0;
                font-size: 24px;
                font-weight: 600;
            }}
            .alert-badge {{
                background-color: {severity_color};
                color: white;
                padding: 8px 16px;
                border-radius: 20px;
                font-size: 14px;
                font-weight: bold;
                display: inline-block;
                margin-top: 10px;
            }}
            .content {{
                padding: 30px 20px;
            }}
            .alert-summary {{
                background-color: #fff3cd;
                border-left: 4px solid {severity_color};
                padding: 15px;
                margin-bottom: 25px;
                border-radius: 0 5px 5px 0;
            }}
            .alert-summary h2 {{
                margin: 0 0 10px 0;
                color: #856404;
                font-size: 18px;
            }}
            .details-grid {{
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 20px;
                margin-bottom: 25px;
            }}
            .detail-item {{
                background-color: #f8f9fa;
                padding: 15px;
                border-radius: 8px;
                border-left: 3px solid #667eea;
            }}
            .detail-label {{
                font-weight: 600;
                color: #495057;
                font-size: 12px;
                text-transform: uppercase;
                letter-spacing: 0.5px;
                margin-bottom: 5px;
            }}
            .detail-value {{
                font-size: 14px;
                color: #212529;
                word-break: break-all;
            }}
            .payload-section {{
                background-color: #f1f3f4;
                padding: 20px;
                border-radius: 8px;
                margin-bottom: 25px;
            }}
            .payload-section h3 {{
                margin: 0 0 15px 0;
                color: #495057;
                font-size: 16px;
            }}
            .payload-content {{
                background-color: #2d3748;
                color: #e2e8f0;
                padding: 15px;
                border-radius: 5px;
                font-family: 'Courier New', monospace;
                font-size: 12px;
                overflow-x: auto;
                white-space: pre-wrap;
                word-break: break-all;
            }}
            .action-section {{
                background-color: #d1ecf1;
                border: 1px solid #bee5eb;
                padding: 20px;
                border-radius: 8px;
                margin-bottom: 25px;
            }}
            .action-section h3 {{
                margin: 0 0 10px 0;
                color: #0c5460;
                font-size: 16px;
            }}
            .footer {{
                background-color: #f8f9fa;
                padding: 20px;
                text-align: center;
                border-top: 1px solid #dee2e6;
            }}
            .footer p {{
                margin: 5px 0;
                font-size: 12px;
                color: #6c757d;
            }}
            .cta-button {{
                display: inline-block;
                background-color: #667eea;
                color: white;
                padding: 12px 24px;
                text-decoration: none;
                border-radius: 5px;
                font-weight: 600;
                margin-top: 15px;
            }}
            @media (max-width: 600px) {{
                .details-grid {{
                    grid-template-columns: 1fr;
                }}
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🛡️ SecureHeal Security Alert</h1>
                <div class="alert-badge">{severity_icon} {severity.upper()} SEVERITY</div>
            </div>
            
            <div class="content">
                <div class="alert-summary">
                    <h2>🚨 Security Threat Detected</h2>
                    <p>Our security system has detected and blocked a <strong>{attack_type}</strong> attack targeting your application.</p>
                </div>
                
                <div class="details-grid">
                    <div class="detail-item">
                        <div class="detail-label">Attack Type</div>
                        <div class="detail-value">{attack_type}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Source IP Address</div>
                        <div class="detail-value">{ip_address}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Timestamp</div>
                        <div class="detail-value">{formatted_time}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Target URL</div>
                        <div class="detail-value">{url_accessed}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Geographic Location</div>
                        <div class="detail-value">{location_str}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">User Agent</div>
                        <div class="detail-value">{user_agent[:50]}{'...' if len(user_agent) > 50 else ''}</div>
                    </div>
                </div>
                
                <div class="payload-section">
                    <h3>🔍 Attack Payload Analysis</h3>
                    <div class="payload-content">{display_payload}</div>
                </div>
                
                <div class="action-section">
                    <h3>✅ Immediate Action Taken</h3>
                    <p><strong>Response:</strong> {action_taken.replace('_', ' ').title()}</p>
                    <p>The threat has been automatically neutralized by our security system. No further action is required from your end at this time.</p>
                </div>
                
                <div style="text-align: center;">
                    <a href="https://secureheal.com/dashboard" class="cta-button">View Full Security Dashboard</a>
                </div>
            </div>
            
            <div class="footer">
                <p><strong>SecureHeal Security Team</strong></p>
                <p>This is an automated security alert. For questions, contact support@secureheal.com</p>
                <p>© 2024 SecureHeal. All rights reserved.</p>
                <p style="margin-top: 15px; font-size: 10px;">
                    This email was sent because a security threat was detected on your protected application.
                    <br>If you believe this is a false positive, please contact our support team.
                </p>
            </div>
        </div>
    </body>
    </html>
    """
    
    return html_template

def create_plain_text_email(attack_details):
    """Create plain text version of the email"""
    
    attack_type = attack_details.get('attack_type', 'Unknown Attack')
    ip_address = attack_details.get('ip_address', 'Unknown')
    timestamp = attack_details.get('timestamp', datetime.now())
    url_accessed = attack_details.get('url_accessed', 'Unknown')
    action_taken = attack_details.get('action_taken', 'Unknown')
    attack_payload = attack_details.get('attack_payload', 'Not available')
    severity = attack_details.get('severity', 'medium')
    
    # Format timestamp
    if isinstance(timestamp, datetime):
        formatted_time = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        formatted_time = str(timestamp)
    
    # Truncate payload
    display_payload = attack_payload[:200] + "..." if len(str(attack_payload)) > 200 else str(attack_payload)
    
    text_content = f"""
SECUREHEAL SECURITY ALERT - {severity.upper()} SEVERITY

🚨 SECURITY THREAT DETECTED 🚨

Our security system has detected and blocked a {attack_type} attack targeting your application.

ATTACK DETAILS:
================
Attack Type: {attack_type}
Source IP: {ip_address}
Timestamp: {formatted_time}
Target URL: {url_accessed}
Severity: {severity.upper()}

ATTACK PAYLOAD:
===============
{display_payload}

ACTION TAKEN:
=============
Response: {action_taken.replace('_', ' ').title()}

The threat has been automatically neutralized by our security system. 
No further action is required from your end at this time.

For more details, visit your SecureHeal dashboard:
https://secureheal.com/dashboard

---
SecureHeal Security Team
support@secureheal.com

This is an automated security alert. If you believe this is a false positive, 
please contact our support team immediately.
    """
    
    return text_content.strip()

def send_anomaly_notification_email(client_email, anomaly_details):
    """
    Send email notification for ML-detected anomalies with improved error handling
    """
    
    # Use the same multi-provider approach
    email_providers = [
        
        {
            'name': 'SendGrid',
            'smtp_server': 'smtp.sendgrid.net',
            'smtp_port': 587,
            'sender_email': os.getenv('SENDGRID_SENDER_EMAIL', ''),
            'sender_password': os.getenv('SENDGRID_API_KEY', ''),
            'use_tls': True
        }
    ]
    
    for provider in email_providers:
        if not provider['sender_email'] or not provider['sender_password']:
            continue
            
        try:
            logger.info(f"[EMAIL] Sending anomaly notification via {provider['name']} to {client_email}")
            
            # Create message
            msg = MIMEMultipart('alternative')
            msg['Subject'] = f"🤖 ANOMALY ALERT: Suspicious Login Behavior Detected"
            msg['From'] = f"SecureHeal AI Security <{provider['sender_email']}>"
            msg['To'] = client_email
            
            # Create content
            html_content = create_anomaly_email_template(anomaly_details)
            text_content = create_anomaly_plain_text_email(anomaly_details)
            
            # Attach both versions
            part1 = MIMEText(text_content, 'plain')
            part2 = MIMEText(html_content, 'html')
            
            msg.attach(part1)
            msg.attach(part2)
            
            # Create SSL context
            context = ssl.create_default_context()
            
            # Send email
            with smtplib.SMTP(provider['smtp_server'], provider['smtp_port'], timeout=30) as server:
                if provider['use_tls']:
                    server.starttls(context=context)
                
                server.login(provider['sender_email'], provider['sender_password'])
                text = msg.as_string()
                server.sendmail(provider['sender_email'], client_email, text)
                
                logger.info(f"[EMAIL] Anomaly notification sent successfully via {provider['name']} to {client_email}")
                return True, provider['name']
                
        except Exception as e:
            logger.error(f"[EMAIL] Failed to send anomaly notification via {provider['name']}: {str(e)}")
            continue
    
    logger.error(f"[EMAIL] All providers failed for anomaly notification to {client_email}")
    return False, "All providers failed"

def create_anomaly_email_template(anomaly_details):
    """Create HTML email template for anomaly notifications"""
    
    email = anomaly_details.get('email', 'Unknown')
    ip_address = anomaly_details.get('ip_address', 'Unknown')
    location = anomaly_details.get('location', {})
    timestamp = anomaly_details.get('timestamp', datetime.now())
    details = anomaly_details.get('anomaly_details', {})
    
    # Format timestamp
    if isinstance(timestamp, datetime):
        formatted_time = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        formatted_time = str(timestamp)
    
    # Format location
    location_str = "Unknown"
    if location:
        city = location.get('city', '')
        country = location.get('country', '')
        if city and country:
            location_str = f"{city}, {country}"
        elif country:
            location_str = country
    
    html_template = f"""
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1.0">
        <title>Anomaly Alert - SecureHeal AI</title>
        <style>
            body {{
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                line-height: 1.6;
                color: #333;
                max-width: 600px;
                margin: 0 auto;
                padding: 20px;
                background-color: #f8f9fa;
            }}
            .container {{
                background-color: white;
                border-radius: 10px;
                box-shadow: 0 4px 6px rgba(0, 0, 0, 0.1);
                overflow: hidden;
            }}
            .header {{
                background: linear-gradient(135deg, #ff6b6b 0%, #ee5a24 100%);
                color: white;
                padding: 30px 20px;
                text-align: center;
            }}
            .header h1 {{
                margin: 0;
                font-size: 24px;
                font-weight: 600;
            }}
            .content {{
                padding: 30px 20px;
            }}
            .alert-summary {{
                background-color: #fff3cd;
                border-left: 4px solid #ff6b6b;
                padding: 15px;
                margin-bottom: 25px;
                border-radius: 0 5px 5px 0;
            }}
            .details-grid {{
                display: grid;
                grid-template-columns: 1fr 1fr;
                gap: 20px;
                margin-bottom: 25px;
            }}
            .detail-item {{
                background-color: #f8f9fa;
                padding: 15px;
                border-radius: 8px;
                border-left: 3px solid #ff6b6b;
            }}
            .detail-label {{
                font-weight: 600;
                color: #495057;
                font-size: 12px;
                text-transform: uppercase;
                letter-spacing: 0.5px;
                margin-bottom: 5px;
            }}
            .detail-value {{
                font-size: 14px;
                color: #212529;
                word-break: break-all;
            }}
            .footer {{
                background-color: #f8f9fa;
                padding: 20px;
                text-align: center;
                border-top: 1px solid #dee2e6;
            }}
            .cta-button {{
                display: inline-block;
                background-color: #ff6b6b;
                color: white;
                padding: 12px 24px;
                text-decoration: none;
                border-radius: 5px;
                font-weight: 600;
                margin-top: 15px;
            }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>🤖 SecureHeal AI Anomaly Alert</h1>
            </div>
            
            <div class="content">
                <div class="alert-summary">
                    <h2>🚨 Suspicious Login Behavior Detected</h2>
                    <p>Our AI system has detected unusual login patterns for user <strong>{email}</strong> and has temporarily blocked the account for security.</p>
                </div>
                
                <div class="details-grid">
                    <div class="detail-item">
                        <div class="detail-label">User Account</div>
                        <div class="detail-value">{email}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Source IP</div>
                        <div class="detail-value">{ip_address}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Detection Time</div>
                        <div class="detail-value">{formatted_time}</div>
                    </div>
                    <div class="detail-item">
                        <div class="detail-label">Location</div>
                        <div class="detail-value">{location_str}</div>
                    </div>
                </div>
                
                <div style="background-color: #d1ecf1; padding: 20px; border-radius: 8px; margin-bottom: 25px;">
                    <h3 style="margin: 0 0 10px 0; color: #0c5460;">🔒 Account Temporarily Blocked</h3>
                    <p>The user account has been automatically blocked to prevent potential unauthorized access. If this is a legitimate login attempt, please contact support to unblock the account.</p>
                </div>
                
                <div style="text-align: center;">
                    <a href="https://secureheal.com/dashboard/anomaly" class="cta-button">Review Anomaly Details</a>
                </div>
            </div>
            
            <div class="footer">
                <p><strong>SecureHeal AI Security Team</strong></p>
                <p>This is an automated anomaly alert. For questions, contact support@secureheal.com</p>
            </div>
        </div>
    </body>
    </html>
    """
    
    return html_template

def create_anomaly_plain_text_email(anomaly_details):
    """Create plain text version of anomaly email"""
    
    email = anomaly_details.get('email', 'Unknown')
    ip_address = anomaly_details.get('ip_address', 'Unknown')
    location = anomaly_details.get('location', {})
    timestamp = anomaly_details.get('timestamp', datetime.now())
    
    # Format timestamp
    if isinstance(timestamp, datetime):
        formatted_time = timestamp.strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        formatted_time = str(timestamp)
    
    # Format location
    location_str = "Unknown"
    if location:
        city = location.get('city', '')
        country = location.get('country', '')
        if city and country:
            location_str = f"{city}, {country}"
        elif country:
            location_str = country
    
    text_content = f"""
SECUREHEAL AI ANOMALY ALERT

🚨 SUSPICIOUS LOGIN BEHAVIOR DETECTED 🚨

Our AI system has detected unusual login patterns and has temporarily blocked an account for security.

ANOMALY DETAILS:
================
User Account: {email}
Source IP: {ip_address}
Detection Time: {formatted_time}
Location: {location_str}

ACTION TAKEN:
=============
The user account has been automatically blocked to prevent potential unauthorized access.

If this is a legitimate login attempt, please contact support to unblock the account.

For more details, visit your SecureHeal dashboard:
https://secureheal.com/dashboard/anomaly

---
SecureHeal AI Security Team
support@secureheal.com
    """
    
    return text_content.strip()


