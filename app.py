from flask import Flask, render_template, request, jsonify, session, redirect, url_for
from functools import wraps
import pandas as pd
import os
import numpy as np
from werkzeug.security import generate_password_hash, check_password_hash
from azure.data.tables import TableServiceClient
import uuid
from datetime import datetime
import logging
from cachetools import TTLCache

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-change-this-in-production'

# Set up logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Configuration
AZURE_STORAGE_CONNECTION_STRING = 'DefaultEndpointsProtocol=https;AccountName=myoncodecodeaccount;AccountKey=t9T1bJkIINGoWIHYid1mv7FO7xbX3kZnv6ZpmL8zSeclfNumv8THNqfApnVbrsNdWjMFe2/X9prz+AStw0lX3w==;EndpointSuffix=core.windows.net'
USERS_TABLE = 'DEMOSurgery'
#CSV_FILE = r"C:\Users\Sandeep KH\Downloads\Daily Refresh\Procedures Tags Master v1.1.csv"
CSV_FILE = os.path.join(os.path.dirname(__file__), 'data', 'Procedures Tags Master v1.1.csv')
# Cache for CSV data (30 second TTL)
CSV_CACHE = TTLCache(maxsize=1, ttl=30)  # Fixed: Changed from CSV_FILE_cache to CSV_CACHE
CSV_FILE_MTIME = None  # Fixed: Changed variable name for clarity

def get_table_client(table_name):
    """Get Azure Table client"""
    try:
        table_service = TableServiceClient.from_connection_string(conn_str=AZURE_STORAGE_CONNECTION_STRING)
        table_client = table_service.get_table_client(table_name)
        table_client.get_table_access_policy()
        logger.info(f"Connected to Azure Table: {table_name}")
        return table_client
    except Exception as e:
        logger.error(f"Error connecting to Azure Table: {e}")
        return None

def get_file_modified_time():
    """Get the last modified time of CSV file"""
    try:
        return os.path.getmtime(CSV_FILE) if os.path.exists(CSV_FILE) else None
    except Exception as e:
        logger.error(f"Error getting file modified time: {e}")
        return None

def clean_value(value):
    """Clean NaN and other non-JSON values"""
    if pd.isna(value) or (isinstance(value, float) and np.isnan(value)):
        return ""
    if isinstance(value, (datetime, pd.Timestamp)):
        return value.strftime('%Y-%m-%d %H:%M:%S')
    if isinstance(value, float):
        if value.is_integer():
            return str(int(value))
    return str(value).strip() if value is not None else ""

def read_csv_data():  # Fixed: Changed from read_CSV_data to read_csv_data (but keeping consistent naming)
    """Read data from CSV file with caching and clean IDs"""
    global CSV_FILE_MTIME  # Fixed: Using the correct global variable name
    
    try:
        current_mtime = get_file_modified_time()
        
        # Fixed: Check if data exists in cache and file hasn't changed
        if 'data' in CSV_CACHE and current_mtime == CSV_FILE_MTIME:
            logger.info("Returning cached CSV data")
            return CSV_CACHE['data']
        
        logger.info("Loading fresh data from CSV")
        
        if not os.path.exists(CSV_FILE):
            logger.error(f"CSV file not found: {CSV_FILE}")
            return []
        
        # Fixed: Changed pd.read_CSV to pd.read_csv
        df = pd.read_csv(CSV_FILE)
        logger.info(f"CSV columns found: {list(df.columns)}")
        logger.info(f"Total rows: {len(df)}")
        
        # Convert to records with cleaned values
        data = []
        for _, row in df.iterrows():
            clean_row = {}
            for col in df.columns:
                value = row[col]
                clean_row[col] = clean_value(value)
            
            # Add audit columns if they don't exist
            if 'Last Edited By' not in clean_row:
                clean_row['Last Edited By'] = ''
            if 'Last Edited Date' not in clean_row:
                clean_row['Last Edited Date'] = ''
                
            data.append(clean_row)
        
        # Store in cache
        CSV_CACHE['data'] = data
        CSV_FILE_MTIME = current_mtime
        logger.info(f"Loaded {len(data)} records from CSV")
        
        if data:
            logger.info(f"Sample record: {data[0]}")
        
        return data
    except Exception as e:
        logger.error(f"Error reading CSV: {e}")
        return []

def write_csv_data(data):  # Fixed: Changed from write_CSV_data to write_csv_data
    """Write data to CSV file"""
    try:
        df = pd.DataFrame(data)
        df.to_csv(CSV_FILE, index=False)  # Fixed: Changed to_csv from to_CSV
        if 'data' in CSV_CACHE:
            del CSV_CACHE['data']
        logger.info(f" Wrote {len(data)} records to CSV")
        return True
    except Exception as e:
        logger.error(f" Error writing to CSV: {e}")
        return False

# Authentication decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

# Routes
@app.route('/')
def index():
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        logger.info(f"Login attempt for username: {username}")
        
        try:
            table_client = get_table_client(USERS_TABLE)
            if not table_client:
                return render_template('login.html', error='Database connection error')
            
            entities = list(table_client.query_entities(
                f"PartitionKey eq 'USER' and username eq '{username}' and is_active eq true"
            ))
            
            if entities:
                user = entities[0]
                stored_password = user.get('password', '')
                
                if stored_password.startswith(('pbkdf2:', 'scrypt:', 'argon2:')):
                    password_valid = check_password_hash(stored_password, password)
                else:
                    password_valid = (stored_password == password)
                
                if password_valid:
                    session['user'] = username
                    session['role'] = user['role']
                    session['full_name'] = user.get('full_name', username)
                    session['user_id'] = user['RowKey']
                    
                    logger.info(f"User {username} logged in successfully as {user['role']}")
                    return redirect(url_for('dashboard'))
                else:
                    logger.warning(f"Invalid password for {username}")
                    return render_template('login.html', error='Invalid credentials')
            else:
                logger.warning(f"No user found: {username}")
                return render_template('login.html', error='Invalid credentials')
                
        except Exception as e:
            logger.error(f"Login error: {e}")
            return render_template('login.html', error='Login failed')
    
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        email = request.form.get('email')
        full_name = request.form.get('full_name')
        
        if password != confirm_password:
            return render_template('register.html', error='Passwords do not match')
        
        try:
            table_client = get_table_client(USERS_TABLE)
            if not table_client:
                return render_template('register.html', error='Database error')
            
            existing = list(table_client.query_entities(f"PartitionKey eq 'USER' and username eq '{username}'"))
            if existing:
                return render_template('register.html', error='Username exists')
            
            user_id = str(uuid.uuid4())
            user_entity = {
                'PartitionKey': 'USER',
                'RowKey': user_id,
                'username': username,
                'password': generate_password_hash(password),
                'email': email,
                'full_name': full_name,
                'role': 'user',
                'created_at': datetime.utcnow().isoformat(),
                'is_active': True
            }
            table_client.create_entity(user_entity)
            logger.info(f"New user registered: {username}")
            return render_template('login.html', success='Registration successful! Please login.')
        except Exception as e:
            logger.error(f"Registration error: {e}")
            return render_template('register.html', error='Registration failed')
    
    return render_template('register.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=session.get('full_name'), role=session.get('role'))

# API Routes
@app.route('/api/data', methods=['GET'])
@login_required
def get_data():
    """Get paginated data"""
    try:
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 100))
        
        data = read_csv_data()  # Fixed: Updated function name
        total = len(data)
        
        start = (page - 1) * per_page
        end = min(start + per_page, total)
        paginated_data = data[start:end] if start < total else []
        
        logger.info(f"Returning page {page} with {len(paginated_data)} records")
        
        return jsonify({
            'success': True,
            'data': paginated_data,
            'total': total,
            'page': page,
            'per_page': per_page,
            'total_pages': (total + per_page - 1) // per_page
        })
    except Exception as e:
        logger.error(f"Error in get_data: {e}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/filters', methods=['GET'])
@login_required
def get_filters():
    """Get unique values for dropdown filters"""
    try:
        data = read_csv_data()  # Fixed: Updated function name
        
        if not data:
            logger.warning(" No data available for filters")
            return jsonify({
                'success': True,
                'cpt_categories': [],
                'body_systems': [],
                'procedure_types': []
            })
        
        cpt_categories = set()
        body_systems = set()
        procedure_types = set()
        
        for row in data:
            if row.get('CPT Category'):
                val = str(row['CPT Category']).strip()
                if val:
                    cpt_categories.add(val)
            if row.get('Body System'):
                val = str(row['Body System']).strip()
                if val:
                    body_systems.add(val)
            if row.get('Procedure Type'):
                val = str(row['Procedure Type']).strip()
                if val:
                    procedure_types.add(val)
        
        # Sort and limit
        cpt_categories = sorted(list(cpt_categories))[:500]
        body_systems = sorted(list(body_systems))[:500]
        procedure_types = sorted(list(procedure_types))[:500]
        
        logger.info(f" Loaded filters: {len(cpt_categories)} CPT categories, {len(body_systems)} body systems, {len(procedure_types)} procedure types")
        
        if cpt_categories:
            logger.info(f"Sample CPT categories: {list(cpt_categories)[:5]}")
        if body_systems:
            logger.info(f"Sample Body Systems: {list(body_systems)[:5]}")
        if procedure_types:
            logger.info(f"Sample Procedure Types: {list(procedure_types)[:5]}")
        
        return jsonify({
            'success': True,
            'cpt_categories': cpt_categories,
            'body_systems': body_systems,
            'procedure_types': procedure_types
        })
    except Exception as e:
        logger.error(f"Error in filters: {e}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/stats', methods=['GET'])
@login_required
def get_stats():
    """Get statistics about the data"""
    try:
        data = read_csv_data()  # Fixed: Updated function name
        
        if not data:
            logger.warning("No data available for stats")
            return jsonify({'success': True, 'stats': {
                'total_records': 0,
                'unique_cpt_categories': 0,
                'unique_procedures': 0
            }})
        
        unique_cpt_categories = set()
        unique_procedures = set()
        
        for row in data:
            if row.get('CPT Category'):
                val = str(row['CPT Category']).strip()
                if val:
                    unique_cpt_categories.add(val)
            if row.get('Surgery Name'):
                val = str(row['Surgery Name']).strip()
                if val:
                    unique_procedures.add(val)
        
        stats = {
            'total_records': len(data),
            'unique_cpt_categories': len(unique_cpt_categories),
            'unique_procedures': len(unique_procedures)
        }
        
        logger.info(f"Stats calculated: {stats}")
        return jsonify({'success': True, 'stats': stats})
    except Exception as e:
        logger.error(f"Error getting stats: {e}")
        return jsonify({'success': False, 'error': str(e)})
@app.route('/api/search', methods=['GET'])
@login_required
def search_data():
    """Search with multiple filters"""
    try:
        # Get filter parameters
        cpt_category = request.args.get('cpt_category', '').lower()
        body_system = request.args.get('body_system', '').lower()
        procedure_type = request.args.get('procedure_type', '').lower()
        surgery_name = request.args.get('surgery_name', '').lower()
        page = int(request.args.get('page', 1))
        per_page = int(request.args.get('per_page', 100))
        
        logger.info(f" Search with filters: cpt={cpt_category}, body={body_system}, type={procedure_type}, surgery={surgery_name}")
        
        data = read_csv_data()  # Fixed: Updated function name
        filtered = []
        
        for row in data:
            match = True
            
            if cpt_category and cpt_category not in str(row.get('CPT Category', '')).lower():
                match = False
            if match and body_system and body_system not in str(row.get('Body System', '')).lower():
                match = False
            if match and procedure_type and procedure_type not in str(row.get('Procedure Type', '')).lower():
                match = False
            if match and surgery_name and surgery_name not in str(row.get('Surgery Name', '')).lower():
                match = False
            
            if match:
                filtered.append(row)
        
        total = len(filtered)
        start = (page - 1) * per_page
        end = min(start + per_page, total)
        paginated = filtered[start:end] if start < total else []
        
        logger.info(f"Search found {total} records, returning page {page}")
        
        return jsonify({
            'success': True,
            'data': paginated,
            'total': total,
            'page': page,
            'per_page': per_page,
            'total_pages': (total + per_page - 1) // per_page
        })
    except Exception as e:
        logger.error(f"Search error: {e}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/columns', methods=['GET'])
@login_required
def get_columns():
    """Get column names for table display"""
    try:
        data = read_csv_data()  # Fixed: Updated function name
        if data and len(data) > 0:
            columns = list(data[0].keys())
            logger.info(f" Loaded columns: {columns}")
            return jsonify({'success': True, 'columns': columns})
        logger.warning(" No data available for columns")
        return jsonify({'success': True, 'columns': []})
    except Exception as e:
        logger.error(f"Error getting columns: {e}")
        return jsonify({'success': False, 'error': str(e)})

# Admin routes with audit tracking
@app.route('/api/add', methods=['POST'])
@login_required
def add_record():
    if session.get('role') != 'admin':
        logger.warning(f"Non-admin {session.get('user')} attempted to add record")
        return jsonify({'success': False, 'error': 'Admin required'}), 403
    
    try:
        data = request.json
        logger.info(f"Admin {session.get('user')} adding new record: {data}")
        
        current = read_csv_data()  # Fixed: Updated function name
        
        # Add audit information
        current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
        data['Last Edited By'] = session.get('full_name', session.get('user'))
        data['Last Edited Date'] = current_time
        
        current.append(data)
        
        if write_csv_data(current):  # Fixed: Updated function name
            logger.info(f"Admin {session.get('user')} added new record successfully")
            return jsonify({'success': True, 'message': 'Record added successfully'})
        return jsonify({'success': False, 'error': 'Failed to save record'})
    except Exception as e:
        logger.error(f"Error adding record: {e}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/update/<int:index>', methods=['PUT'])
@login_required
def update_record(index):
    if session.get('role') != 'admin':
        logger.warning(f"Non-admin {session.get('user')} attempted to update record")
        return jsonify({'success': False, 'error': 'Admin required'}), 403
    
    try:
        data = request.json
        logger.info(f"Admin {session.get('user')} updating record at index {index}: {data}")
        
        current = read_csv_data()  # Fixed: Updated function name
        
        if 0 <= index < len(current):
            # Add audit information
            current_time = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            data['Last Edited By'] = session.get('full_name', session.get('user'))
            data['Last Edited Date'] = current_time
            
            current[index] = data
            if write_csv_data(current):  # Fixed: Updated function name
                logger.info(f"Admin {session.get('user')} updated record at index {index}")
                return jsonify({'success': True, 'message': 'Record updated successfully'})
        return jsonify({'success': False, 'error': 'Invalid index or save failed'})
    except Exception as e:
        logger.error(f"Error updating record: {e}")
        return jsonify({'success': False, 'error': str(e)})

@app.route('/api/delete/<int:index>', methods=['DELETE'])
@login_required
def delete_record(index):
    if session.get('role') != 'admin':
        logger.warning(f"Non-admin {session.get('user')} attempted to delete record")
        return jsonify({'success': False, 'error': 'Admin required'}), 403
    
    try:
        logger.info(f"Admin {session.get('user')} deleting record at index {index}")
        
        current = read_csv_data()  # Fixed: Updated function name
        
        if 0 <= index < len(current):
            deleted_record = current.pop(index)
            if write_csv_data(current):  # Fixed: Updated function name
                logger.info(f"Admin {session.get('user')} deleted record: {deleted_record.get('Surgery Name', 'Unknown')}")
                return jsonify({'success': True, 'message': 'Record deleted successfully'})
        return jsonify({'success': False, 'error': 'Invalid index or delete failed'})
    except Exception as e:
        logger.error(f"Error deleting record: {e}")
        return jsonify({'success': False, 'error': str(e)})

# Debug route
@app.route('/debug/info', methods=['GET'])
@login_required
def debug_info():
    """Debug endpoint to check data"""
    try:
        data = read_csv_data()  
        return jsonify({
            'success': True,
            'file_exists': os.path.exists(CSV_FILE),
            'file_path': CSV_FILE,
            'record_count': len(data),
            'columns': list(data[0].keys()) if data else [],
            'sample': data[:3] if data else []
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)})

if __name__ == '__main__':
    app.run(debug=True, use_reloader=False)