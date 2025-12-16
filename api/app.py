from flask import Flask, request, jsonify
from flask_cors import CORS
import mysql.connector
import json
import requests
from datetime import datetime
import uuid
import logging

# Configurar logging
logging.basicConfig(level=logging.DEBUG)
logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Configuración de la base de datos (ACTUALIZA CON TUS CREDENCIALES)
DB_CONFIG = {
    'host': 'localhost',
    'user': 'root',
    'password': 'daniel',  # Cambia esto
    'database': 'phishing_detection'
}

# Configuración n8n CLOUD - USA TU URL
N8N_WEBHOOK_URL = "https://luis06-28.app.n8n.cloud/webhook/phishing-analysis"
N8N_HEALTH_CHECK = "https://locopro28.app.n8n.cloud/healthz"

def get_db_connection():
    """Obtener conexión a la base de datos con manejo de errores"""
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        return conn
    except mysql.connector.Error as e:
        logger.error(f"Error de base de datos: {e}")
        return None

def extract_domain(url):
    """Extraer dominio de la URL"""
    from urllib.parse import urlparse
    try:
        parsed = urlparse(url)
        return parsed.netloc
    except Exception as e:
        logger.error(f"Error extrayendo dominio: {e}")
        return url

@app.route('/api/analyze-url', methods=['POST'])
def analyze_url():
    """Analizar una URL individual - CONEXIÓN A n8n CLOUD"""
    try:
        logger.info("📥 Petición recibida en /api/analyze-url")
        
        if not request.is_json:
            return jsonify({'error': 'Content-Type debe ser application/json'}), 400
        
        data = request.get_json()
        logger.debug(f"Datos recibidos: {data}")
        
        url = data.get('url')
        user = data.get('user', 'anonymous')
        
        if not url:
            return jsonify({'error': 'URL es requerida'}), 400
        
        # Verificar conexión a n8n CLOUD
        try:
            logger.info("🔗 Verificando conexión a n8n Cloud...")
            n8n_response = requests.get(N8N_HEALTH_CHECK, timeout=10)
            logger.info(f"Respuesta de n8n: {n8n_response.status_code}")
            
            if n8n_response.status_code != 200:
                logger.warning("n8n cloud no está disponible, usando análisis local")
                return analyze_url_locally(url, user)
        except requests.exceptions.RequestException as e:
            logger.warning(f"n8n cloud no accesible: {e}, usando análisis local")
            return analyze_url_locally(url, user)
        
        # Enviar a n8n CLOUD para análisis
        analysis_id = str(uuid.uuid4())
        n8n_payload = {
            'url': url,
            'analysis_id': analysis_id,
            'type': 'single',
            'user': user
        }
        
        logger.info(f"🔄 Enviando a n8n cloud: {n8n_payload}")
        
        response = requests.post(N8N_WEBHOOK_URL, json=n8n_payload, timeout=30)
        
        if response.status_code == 200:
            result = response.json()
            logger.info(f"✅ Respuesta de n8n: {result}")
            
            # VERIFICAR SI n8n DEVOLVIÓ RESULTADOS VÁLIDOS
            if isinstance(result, dict) and 'phishing_score' in result:
                # n8n devolvió resultados válidos
                phishing_score = result.get('phishing_score', 0)
                is_phishing = result.get('is_phishing', False)
                risk_level = result.get('risk_level', 'LOW')
                features = result.get('features', {})
                analysis_method = 'n8n_cloud'
                message = 'Análisis completado exitosamente con n8n Cloud'
            else:
                # n8n solo confirmó que inició el workflow
                logger.warning("n8n no devolvió resultados, usando análisis local")
                return analyze_url_locally(url, user)
            
            # Guardar en base de datos
            conn = get_db_connection()
            if conn is None:
                return jsonify({'error': 'Error de conexión a la base de datos'}), 500
            
            cursor = conn.cursor()
            
            try:
                cursor.execute("""
                    INSERT INTO url_analysis 
                    (url, domain, phishing_score, is_phishing, risk_level, features, created_by)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                """, (
                    url,
                    extract_domain(url),
                    phishing_score,
                    is_phishing,
                    risk_level,
                    json.dumps(features),
                    user
                ))
                
                conn.commit()
                db_analysis_id = cursor.lastrowid
                
                # Devolver resultado completo
                return jsonify({
                    'analysis_id': db_analysis_id,
                    'n8n_analysis_id': analysis_id,
                    'url': url,
                    'phishing_score': phishing_score,
                    'is_phishing': is_phishing,
                    'risk_level': risk_level,
                    'features': features,
                    'analysis_method': analysis_method,
                    'message': message
                })
                
            except mysql.connector.Error as e:
                conn.rollback()
                logger.error(f"Error en consulta SQL: {e}")
                return jsonify({'error': f'Error en base de datos: {e}'}), 500
            finally:
                cursor.close()
                conn.close()
                
        else:
            logger.error(f"❌ Error en n8n: {response.status_code} - {response.text}")
            return analyze_url_locally(url, user)
            
    except Exception as e:
        logger.error(f"💥 Error general: {str(e)}")
        return jsonify({'error': f'Error interno del servidor: {str(e)}'}), 500

def analyze_url_locally(url, user):
    """Análisis local cuando n8n no está disponible"""
    try:
        logger.info(f"🖥️ Ejecutando análisis local para: {url}")
        
        # Análisis básico local
        from urllib.parse import urlparse
        
        features = {
            'url_length': len(url),
            'has_at_symbol': '@' in url,
            'has_dash': '-' in url,
            'has_ip': any(char.isdigit() for char in url.split('/')[2]) if '//' in url else False,
            'subdomains_count': url.count('.') - 1,
            'has_https': url.startswith('https'),
            'suspicious_tld': not any(tld in url.lower() for tld in ['.com', '.org', '.net', '.edu', '.gov', '.lat']),
            'suspicious_keywords': any(keyword in url.lower() for keyword in ['login', 'verify', 'account', 'update', 'secure', 'bank', 'paypal'])
        }
        
        # Calcular score
        score = 0
        if features['url_length'] > 75: score += 0.2
        if features['has_at_symbol']: score += 0.3
        if features['has_ip']: score += 0.25
        if features['subdomains_count'] > 2: score += 0.15
        if not features['has_https']: score += 0.1
        if features['suspicious_tld']: score += 0.2
        if features['suspicious_keywords']: score += 0.15
        
        score = min(max(score, 0), 1)
        
        # Determinar riesgo
        risk_level = 'LOW'
        if score >= 0.7: risk_level = 'CRITICAL'
        elif score >= 0.5: risk_level = 'HIGH'
        elif score >= 0.3: risk_level = 'MEDIUM'
        
        result = {
            'url': url,
            'phishing_score': round(score, 2),
            'is_phishing': score > 0.5,
            'risk_level': risk_level,
            'features': features,
            'analysis_method': 'local_fallback'
        }
        
        # Guardar en base de datos
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO url_analysis 
                (url, domain, phishing_score, is_phishing, risk_level, features, created_by)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """, (
                url,
                extract_domain(url),
                score,
                score > 0.5,
                risk_level,
                json.dumps(features),
                user
            ))
            conn.commit()
            cursor.close()
            conn.close()
        
        logger.info(f"✅ Análisis local completado: {result}")
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"💥 Error en análisis local: {e}")
        return jsonify({'error': 'Fallback analysis failed'}), 500

# Mantener los otros endpoints igual...
@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Obtener estadísticas"""
    try:
        conn = get_db_connection()
        if conn is None:
            return jsonify({'error': 'Database connection failed'}), 500
            
        cursor = conn.cursor(dictionary=True)
        
        cursor.execute("""
            SELECT 
                COUNT(*) as total_analysis,
                SUM(CASE WHEN is_phishing = 1 THEN 1 ELSE 0 END) as phishing_count,
                AVG(phishing_score) as avg_score,
                COUNT(DISTINCT DATE(analysis_date)) as analysis_days
            FROM url_analysis
        """)
        general_stats = cursor.fetchone()
        
        if general_stats['total_analysis'] is None:
            general_stats = {
                'total_analysis': 0,
                'phishing_count': 0,
                'avg_score': 0,
                'analysis_days': 0
            }
        
        cursor.execute("""
            SELECT 
                risk_level,
                COUNT(*) as count
            FROM url_analysis 
            GROUP BY risk_level
        """)
        risk_distribution = cursor.fetchall()
        
        cursor.execute("""
            SELECT 
                DATE(analysis_date) as date,
                COUNT(*) as daily_analysis,
                SUM(CASE WHEN is_phishing = 1 THEN 1 ELSE 0 END) as daily_phishing
            FROM url_analysis 
            GROUP BY DATE(analysis_date) 
            ORDER BY date DESC 
            LIMIT 30
        """)
        daily_stats = cursor.fetchall()
        
        cursor.close()
        conn.close()
        
        return jsonify({
            'general_stats': general_stats,
            'risk_distribution': risk_distribution,
            'daily_stats': daily_stats
        })
        
    except Exception as e:
        logger.error(f"Error en stats: {e}")
        return jsonify({'error': str(e)}), 500

@app.route('/api/health', methods=['GET'])
def health_check():
    """Endpoint de salud del sistema"""
    status = {
        'flask_api': 'healthy',
        'database': 'unknown',
        'n8n_cloud': 'unknown'
    }
    
    # Verificar base de datos
    try:
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1")
            status['database'] = 'healthy'
            cursor.close()
            conn.close()
        else:
            status['database'] = 'unhealthy'
    except Exception as e:
        status['database'] = f'unhealthy: {e}'
    
    # Verificar n8n cloud
    try:
        response = requests.get(N8N_HEALTH_CHECK, timeout=10)
        status['n8n_cloud'] = 'healthy' if response.status_code == 200 else 'unhealthy'
    except Exception as e:
        status['n8n_cloud'] = f'unavailable: {e}'
    
    return jsonify(status)

if __name__ == '__main__':
    print("🚀 Flask API iniciando...")
    print(f"🔗 n8n Webhook URL: {N8N_WEBHOOK_URL}")
    print(f"🏥 n8n Health Check: {N8N_HEALTH_CHECK}")
    app.run(debug=True, port=5000)