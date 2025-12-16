import streamlit as st
import requests
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime
import json
import base64
from reportlab.pdfgen import canvas
from reportlab.lib.pagesizes import letter
from reportlab.lib.utils import ImageReader
import io

# Configuración
API_BASE_URL = "http://localhost:5000/api"

st.set_page_config(
    page_title="Sistema de Detección de Phishing",
    page_icon="🛡️",
    layout="wide"
)

def init_session_state():
    if 'analysis_results' not in st.session_state:
        st.session_state.analysis_results = None
    if 'batch_id' not in st.session_state:
        st.session_state.batch_id = None

def generate_pdf_report(data):
    """Generar reporte PDF - VERSIÓN CORREGIDA"""
    buffer = io.BytesIO()
    c = canvas.Canvas(buffer, pagesize=letter)
    
    # Título
    c.setFont("Helvetica-Bold", 16)
    c.drawString(100, 750, "Reporte de Análisis de Phishing")
    c.drawString(100, 730, f"Generado: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    # Estadísticas
    c.setFont("Helvetica", 12)
    y_position = 700
    
    if 'general_stats' in data and data['general_stats']:
        stats = data['general_stats']
        
        # Asegurar que los valores sean numéricos
        total_analysis = int(stats.get('total_analysis', 0))
        phishing_count = int(stats.get('phishing_count', 0))
        avg_score = float(stats.get('avg_score', 0))
        
        c.drawString(100, y_position, f"Total de Análisis: {total_analysis}")
        y_position -= 20
        c.drawString(100, y_position, f"URLs de Phishing: {phishing_count}")
        y_position -= 20
        
        # Calcular tasa de phishing
        if total_analysis > 0:
            phishing_rate = (phishing_count / total_analysis) * 100
        else:
            phishing_rate = 0
            
        c.drawString(100, y_position, f"Tasa de Phishing: {phishing_rate:.1f}%")
        y_position -= 20
        c.drawString(100, y_position, f"Puntaje Promedio: {avg_score:.2f}")
        y_position -= 30
    
    # Distribución de riesgo
    if 'risk_distribution' in data and data['risk_distribution']:
        c.drawString(100, y_position, "Distribución por Nivel de Riesgo:")
        y_position -= 20
        
        for risk in data['risk_distribution']:
            risk_level = risk.get('risk_level', 'N/A')
            count = risk.get('count', 0)
            c.drawString(120, y_position, f"- {risk_level}: {count} URLs")
            y_position -= 15
            
            if y_position < 100:
                c.showPage()
                y_position = 750
                c.setFont("Helvetica", 12)
    
    # Análisis diarios (últimos 7 días)
    if 'daily_stats' in data and data['daily_stats']:
        c.drawString(100, y_position, "Análisis de los Últimos 7 Días:")
        y_position -= 20
        
        recent_daily = sorted(data['daily_stats'], key=lambda x: x.get('date', ''), reverse=True)[:7]
        
        for daily in recent_daily:
            date = daily.get('date', 'N/A')
            daily_analysis = int(daily.get('daily_analysis', 0))
            daily_phishing = int(daily.get('daily_phishing', 0))
            
            c.drawString(120, y_position, f"- {date}: {daily_analysis} análisis ({daily_phishing} phishing)")
            y_position -= 15
            
            if y_position < 100:
                c.showPage()
                y_position = 750
                c.setFont("Helvetica", 12)
    
    # Resumen ejecutivo
    y_position -= 20
    c.setFont("Helvetica-Bold", 12)
    c.drawString(100, y_position, "Resumen Ejecutivo:")
    y_position -= 20
    c.setFont("Helvetica", 10)
    
    if 'general_stats' in data and data['general_stats']:
        stats = data['general_stats']
        total_analysis = int(stats.get('total_analysis', 0))
        phishing_count = int(stats.get('phishing_count', 0))
        
        if total_analysis > 0:
            phishing_rate = (phishing_count / total_analysis) * 100
            if phishing_rate > 30:
                summary = "ALTO RIESGO: Se detectó una tasa elevada de URLs phishing."
            elif phishing_rate > 15:
                summary = "RIESGO MODERADO: Se recomienda monitoreo continuo."
            else:
                summary = "BAJO RIESGO: La mayoría de URLs analizadas son seguras."
        else:
            summary = "No hay datos suficientes para generar resumen."
    else:
        summary = "No hay datos disponibles para generar el reporte."
    
    # Texto con wrap para el resumen
    summary_lines = []
    words = summary.split()
    line = ""
    for word in words:
        test_line = line + word + " "
        if len(test_line) > 60:  # Aproximadamente 60 caracteres por línea
            summary_lines.append(line)
            line = word + " "
        else:
            line = test_line
    if line:
        summary_lines.append(line)
    
    for line in summary_lines:
        if y_position < 100:
            c.showPage()
            y_position = 750
            c.setFont("Helvetica", 10)
        c.drawString(100, y_position, line)
        y_position -= 15
    
    c.save()
    buffer.seek(0)
    return buffer

def main():
    st.title("🛡️ Sistema de Detección de Phishing en URLs")
    st.markdown("---")
    
    init_session_state()
    
    # Sidebar
    st.sidebar.title("Opciones de Análisis")
    analysis_type = st.sidebar.radio(
        "Tipo de Análisis",
        ["URL Individual", "Archivo CSV", "Estadísticas", "Resultados"]
    )
    
    if analysis_type == "URL Individual":
        analyze_single_url()
    elif analysis_type == "Archivo CSV":
        analyze_csv_file()
    elif analysis_type == "Estadísticas":
        show_statistics()
    elif analysis_type == "Resultados":
        show_results()
    
    # Mostrar mantenedores
    st.sidebar.markdown("---")
    if st.sidebar.button("Mostrar Mantenedores"):
        show_maintainers()

def analyze_single_url():
    st.header("🔍 Análisis de URL Individual")
    
    col1, col2 = st.columns([2, 1])
    
    with col1:
        url = st.text_input("Ingresa la URL a analizar:", placeholder="https://ejemplo.com")
        user = st.text_input("Tu nombre (opcional):", placeholder="Analista")
        
        if st.button("Analizar URL", type="primary"):
            if url:
                with st.spinner("Analizando URL..."):
                    try:
                        response = requests.post(
                            f"{API_BASE_URL}/analyze-url",
                            json={'url': url, 'user': user or 'anonymous'}
                        )
                        
                        if response.status_code == 200:
                            result = response.json()
                            st.session_state.analysis_results = result
                            st.success("Análisis completado!")
                            
                            # Mostrar resultados
                            display_analysis_result(result)
                        else:
                            st.error("Error en el análisis")
                    except Exception as e:
                        st.error(f"Error: {str(e)}")
            else:
                st.warning("Por favor ingresa una URL")
    
    with col2:
        st.info("""
        **Características analizadas:**
        - Longitud de URL
        - Presencia de @
        - Uso de dirección IP
        - Número de subdominios  
        - Certificado SSL (HTTPS)
        - Dominio sospechoso
        - Palabras clave de phishing
        - Guiones en URL
        """)

def analyze_csv_file():
    st.header("📊 Análisis por Archivo CSV")
    
    uploaded_file = st.file_uploader("Sube un archivo CSV con URLs:", type=['csv'])
    user = st.text_input("Tu nombre (opcional):", placeholder="Analista")
    
    if uploaded_file is not None:
        # Mostrar preview
        df = pd.read_csv(uploaded_file)
        st.write("Vista previa del archivo:")
        st.dataframe(df.head())
        
        if st.button("Analizar URLs", type="primary"):
            with st.spinner("Procesando archivo..."):
                try:
                    files = {'file': (uploaded_file.name, uploaded_file.getvalue(), 'text/csv')}
                    data = {'user': user or 'anonymous'}
                    
                    response = requests.post(
                        f"{API_BASE_URL}/analyze-csv",
                        files=files,
                        data=data
                    )
                    
                    if response.status_code == 200:
                        result = response.json()
                        st.session_state.batch_id = result['batch_id']
                        st.success(f"Procesando {result['total_urls']} URLs. Batch ID: {result['batch_id']}")
                    else:
                        st.error("Error en el procesamiento del archivo")
                except Exception as e:
                    st.error(f"Error: {str(e)}")

def show_statistics():
    st.header("📈 Estadísticas Descriptivas")
    
    try:
        response = requests.get(f"{API_BASE_URL}/stats")
        if response.status_code == 200:
            stats = response.json()
            
            # Asegurarnos de que los valores sean numéricos
            total_analysis = int(stats['general_stats']['total_analysis'])
            phishing_count = int(stats['general_stats']['phishing_count'])
            avg_score = float(stats['general_stats']['avg_score'])
            
            # Métricas principales
            col1, col2, col3, col4 = st.columns(4)
            
            with col1:
                st.metric("Total Análisis", total_analysis)
            
            with col2:
                st.metric("URLs Phishing", phishing_count)
            
            with col3:
                # Calcular tasa de phishing con manejo de división por cero
                if total_analysis > 0:
                    phishing_rate = (phishing_count / total_analysis) * 100
                    phishing_rate_display = f"{phishing_rate:.1f}%"
                else:
                    phishing_rate_display = "0%"
                
                st.metric("Tasa Phishing", phishing_rate_display)
            
            with col4:
                st.metric("Puntaje Promedio", f"{avg_score:.2f}")
            
            # Gráficos
            col1, col2 = st.columns(2)
            
            with col1:
                # Distribución de riesgo
                risk_df = pd.DataFrame(stats['risk_distribution'])
                if not risk_df.empty and 'count' in risk_df.columns and 'risk_level' in risk_df.columns:
                    # Convertir count a numérico
                    risk_df['count'] = pd.to_numeric(risk_df['count'], errors='coerce').fillna(0)
                    
                    fig_risk = px.pie(
                        risk_df, 
                        values='count', 
                        names='risk_level',
                        title="Distribución por Nivel de Riesgo",
                        color_discrete_sequence=px.colors.sequential.RdBu
                    )
                    st.plotly_chart(fig_risk, use_container_width=True)
                else:
                    st.info("No hay datos de distribución de riesgo disponibles")
            
            with col2:
                # Análisis diarios
                daily_df = pd.DataFrame(stats['daily_stats'])
                if not daily_df.empty and 'date' in daily_df.columns and 'daily_analysis' in daily_df.columns:
                    # Convertir a numérico y fecha
                    daily_df['daily_analysis'] = pd.to_numeric(daily_df['daily_analysis'], errors='coerce').fillna(0)
                    daily_df['date'] = pd.to_datetime(daily_df['date'], errors='coerce')
                    
                    # Ordenar por fecha
                    daily_df = daily_df.sort_values('date')
                    
                    fig_daily = px.line(
                        daily_df,
                        x='date',
                        y='daily_analysis',
                        title="Análisis por Día",
                        labels={'date': 'Fecha', 'daily_analysis': 'Número de Análisis'},
                        color_discrete_sequence=['#00CC96']
                    )
                    fig_daily.update_traces(mode='lines+markers')
                    st.plotly_chart(fig_daily, use_container_width=True)
                else:
                    st.info("No hay datos de análisis diarios disponibles")
            
            # Generar reporte PDF
            if st.button("Generar Reporte PDF"):
                pdf_buffer = generate_pdf_report(stats)
                
                st.download_button(
                    label="Descargar Reporte PDF",
                    data=pdf_buffer,
                    file_name=f"phishing_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
                    mime="application/pdf"
                )
                
        else:
            st.error("Error al cargar estadísticas")
    except Exception as e:
        st.error(f"Error: {str(e)}")
        st.info("💡 **Solución:** Asegúrate de que hay datos en la base de datos y que el servidor Flask está funcionando correctamente.")

def show_results():
    st.header("📋 Resultados de Análisis")
    
    tab1, tab2 = st.tabs(["Últimos Análisis", "Resultados por Lote"])
    
    with tab1:
        try:
            response = requests.get(f"{API_BASE_URL}/analysis-results")
            if response.status_code == 200:
                results = response.json()
                
                if results:
                    df = pd.DataFrame(results)
                    st.dataframe(df[['url', 'phishing_score', 'is_phishing', 'risk_level', 'analysis_date']])
                    
                    # Gráfico de distribución de scores
                    fig = px.histogram(
                        df, 
                        x='phishing_score',
                        title="Distribución de Puntajes de Phishing",
                        labels={'phishing_score': 'Puntaje', 'count': 'Frecuencia'}
                    )
                    st.plotly_chart(fig, use_container_width=True)
                else:
                    st.info("No hay resultados de análisis disponibles")
            else:
                st.error("Error al cargar resultados")
        except Exception as e:
            st.error(f"Error: {str(e)}")
    
    with tab2:
        batch_id = st.text_input("Ingresa Batch ID:")
        if st.button("Buscar Resultados") and batch_id:
            try:
                response = requests.get(
                    f"{API_BASE_URL}/analysis-results?batch_id={batch_id}"
                )
                if response.status_code == 200:
                    results = response.json()
                    st.json(results)
                else:
                    st.error("Batch ID no encontrado")
            except Exception as e:
                st.error(f"Error: {str(e)}")

def show_maintainers():
    st.sidebar.subheader("📋 Mantenedores de Tablas")
    maintainers_info = """
    **url_analysis**: Admin Sistema (admin@company.com)
    **batch_analysis**: Team Seguridad (security@company.com)
    **analysis_stats**: Sistema Automático
    **maintainers**: DBA Principal (dba@company.com)
    """
    st.sidebar.info(maintainers_info)

def display_analysis_result(result):
    st.subheader("Resultado del Análisis")
    
    col1, col2 = st.columns(2)
    
    with col1:
        # Tarjeta de resultado
        if result['is_phishing']:
            st.error(f"🚨 PHISHING DETECTADO - Puntaje: {result['phishing_score']:.2f}")
        else:
            st.success(f"✅ URL SEGURA - Puntaje: {result['phishing_score']:.2f}")
        
        st.write(f"**Nivel de riesgo:** {result['risk_level']}")
        st.write(f"**URL analizada:** {result.get('url', 'N/A')}")
    
    with col2:
        # Características principales - CORREGIDO
        if 'features' in result and result['features']:
            features = result['features']
            st.write("**Características analizadas:**")
            
            # Mapeo de nombres amigables para las características
            feature_names = {
                'url_length': '📏 Longitud de URL',
                'has_at_symbol': '🔸 Presencia de @', 
                'has_dash': '🔸 Guiones en URL',
                'has_ip': '🔸 Usa dirección IP',
                'subdomains_count': '🔸 Número de subdominios',
                'has_https': '🔸 Certificado SSL (HTTPS)',
                'suspicious_tld': '🔸 Dominio sospechoso',
                'suspicious_keywords': '🔸 Palabras clave de phishing'
            }
            
            for feature_key, value in features.items():
                display_name = feature_names.get(feature_key, feature_key)
                if feature_key == 'url_length':
                    st.write(f"- {display_name}: {value} caracteres")
                elif feature_key == 'subdomains_count':
                    st.write(f"- {display_name}: {value}")
                elif isinstance(value, bool):
                    st.write(f"- {display_name}: {'✅ Sí' if value else '❌ No'}")
                else:
                    st.write(f"- {display_name}: {value}")
        else:
            st.write("**Características analizadas:**")
            st.info("No hay características disponibles para mostrar")

if __name__ == "__main__":
    main()