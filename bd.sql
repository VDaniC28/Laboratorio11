-- DROP DATABASE IF EXISTS phishing_detection;
-- Crear base de datos
CREATE DATABASE IF NOT EXISTS phishing_detection;
USE phishing_detection;

-- Tabla para URLs analizadas
CREATE TABLE IF NOT EXISTS url_analysis (
    id INT AUTO_INCREMENT PRIMARY KEY,
    url TEXT NOT NULL,
    domain VARCHAR(255),
    analysis_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    phishing_score FLOAT NOT NULL,
    is_phishing BOOLEAN NOT NULL,
    risk_level ENUM('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'),
    features JSON,
    created_by VARCHAR(100),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- Tabla para análisis por archivos CSV
CREATE TABLE IF NOT EXISTS batch_analysis (
    id INT AUTO_INCREMENT PRIMARY KEY,
    batch_id VARCHAR(100) NOT NULL,
    filename VARCHAR(255),
    total_urls INT,
    phishing_count INT,
    safe_count INT,
    analysis_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_by VARCHAR(100),
    status ENUM('PENDING', 'PROCESSING', 'COMPLETED', 'FAILED')
);

-- Tabla para estadísticas
CREATE TABLE IF NOT EXISTS analysis_stats (
    id INT AUTO_INCREMENT PRIMARY KEY,
    stat_date DATE NOT NULL,
    total_analysis INT DEFAULT 0,
    phishing_count INT DEFAULT 0,
    safe_count INT DEFAULT 0,
    avg_phishing_score FLOAT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Tabla de mantenedores
CREATE TABLE IF NOT EXISTS maintainers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    table_name VARCHAR(100) NOT NULL,
    maintainer_name VARCHAR(100) NOT NULL,
    maintainer_email VARCHAR(150),
    last_maintenance TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    maintenance_notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Insertar mantenedores
INSERT INTO maintainers (table_name, maintainer_name, maintainer_email, maintenance_notes) VALUES
('url_analysis', 'Admin Sistema', 'admin@company.com', 'Mantenimiento de análisis de URLs'),
('batch_analysis', 'Team Seguridad', 'security@company.com', 'Procesamiento por lotes'),
('analysis_stats', 'Sistema Automático', 'system@company.com', 'Generación automática de stats'),
('maintainers', 'DBA Principal', 'dba@company.com', 'Tabla de mantenedores');

-- Índices para mejor performance
CREATE INDEX idx_url_analysis_date ON url_analysis(analysis_date);
CREATE INDEX idx_url_phishing_score ON url_analysis(phishing_score);
CREATE INDEX idx_url_risk_level ON url_analysis(risk_level);
CREATE INDEX idx_batch_analysis_id ON batch_analysis(batch_id);