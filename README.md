# 🛡️ SIEM Lite - Python Security Log Analyzer

Herramienta de análisis de registros de seguridad y detección de intrusiones basada en Python. Procesa eventos de autenticación SSH, identifica patrones de fuerza bruta mediante expresiones regulares y clasifica las alertas según la norma **ISO/IEC 27001:2022**.

## 🚀 Características
* **Extracción vía RegEx:** Análisis de direcciones IP, puertos y usuarios objetivo.
* **Detección de Fuerza Bruta:** Correlación de eventos basada en umbrales configurables.
* **Alineación GRC:** Mapeo con el control **ISO 27001 A.8.16 (Monitoreo de actividades)**.
* **Exportación JSON:** Generación de reportes de incidentes estructurados.

## 💻 Ejecución
```bash
python log_analyzer.py