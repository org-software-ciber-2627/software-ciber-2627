# Dashboard local para visualización de métricas (HU17)

Este dashboard permite visualizar las métricas calculadas por HU16 y expuestas mediante la API de HU18 (`GET /metrics`).

## Instalación

Instalar las dependencias necesarias:

```bash
pip install -r requirements-dashboard.txt
```

## Ejecución

Asegurarse de que el servicio SOAR está en ejecución y accesible en:

```text
http://localhost:8006
```

Lanzar el dashboard:

```bash
streamlit run streamlit_dashboard.py
```

Por defecto, Streamlit abrirá la interfaz en:

```text
http://localhost:8501
```

## Métricas mostradas

El dashboard consume el endpoint:

```text
GET /metrics
```

y presenta:

- MTTD (Mean Time To Detect)
- MTTR (Mean Time To Respond)
- Número total de incidentes
- Número de incidentes cerrados

## Objetivo

Esta herramienta demuestra la visualización de las métricas generadas por el módulo SOAR y sirve como apoyo para la integración con el Dashboard del Grupo 7 definida en HU17.

# Modos

## Modo demostración

MODO_DEMO = True

Permite mostrar la interfaz con datos de ejemplo sin depender del servicio SOAR.

## Modo real

MODO_DEMO = False

Consume las métricas reales publicadas por el endpoint:

http://localhost:8006/metrics