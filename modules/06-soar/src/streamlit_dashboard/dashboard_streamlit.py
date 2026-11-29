import streamlit as st
import requests
import plotly.express as px
from datetime import datetime
from streamlit_autorefresh import st_autorefresh

API_URL = "http://localhost:8006/metrics"

# True = données de démonstration
# False = appel réel au SOAR
MODO_DEMO = False

# Rafraîchissement automatique toutes les 5 secondes
st_autorefresh(interval=5000, key="refresh")

st.set_page_config(
    page_title="Panel de Métricas SOAR",
    page_icon="🛡️",
    layout="wide"
)

# Thème cyber sombre
st.markdown("""
<style>
[data-testid="stAppViewContainer"]{
    background-color:#0f172a;
}

h1, h2, h3, p, div, span, label {
    color:white !important;
}

[data-testid="stMetricValue"]{
    color:#22c55e !important;
}

[data-testid="stMetricLabel"]{
    color:#94a3b8 !important;
}
</style>
""", unsafe_allow_html=True)

st.title("🛡️ Panel de Métricas SOAR")
st.caption("HU17 - Visualización de MTTD y MTTR")

if MODO_DEMO:
    st.warning("⚠️ Modo demostración activado")
else:
    st.success("✅ Modo real conectado al endpoint /metrics")

try:

    if MODO_DEMO:

        data = {
            "mttd_seconds": 14.28,
            "mttr_seconds": 121.43,
            "total_incidents": 10,
            "closed_incidents": 7
        }

    else:

        response = requests.get(API_URL, timeout=5)
        response.raise_for_status()

        data = response.json()

    mttd = data["mttd_seconds"]
    mttr = data["mttr_seconds"]
    total = data["total_incidents"]
    closed = data["closed_incidents"]

    abiertos = max(total - closed, 0)

    porcentaje_cierre = 0
    if total > 0:
        porcentaje_cierre = closed / total

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.metric(
            "MTTD",
            "Sin datos" if mttd is None else f"{mttd:.2f} s"
        )

    with col2:
        st.metric(
            "MTTR",
            "Sin datos" if mttr is None else f"{mttr:.2f} s"
        )

    with col3:
        st.metric(
            "Incidentes totales",
            total
        )

    with col4:
        st.metric(
            "Incidentes cerrados",
            closed
        )

    st.divider()

    izquierda, derecha = st.columns([2, 1])

    with izquierda:

        st.subheader("Estado de resolución")

        st.progress(porcentaje_cierre)

        st.write(
            f"✅ {closed} incidentes cerrados de un total de {total}"
        )

        st.metric(
            "Porcentaje de resolución",
            f"{porcentaje_cierre * 100:.1f}%"
        )

        if total == 0:
            st.info(
                "Todavía no existen incidentes registrados en el sistema SOAR."
            )

    with derecha:

        st.subheader("Distribución")

        fig = px.pie(
            values=[closed, abiertos],
            names=["Cerrados", "Abiertos"],
            color=["Cerrados", "Abiertos"],
            color_discrete_map={
                "Cerrados": "#22c55e",
                "Abiertos": "#ef4444"
            },
            hole=0.5
        )

        fig.update_layout(
            paper_bgcolor="#0f172a",
            plot_bgcolor="#0f172a",
            font_color="white",
            margin=dict(l=20, r=20, t=20, b=20)
        )

        st.plotly_chart(
            fig,
            use_container_width=True
        )

    st.divider()

    st.subheader("Estado de la API")

    if MODO_DEMO:
        st.info(
            "Modo demostración: utilizando datos simulados."
        )
    else:
        st.success(
            "✅ Conexión correcta con el endpoint GET /metrics"
        )

    st.caption(
        f"Última actualización: "
        f"{datetime.now().strftime('%d/%m/%Y %H:%M:%S')}"
    )

    with st.expander("Respuesta JSON"):
        st.json(data)

except Exception as e:

    st.error(
        f"No se pudieron recuperar las métricas del SOAR: {e}"
    )