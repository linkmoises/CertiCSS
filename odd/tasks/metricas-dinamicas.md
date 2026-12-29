# Métrica Dinámica — tablero de estadísticas construibles

Objetivo: tablero dinámico en `/tablero/metricas/metrica-dinamica` con filtros por año/rango, región, unidad ejecutora, tipo, modalidad, perfil profesional y rol; constructor métrica × agrupación × representación; 4 KPI, serie mensual, rankings, tabla y CSV agregado.
Rama: `feat/metricas-dinamica` · Estrategia de entrega: ask-on-risk (forecast ~900 líneas autorales; sin PR hasta decisión del usuario) · Test runner: `pytest tests/test_metricas_dinamicas.py`

## Specs

- S1: "necesito una forma dinámica de poder tener estadísticas" — filtros combinables sobre eventos y participantes.
- S2: "selecciono un año, de ese año puedo filtrar por rol profesional, por unidad ejecutora o lo que se pueda usar" — año/rango más perfil profesional, unidad ejecutora (con alias), región, tipo, modalidad y rol como filtros.
- S3: "Se deberia poder generar una distribución por provincia, otra por tiempo, por unidad" — agrupaciones por región/provincia, mes y unidad ejecutora, además de perfil, tipo, modalidad y rol.
- S4: "El tablero estaría en /tablero/metricas/metrica-dinamica y reutilizaria los estilos que se vienen empleando en el tablero" — misma ruta y mismo layout/tarjetas/gráficos matplotlib del tablero.
- S5: Alcance aprobado por el usuario (MVP recomendado): "Filtros por año/rango, región, unidad, tipo, modalidad, perfil y rol; constructor métrica × agrupación × gráfico; 4 KPI, serie mensual, rankings y tabla CSV. Sin encuestas ni LMS."
- S6: Rendimiento con ~60000 participantes y +2300 eventos: agregación server-side `$group` en Mongo, sin cargar todos los participantes en Python como hace Nacional hoy.

## Tasks

- T1 (S1-S3, S6): módulo `app/metricas_dinamicas.py` — normalización de filtros, pipelines de agregación, series, gráfico y CSV — inline — RED (`ModuleNotFoundError`) → GREEN 24 passed — commit: `7fe42c9`
- T2 (S2, S4, S5): ruta `/tablero/metricas/metrica-dinamica` (+export CSV), plantilla `templates/metrica_dinamica.html`, enlace en sidebar e índices de agregación — inline — `py_compile` + parse Jinja OK — commit: este
- T3 (S5, S6): verificación focalizada + suite relacionada y cierre con línea de riesgo — inline — commit: pendiente

## Log

- L1 (2026-12-29): "En producción tenemos muchos datos (casi 60000 participantes es +2300 eventos) necesito una forma dinámica de poder tener estadísticas. Por ejemplo, selecciono un año, de ese año puedo filtrar por rol profesional, por unidad ejecutora o lo que se pueda usar. Se deberia poder generar una distribución por provincia, otra por tiempo, por unidad, no se. Evalua como funciona el modelo de datos y hazme una propuesta. El tablero estaría en /tablero/metricas/metrica-dinamica y reutilizaria los estilos que se vienen empleando en el tablero. Primero evalua cuales variables serían utiles, cuales representaciones gráficas. y luego vamos a implementar despues de decidir."
- L2 (2026-12-29): Evaluación presentada (modelo Mongo `eventos`/`participantes`, sin campo provincia — `region` es el proxy —, sexo/edad solo en encuestas, unidad por nombre con alias, gráficos matplotlib server-side). Usuario aprobó el alcance MVP recomendado y pidió implementar.
- L3 (2026-12-29): Decisiones de implementación: acceso `@login_required` igual que Nacional; exclusiones por defecto de Nacional (`tipo != "Sesión Docente"`, `estado_evento != "borrador"`) salvo tipo explícito; métricas de gráfico: inscripciones, personas únicas, eventos; representación matplotlib reutilizando el estilo `#0058A6` existente.
