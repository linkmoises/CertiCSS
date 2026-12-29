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
- T2 (S2, S4, S5): ruta `/tablero/metricas/metrica-dinamica` (+export CSV), plantilla `templates/metrica_dinamica.html`, enlace en sidebar e índices de agregación — inline — `py_compile` + parse Jinja OK — commit: `ed4362a`
- T3 (S5, S6): verificación focalizada + suite relacionada y cierre con línea de riesgo — inline — 32 passed (`test_metricas_dinamicas.py` + `test_agenda_tablero.py`); assess nativo `review_due: false` (`under_budget`) — commit: `0b84c05`
- T4 (S6): fix timeout en producción — prefiltro por códigos de eventos antes del `$lookup`, índice en `eventos.codigo` y `maxTimeMS=30000` en las agregaciones — inline — RED (3 tests) → GREEN 27 passed — commit: este

## Log

- L1 (2026-12-29): "En producción tenemos muchos datos (casi 60000 participantes es +2300 eventos) necesito una forma dinámica de poder tener estadísticas. Por ejemplo, selecciono un año, de ese año puedo filtrar por rol profesional, por unidad ejecutora o lo que se pueda usar. Se deberia poder generar una distribución por provincia, otra por tiempo, por unidad, no se. Evalua como funciona el modelo de datos y hazme una propuesta. El tablero estaría en /tablero/metricas/metrica-dinamica y reutilizaria los estilos que se vienen empleando en el tablero. Primero evalua cuales variables serían utiles, cuales representaciones gráficas. y luego vamos a implementar despues de decidir."
- L2 (2026-12-29): Evaluación presentada (modelo Mongo `eventos`/`participantes`, sin campo provincia — `region` es el proxy —, sexo/edad solo en encuestas, unidad por nombre con alias, gráficos matplotlib server-side). Usuario aprobó el alcance MVP recomendado y pidió implementar.
- L3 (2026-12-29): Decisiones de implementación: acceso `@login_required` igual que Nacional; exclusiones por defecto de Nacional (`tipo != "Sesión Docente"`, `estado_evento != "borrador"`) salvo tipo explícito; métricas de gráfico: inscripciones, personas únicas, eventos; representación matplotlib reutilizando el estilo `#0058A6` existente.
- L4 (2026-12-29): Verificación: RED→GREEN en `tests/test_metricas_dinamicas.py` (24 passed); suite relacionada `test_agenda_tablero.py` incluida (total 32 passed); `py_compile` de `app.py`/módulo y parse Jinja de plantilla y sidebar OK. Sin runtime con Mongo en este entorno (puerto 27017 cerrado): la ruta no se ejercitó contra DB local. RDD activo: `gentle-ai review assess` sobre `ed4362a` vs `7fe42c9` → `risk: medium`, `review_due: false` (`under_budget`), sin review abierta. Entrega: commits locales en `feat/metricas-dinamica` (`7fe42c9`, `ed4362a`); push/PR quedan a decisión del usuario.
- L5 (2026-12-29): Producción reportó WORKER TIMEOUT (~70 s) en `GET /tablero/metricas/metrica-dinamica`: la agregación de participantes esperaba a Mongo en el `$lookup` a `eventos` por `codigo`. Causas: el pipeline hacía el `$lookup` sobre todos los participantes históricos antes del `$match`, y ningún índice sobre `eventos.codigo` se creaba en código. Fix: se obtienen primero los códigos de eventos que cumplen el filtro y las agregaciones arrancan con `$match codigo_evento $in`, se asegura el índice `metricas_dinamicas_codigo_idx` en `eventos.codigo` y se fija `maxTimeMS=30000` para fallar controlado (try/except ya existente) en vez de matar el worker. Integrado a `main` vía merge `9ff4012` y pusheado a `origin/main` con autorización explícita del usuario.
