# Correcciones públicas de nombre y apellidos

Objetivo: que las personas corrijan typos de su nombre/apellidos desde `/buscar_certificados` sin depender de mensajes al organizador o al administrador. Rama: `feat/correcciones-nombre`. Entrega: commits por unidad de trabajo en la rama; push/PR a decisión del usuario. Tests: `pytest tests/test_correcciones_nombre.py tests/test_certificados_vistas.py`.

## Specs

- S1: "Hay alguna posibilidad de crear una función pública que le permita a la gente hacer sus propias correcciones en nombres y apellidos?"
- S2: "ya existe una herramienta interna para eso, pero depende del organizador de la actividad o bien del administrador y hace que demore un poco la corrección"
- S3: "esto no tiene nada que ver con otp y eso. Es solo que las personas puedan hacer sus correcciones puntuales porque me llegan muchos mensajes por typos."
- S4: "me gusta la idea de la colección nueva con las solicitudes de corrección para aprobar. Esto debe corregir todos los registros en la base de datos de ese participante con su nombre y apellidos corregidos o aprobados."
- S5: "El botón para correcciones debe resaltar un poco visualmente sin ser escandaloso"

## Tasks

- T1 (S1, S3): Formulario público desde resultados + clasificación (typo menor automático / cambio mayor pendiente) — inline — completada
- T2 (S4): Aplicación propagada por cédula reutilizando la semántica del normalizador (`update_many`), con snapshot de afectados — inline — completada
- T3 (S4): Cola de aprobación para administrador con vista previa de registros afectados — inline — completada
- T4 (S5): Botón visible sin ser escandaloso en la página de resultados — inline — completada
- T5 (S1-S5): Tests RED→GREEN, suite focalizada y línea de riesgo al cierre — inline — completada

## Log

- L1 (2027-01-02): "En /buscar_certificados cuando hay resultados, se lista lo de esa persona. Hay alguna posibilidad de crear una función pública que le permita a la gente hacer sus propias correcciones en nombres y apellidos? ya existe una herramienta interna para eso, pero depende del organizador de la actividad o bien del administrador y hace que demore un poco la corrección. Se me ocurre que para permitir el cambio poner alguna regla heurística que haya 80% similitud al nombre actual o algo asi para evitar que inescrupulosos usen una cédula y le cambien nombres a las personas. Primero dime los detalles y mejoras de esta idea, todavía no implementes"
- L2 (2027-01-02): "Vale, esto no tiene nada que ver con otp y eso. Es solo que las personas puedan hacer sus correcciones puntuales porque me llegan muchos mensajes por typos. me gusta la idea de la colección nueva con las solicitudes de corrección para aprobar. Esto debe corregir todos los registros en la base de datos de ese participante con su nombre y apellidos corregidos o aprobados. Refina la idea."
- L3 (2027-01-02): "Me gusta. Procede. El botón para correcciones debe resaltar un poco visualmente sin ser escandaloso" — se aprueba el diseño refinado (híbrido typo automático / mayor a cola, propagación total por cédula al aprobar).
- L4 (2027-01-02): Evidencia verificada: el normalizador (solo administrador) ya propaga por cédula con `update_many` enseñando los registros encontrados (`app/normalizador.py:94-135`); `/buscar_certificados` POST solo pide cédula y genera token de 2 h (`app.py:3625-3638`, `app/auth/services.py:483-501`); la ruta interna `editar_participante` actualiza una sola fila y sin auditoría (`app.py:348-381`). Ruta elegida: inline siguiendo este logbook.
- L5 (2027-01-02): Implementación inline completa. RED observado antes del código (módulo inexistente y luego `url_for('buscar_certificados')` faltante en el test mínimo). GREEN: `pytest tests/test_correcciones_nombre.py tests/test_certificados_vistas.py -q` → 17 passed; `py_compile` de `app/correcciones.py` y `app.py` OK; parse Jinja de las 5 plantillas tocadas OK. Cobertura: clasificación typo menor (acentos/intercambio/Levenshtein≤2) vs mayor, propagación a todos los registros de la cédula (`update_many`), guardarraíl de grafía distinta que baja a pendiente, motivo obligatorio en cambios mayores, dedup de pendientes, aprobación/rechazo solo administrador, idempotencia al reaprobar y botón ámbar en resultados. Sin Mongo en este entorno: colecciones falsas inyectadas. Riesgo: item 3 — la colección nueva y las rutas no alteran consultas públicas existentes; el gate de rol se replica server-side y se prueba; la cédula no es editable desde el público.
