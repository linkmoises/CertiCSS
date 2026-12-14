# LMS: avance secuencial por contenido

Objetivo: en un evento LMS con varios contenidos, no permitir abrir un contenido
posterior sin haber completado los anteriores. La regla se activa por evento.
Rama: trabajar sobre `main` local; el usuario envía a producción. Runner: `./venv/bin/python` (unittest; MongoDB en Docker para tests).

## Specs

- S1. Cada evento tiene un flag `lms_secuencial` (bool, ausente = apagado) que se configura desde el tablero LMS del evento (`/tablero/eventos/<codigo>/lms`). Al activarlo se aplica a ese evento, tenga 1 o varios contenidos.
- S2. Con el flag activo, un participante solo puede abrir el primer contenido navegable no completado (`orden` menor pendiente) o cualquiera que ya haya completado. Pedir por URL un contenido posterior se redirige al primer pendiente con el aviso "Completa los contenidos anteriores para continuar."
- S3. Completado por tipo de contenido:
  - `video`: mínimo 50% del tiempo reproducido, acumulado entre sesiones y registrado por el servidor. Abrir el video no lo completa.
  - `texto`, `documento`, `caso_chatgpt` y tipos desconocidos: se completan al abrir el contenido.
  - `examen`: se completa al enviar un intento (cualquier calificación). Si el contenido no tiene `qbank_config`, se completa al abrir.
  - `tarea`: se completa al enviar la entrega. Si `requiere_entrega` es falso, se completa al abrir.
- S4. Exentos del bloqueo: administrador, rol `denadoi`, autor del evento y coorganizador con cuenta (misma condición que `puede_calificar_evento`). `previsualizar_contenido` no cambia.
- S5. El progreso se guarda en la colección `progreso` por (`codigo_evento`, `cedula_participante`, `contenido_id`), con índice único. Guarda `orden`, `tipo`, `segundos_vistos`, `duracion`, `porcentaje`, `completado`, `fecha_inicio`, `fecha_actualizacion` y `fecha_completado`.
- S6. UI: el árbol lateral marca lo completado y bloquea (sin enlace) lo que no está desbloqueado; el botón "Siguiente" queda deshabilitado mientras el contenido actual no esté completo; en videos se muestra el porcentaje y el botón se habilita al llegar al 50% sin recargar.
- S7. Con el flag apagado el comportamiento es idéntico al actual y no se escribe nada en `progreso`.
- S8. El acceso sigue exigiendo `cedula` + `token` válidos (`token_required`); el bloqueo se aplica en el servidor, no solo en el HTML.

## Tasks

- T1. Colección `progreso` + helpers (ID de YouTube, completado por tipo, alta de progreso, estado secuencial). — inline.
- T2. Guard en `ver_contenido`, redirección en `ver_plataforma` y endpoint POST de progreso de video. — inline.
- T3. Árbol lateral, navegación anterior/siguiente y reproductor con progreso. — inline.
- T4. Toggle `lms_secuencial` en el tablero LMS + índice único. — inline.
- T5. Tests con MongoDB real. — inline.

## Log

- L1 (2026-11-23): "ahora en el LMS, al menos en eventos que tienen varios contenidos o modulos quiero una forma para evitar el avance a los contenidos siguientes sin haber visto los previos. eso es posible? la mayor parte de las actividades tiene videos de youtube embebidos. Esta máquina no tiene nada de eso porque solo es para desarrollo así que una vez hecho envío directo a producción"
- L2 (2026-11-23): "solo tengo eventos con 1 video (aprox 15) y 1 con varios (4 videos). Aprobada regla de video, texto, documento, examen (intento enviado), tarea. video visto = mínimo 50%. Los exentos ok son esos roles. Desarrolla, testea y yo envio a producción"
- L3 (2026-11-23): Implementado T1-T5. Archivos: `app/__init__.py` (colección `progreso`), `app/plataforma.py` (helpers, guard, endpoint `/progreso`, toggle), `app.py` (índice único `progreso_unico`), `templates/_lms_arbol.html`, `templates/plataforma.html`, `templates/listar_contenido.html`, `templates/examen.html` (bloque de avisos). Tests: `tests/test_lms_secuencial.py` 20/20 (bloqueo, módulos, video 40/50/50 acumulado, texto/documento, examen, tarea, exentos, aislamiento entre eventos, token, toggle, árbol). Regresión: `test_horas_certificado` 20/20, `test_certificado_fecha_aprobacion` 5/5, `test_certificado_fecha_expositor` 5/5, `test_tarea_manual` OK, `test_certificate_early_download` 6/6. Fallos preexistentes y ajenos: `test_participantes_pdf` 76/77 y los `test_survey_*` por `app.survey_checker` inexistente. Pendiente de prueba manual en producción: la integración del reproductor de YouTube (esta máquina no tiene eventos con videos reales); el umbral y el bloqueo del servidor están cubiertos por tests.
