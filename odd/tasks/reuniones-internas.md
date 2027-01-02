# Reuniones internas en la agenda del tablero

Objetivo: mostrar reuniones administrativas de DENADOI en el calendario interno sin que aparezcan públicamente. Rama: `feat/reuniones-internas-agenda`. Entrega: commits por unidad de trabajo en la rama; push/PR a decisión del usuario. Tests: `pytest tests/test_agenda_tablero.py`.

## Specs

- S1: "hay algunas reuniones administrativas que no son actividades docentes (reuniones de comisiones entre otras cosas) que no necesitan aparecer publicamente, pero verlas en calendario ayuda a mantener organizado el equipo de trabajo."
- S2: "hay algunas que repiten y son recurrentes"
- S3: "si estoy deacuerdo con un tipo liviano con un formulario simple en colección separada"
- S4: La colección separada nunca alimenta rutas públicas (ni home, catálogo, métricas ni certificados); solo se lee en `/tablero/agenda` y sus formularios, cerrados al rol `denadoi` server-side (403 a otros roles, igual que la agenda actual).
- S5: Alcance MVP (supuesto de implementación, corregible por el usuario): recurrencia semanal, quincenal o mensual con fecha de fin obligatoria; cancelar una ocurrencia puntual sin borrar la serie; editar/eliminar actúa sobre la serie completa.

## Tasks

- T1 (S1, S2, S4): Backend — colección `reuniones_internas`, servicio de expansión de ocurrencias en `app/agenda.py` y rutas CRUD con gate DENADOI — inline — completada
- T2 (S1, S4): Vista — marca propia, leyenda, lista mensual y conteo en `tablero_agenda.html`, `agenda.js` y `custom.css` — inline — completada
- T3 (S3, S5): Formulario simple de alta/edición con eliminar serie y cancelar ocurrencia — inline — completada
- T4 (S1-S5): Tests RED→GREEN, suite focalizada y línea de riesgo al cierre — inline — completada

## Log

- L1 (2027-01-02): "en el tablero tenemos un calendario interno para DENADOI. Hay algunas reuniones administrativas que no son actividades docentes (reuniones de comisiones entre otras cosas) que no necesitan aparecer publicamente, pero verlas en calendario ayuda a mantener organizado el equipo de trabajo. Que propones para esto?"
- L2 (2027-01-02): "hay algunas que repiten y son recurrentes, pero si estoy deacuerdo con un tipo liviano con un formulario simple en colección separada" — se acepta la propuesta: tipo liviano en colección separada, con recurrencia en el MVP.
- L3 (2027-01-02): Evidencia previa verificada: `app/agenda.py` solo cruza convocatorias y actividades docentes de la unidad, con 403 server-side para no-DENADOI; los eventos docentes se consultan en decenas de rutas públicas, por lo que reusar la colección de eventos filtraría lo interno. Ruta elegida: inline siguiendo este logbook (sin trigger de escritor delegado).
- L4 (2027-01-02): Implementación inline completa. RED observado antes del código (firma `reuniones_docs` ausente y fixture sin la colección nueva). GREEN: `pytest tests/test_agenda_tablero.py -q` → 15 passed; `py_compile` de `app/agenda.py` y `app.py` OK; parse Jinja de `tablero_agenda.html` y `tablero_agenda_reunion_form.html` OK. Suite completa `pytest tests -q`: interrumpida en la colección con 11 errores `ServerSelectionTimeout` de Mongo en tests que exigen base real (sin Mongo en este entorno; ningún test llegó a ejecutarse), limitación ambiental preexistente ajena a esta feature. Sin runtime con Mongo en este entorno: las rutas se ejercitaron con colecciones falsas inyectadas, como en los tests previos de la agenda. Riesgo: item 3 — la ruta nueva comparte el blueprint de la agenda existente, pero la colección separada no toca contratos públicos ni consultas de eventos; el gate 403 DENADOI se replica server-side en cada ruta nueva y se prueba.
