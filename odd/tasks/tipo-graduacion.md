# Tipo de evento Graduación — constancia con texto propio

Objetivo: nuevo tipo de evento `Graduación` (solo denadoi/administrador) cuya constancia de asistencia usa el texto dictado, manteniendo tamaño de hoja, espacio de escritura y PDF base adjuntable como las demás constancias.
Rama: `feat/tipo-graduacion` (base `87af6d6`). Estrategia: slice único (~250 líneas estimadas, bajo el umbral de 400). Runner: `python tests/test_graduacion_constancia.py` y suites adyacentes en `tests/`.

## Specs

- S1: «se pretende utilizar para generar constancias de asistencia a un grupo de personas que la necesiten» — variación solo en el texto de la constancia.
- S2: «La opción graduación debe estar reservada para denadoi y administradores solamente.»
- S3: Texto dictado literal:
  «CONSTANCIA DE ASISTENCIA / Se otorga la presente a: / DRA. ZULEMA ANDERSON / COORDINADORA PROVINCIAL DE DOCENCIA E INVESTIGACIÓN-COLÓN / Por su asistencia a la actividad académica: / ACTO DE GRADUACIÓN DE MÉDICOS ESPECIALISTAS Y SUBESPECIALISTAS / Realizada en Domo de la Universidad de Panamá el 25 de noviembre, en horario de 7:00am a 3:00pm. / Se expide la presente como constancia de su participación en las actividades de formación y actualización académica promovidas por el Departamento Nacional de Docencia e Investigación.»
- S4: «obvio hay que hacer algunas adaptaciones para que incluya el código de verificación nanoid» — se reutiliza el párrafo de validación existente con `{nanoid}`.
- S5: «CONSTANCIA DE ASISTENCIA puede ir en una sola línea» — título en una línea (como el formato actual).
- S6: «No tenemos una opción de {tratamiento} Dr. Sr. Mgtr. etc eso no existe actualmente» — nombre solo `{nombres} {apellidos}`, sin tratamiento.
- S7: «el tamaño de la hoja es el mismo, el espacio para escribir es el mismo. Se debe poder adjuntar el pdf de la constancia base para que se genere como las demas constancias» — misma página carta, mismo frame/ancho de escritura y misma plantilla `evento.constancia` adjuntable (campo `constancia_evento` ya existente en los 4 formularios).
- S8: Gate server-side (no solo ocultar en plantilla): POST crear/editar (simple y padre), copiar e importación CSV de eventos rechazan asignar/cambiar a `Graduación` si el rol no es `administrador`/`denadoi`; un usuario no privilegiado sí puede conservar el tipo en un evento de graduación que edita (opción visible deshabilitada) pero no cambiarlo en ninguna dirección.
- S9: «esto no lleva certificados. por tanto no debe habler bloqueos para su obtención ni es necesaria encuesta como el resto de los eventos» — corregido enseguida por el usuario: «digo, o sea, la constancia al final de la hora del evento como los demas. olvide eso» ⇒ Graduación sin certificado ni encuesta, pero su constancia conserva el bloqueo por horario de los eventos regulares.

## Tasks

- T1 (S2, S8) inline — Helpers de gate en `app/events/services.py` + aplicación en handlers de `app/events/routes.py` (crear, editar, crear-padre, editar-padre, copiar) e `app/importar.py`. Risk: item 2.
- T2 (S2) inline — Opción `Graduación` condicionada por rol en `crear_evento.html`, `crear_evento_padre.html`, `editar_evento.html`, `editar_evento_padre.html`; filtro público en `buscar_eventos.html`.
- T3 (S1, S3-S7) inline — Rama de texto en `generar_constancia_asistencia` (`app.py`) con builder puro en `app/pdf_utils.py`; misma hoja/frame y misma plantilla base adjunta (`determine_template_path` sin cambios).
- T4 (S2, S3) inline — Tests `tests/test_graduacion_constancia.py` (RED→GREEN), suites adyacentes, verificador independiente (Risk item 2), commit de unidad.

## Log

- L1 (2026-12-17, usuario): «este proyecto gestiona eventos académicos de cualquier tipo pero recien me pidieron incluir las graduaciones. Si bien no son eventos académicos como tal, se pretende utilizar para generar constancias de asistencia a un grupo de personas que la necesiten, no esta pretendido para que se registre todo asistente aunque teoricamente podría usarse de esa forma. realmente la variación es solamente en el texto de la constancia de asistencia. Explora lo actual y dime como podría ser este cambio. La opción graduación debe estar reservada para denadoi y administradores solamente. No escribas código, solo quiero saber que tan complejo es el cambio por ahora.»
- L2 (2026-12-17): exploración read-only — `tipo` es string libre en Mongo sin validación server-side ni migración necesaria; constancia hardcodeada en `app.py:8664`; el antipatrón UI-only existe (`crear_evento.html:187` vs `routes.py:493-497`). Veredicto: chico-mediano.
- L3 (2026-12-17): usuario dicta el texto exacto (S3) y pide incluir nanoid (S4); luego corrige título en una línea y sin tratamiento (S5, S6). Propuesta aprobada salvo esos dos ajustes.
- L4 (2026-12-17): usuario autoriza implementar con S7. Verificado: `evento.lugar` ya existe (sede) y `constancia_evento` ya se adjunta en los 4 formularios; la descarga usa `determine_template_path` (personalizada prioritaria) y la vista previa exige `evento.constancia`. Sin mecanismo nuevo de adjunto.
- L5 (2026-12-17): implementado T1-T4. RED inicial por imports inexistentes; GREEN `tests/test_graduacion_constancia.py` 6/6 (queda fuera del commit: `tests/*` está en `.gitignore` por convención del repo). Adyacentes: `test_dias_programados` 23/23 OK; `test_horas_certificado` detectó import erróneo de `ParagraphStyle` en `app.py`, corregido a `reportlab.lib.styles` y reverificado. Commit de la unidad en esta rama (ver `git log`).
- L6 (2026-12-18): verificación independiente PASS S1-S8 sin bloqueos. El usuario aclara S9 (sin certificado ni encuesta) y corrige el alcance del horario: la constancia se obtiene al finalizar la hora del evento como los demás. Corrección: helpers/rutas bloquean el certificado de graduación (descarga y preview 404) y la plantilla de lista oculta el bloque certificado/encuesta — sin tocar el bloqueo horario de la constancia.
- L7 (2026-12-18): el usuario pide el texto inicial en prosa corrida porque el bloque centrado por líneas se corría fuera del límite de escritura de la plantilla base: «Se otorga la presente a xxxxx cédula xxxxxx por su asistencia a la actividad: xxxxxxxxx, realizada en xxxxx» — un solo párrafo; el cargo queda integrado en la prosa si el participante lo trae.
- L8 (2026-12-18): el usuario indica «el cargo no es necesario» — el builder ya no incluye el cargo del participante en el texto (aunque el dato venga en el registro).
- L9 (2026-12-18): el usuario pide eliminar de graduación el cierre «Se expide la presente como constancia de su participación en las actividades de formación y actualización académica promovidas por el Departamento Nacional de Docencia e Investigación»; no es necesario en las graduaciones. La constancia de graduación termina en la frase de sede/fecha/horario (el párrafo de validación con nanoid y el del reglamento se mantienen como en todas las constancias).
- L10 (2026-12-18): el usuario pide quitar «académica» («porque no son estrictamente eso»): el texto dice «por su asistencia a la actividad:» y la palabra ya no aparece en la constancia de graduación.
- L11 (2026-12-18): el usuario pide en negritas nombre, apellido, título de la actividad y fecha y horario — nombre/apellidos y título ya lo estaban; se agrega la fecha con el horario.
