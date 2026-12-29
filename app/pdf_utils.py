###
###
### Utilidades de generación de certificados PDF.
### Función extraída de app.py para evitar circular imports.
###
###
import os
from datetime import datetime
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter, landscape
from reportlab.lib.units import inch
from reportlab.lib.colors import HexColor
from reportlab.pdfgen import canvas
from pdfrw import PdfReader, PdfWriter, PageMerge
import qrcode

from app import (collection_eventos, collection_posters, collection_participantes,
                  collection_exam_results, collection_tarea_entregas, collection_eva)
from app.helpers import detectar_tipo_documento, etiqueta_rol
from app.dias_evento import (obtener_dias_programados, dias_efectivos_asistencia,
                             dias_asistidos_programados, asistencia_completa,
                             formatear_rango_programado)


# Roles que se registran para un día concreto del evento y guardan esa fecha en
# `fecha_evento`. Su certificado debe mostrar el día en que participaron, no el
# rango ni la fecha de fin del evento. Los organizadores quedan fuera: guardan
# en `indice_registro` el día en que se les registró, no el de la actividad.
ROLES_CON_FECHA_PARTICIPACION = frozenset({'ponente', 'tallerista', 'instructor'})


def _a_datetime(valor):
    if isinstance(valor, datetime):
        return valor
    if isinstance(valor, str):
        for formato in ('%Y-%m-%d %H:%M:%S', '%Y-%m-%dT%H:%M:%S', '%Y-%m-%d'):
            try:
                return datetime.strptime(valor[:19], formato)
            except ValueError:
                continue
    return None


def _fecha_participacion(participante):
    """Día de participación guardado al registrar a un expositor.

    Prioriza `fecha_evento`, que es lo que guarda el formulario de registro
    (ponente, tallerista, instructor y registro extemporáneo), y cae a
    `indice_registro` (formato YYYYMMDD) de los registros antiguos. Devuelve
    None si el registro no trae una fecha utilizable.
    """
    fecha = _a_datetime(participante.get('fecha_evento'))
    if fecha:
        return fecha

    indice = str(participante.get('indice_registro', '') or '').strip()
    if len(indice) == 8 and indice.isdigit():
        try:
            return datetime.strptime(indice, '%Y%m%d')
        except ValueError:
            return None
    return None


def obtener_fecha_aprobacion(evento, cedula, codigo_evento):
    """Fecha en que el participante aprobó todas las evaluaciones del evento.

    Devuelve la fecha de la última evaluación aprobada (sumativos con >= 80%
    y tareas calificadas con >= 80%), es decir, el momento en que se cumplió
    el requisito. Si el evento no tiene evaluaciones, o el participante está
    exento, devuelve None y se usa la fecha_fin del evento.

    Aplica a eventos con LMS y también a los del catálogo abierto
    (`registro_abierto`), donde la acreditación es por examen aunque el flag
    `lms_activo` no esté marcado.
    """
    if not evento:
        return None
    if not evento.get('lms_activo') and not evento.get('registro_abierto'):
        return None

    # Import local para evitar dependencia circular con el blueprint plataforma.
    from app.plataforma import parse_qbank_config, mejor_resultado_examen, _id_str

    fechas = []

    examenes = list(collection_eva.find({
        'codigo_evento': codigo_evento,
        'tipo': 'examen'
    }))
    examenes_sumativos = []
    for ex in examenes:
        qbank_config = ex.get('qbank_config', '')
        if qbank_config:
            _, _, _, formativo, _, _ = parse_qbank_config(qbank_config)
            if not formativo:
                examenes_sumativos.append(ex)

    if examenes_sumativos:
        ids_sumativos = [_id_str(ex) for ex in examenes_sumativos]
        ordenes_sumativos = [ex.get('orden') for ex in examenes_sumativos]
        resultados = list(collection_exam_results.find({
            'codigo_evento': codigo_evento,
            'cedula_participante': cedula,
            '$or': [
                {'examen_id': {'$in': ids_sumativos}},
                {'examen_id': None, 'orden_examen': {'$in': ordenes_sumativos}},
                {'examen_id': {'$exists': False}, 'orden_examen': {'$in': ordenes_sumativos}},
            ],
        }))
        for ex in examenes_sumativos:
            mejor = mejor_resultado_examen(resultados, ex)
            if mejor and mejor.get('calificacion', 0) >= 80:
                fecha = _a_datetime(mejor.get('fecha_envio'))
                if fecha:
                    fechas.append(fecha)

    tareas = list(collection_eva.find({
        'codigo_evento': codigo_evento,
        'tipo': 'tarea'
    }))
    if tareas:
        ids_tareas = [_id_str(t) for t in tareas]
        ordenes_tareas = [t.get('orden') for t in tareas]
        entregas = list(collection_tarea_entregas.find({
            'codigo_evento': codigo_evento,
            'cedula_participante': cedula,
            '$or': [
                {'tarea_id': {'$in': ids_tareas}},
                {'tarea_id': None, 'orden_tarea': {'$in': ordenes_tareas}},
                {'tarea_id': {'$exists': False}, 'orden_tarea': {'$in': ordenes_tareas}},
            ],
        }))
        for t in tareas:
            tid = _id_str(t)
            ent = next(
                (e for e in entregas
                 if e.get('tarea_id') and str(e.get('tarea_id')) == tid),
                None,
            )
            if not ent:
                ent = next(
                    (e for e in entregas
                     if not e.get('tarea_id') and e.get('orden_tarea') == t.get('orden')),
                    None,
                )
            if ent and ent.get('calificacion') is not None and ent.get('calificacion') >= 80:
                fecha = _a_datetime(ent.get('fecha_calificacion'))
                if fecha:
                    fechas.append(fecha)

    return max(fechas) if fechas else None


###
### Cálculo de horas para certificados y constancias.
###
### En los eventos con LMS (virtuales) el participante se inscribe una sola vez y
### la acreditación depende de aprobar las evaluaciones, no de la asistencia
### diaria: el certificado debe reflejar la carga horaria TOTAL de la actividad.
### En los eventos presenciales con control de asistencia se mantiene el
### prorrateo por días, con un piso de 1 hora (nunca "0 horas").
###
MODALIDADES_VIRTUALES = ('Virtual asincrónica', 'Virtual sincrónica')


def es_evento_lms(evento):
    """True si el evento tiene LMS activo.

    Fallback para eventos legacy creados antes de existir el campo
    `lms_activo`: las modalidades virtuales son las que ya usaban la
    plataforma LMS.
    """
    if not evento:
        return False
    if 'lms_activo' in evento:
        return bool(evento.get('lms_activo'))
    return evento.get('modalidad') in MODALIDADES_VIRTUALES


def es_evento_lms_asincronico(evento):
    """True si la actividad lleva LMS y es asincrónica.

    Esas actividades no ofrecen constancia: solo el certificado (en la
    lista de certificados y en el mensaje post-examen dentro del LMS).
    El fallback legacy sin `lms_activo` lo resuelve `es_evento_lms`.
    """
    if not evento:
        return False
    return evento.get('modalidad') == 'Virtual asincrónica' \
        and es_evento_lms(evento)


def _a_int(valor, defecto=0):
    try:
        return int(float(valor))
    except (TypeError, ValueError):
        return defecto


def calcular_horas_certificado(evento, carga_horaria, dias_asistidos, dias_programados,
                               dias_programados_asistidos=None):
    """Horas que se imprimen en el certificado/constancia.

    `dias_asistidos` y `dias_programados` cuentan días de actividad
    programados (ver app/dias_evento.py), no días calendario: un evento de
    tres semanas sin actividad el fin de semana se prorratea sobre sus
    ~15 días programados, no sobre 21.

    `dias_programados_asistidos` son los días programados efectivamente
    asistidos (sin el fallback a días reales no programados de
    `dias_efectivos_asistencia`): la carga total solo corresponde a quien
    asistió a todos los programados. Sin ese dato se asume igual a
    `dias_asistidos` (comportamiento legado).

    Devuelve (horas, prorrateado):
    - `horas`: entero con las horas a imprimir; nunca supera la carga total.
    - `prorrateado`: True si el valor proviene del prorrateo por asistencia.
    """
    total = _a_int(carga_horaria)
    if dias_programados_asistidos is None:
        dias_programados_asistidos = dias_asistidos

    # Eventos con LMS: carga horaria total de la actividad.
    if es_evento_lms(evento):
        return total, False

    # Sin asistencia registrada o sin días programados: carga total legada.
    # Con un solo día programado solo hay carga total legada si asistió a él;
    # si los registros son de días no programados, el prorrateo de abajo
    # aplica con el tope bajo el total.
    if dias_programados <= 0 or not dias_asistidos:
        return total, False
    if dias_programados == 1 and dias_programados_asistidos >= 1:
        return total, False

    # Asistió a todos los días programados: carga total, sin excederla.
    # Los días efectivos pueden superar a los programados por el fallback a
    # días reales no programados; eso no es asistencia completa.
    if dias_programados_asistidos >= dias_programados:
        return total, True

    horas_por_dia = total / dias_programados
    if dias_asistidos == 1:
        horas = round(horas_por_dia)
    else:
        horas = round(horas_por_dia * dias_asistidos)

    # Sin asistencia completa el prorrateo nunca iguala la carga total: los
    # textos muestran asistencia parcial y no deben anunciar el total.
    if horas >= total and total > 1:
        horas = total - 1

    # Nunca "0 horas": si el prorrateo redondea a 0 se reporta 1 hora.
    if horas <= 0 and total > 0:
        horas = 1

    return horas, True


def generar_pdf_participante(participante, afiche_path, lugar=None):
    codigo_evento = participante['codigo_evento']
    evento = collection_eventos.find_one({"codigo": codigo_evento})

    # Si el evento es hijo de un padre, usar los datos del padre
    evento_padre = collection_eventos.find_one({
        "evento_padre": True,
        "eventos_hijos": {"$in": [codigo_evento]}
    })
    if evento_padre:
        evento = evento_padre
        codigo_evento = evento['codigo']

    titulo_evento = evento.get('nombre', 'Título no disponible')
    unidad_evento = evento.get('unidad_ejecutora', 'Unidad ejecutora no disponible')
    carga_horaria_evento = evento.get('carga_horaria', '08')
    fecha_fin_evento = evento.get('fecha_fin')
    fecha_inicio_evento = evento.get('fecha_inicio')

    # Convert to date objects for comparison if they're strings
    if isinstance(fecha_inicio_evento, str):
        fecha_inicio_evento = datetime.strptime(fecha_inicio_evento, '%Y-%m-%d %H:%M:%S')
    if isinstance(fecha_fin_evento, str):
        fecha_fin_evento = datetime.strptime(fecha_fin_evento, '%Y-%m-%d %H:%M:%S')

    # Format dates based on same/different months and days
    if fecha_inicio_evento.date() == fecha_fin_evento.date():
        # Single day event: "05 de agosto de 2025"
        fecha_fin_formateada = fecha_fin_evento.strftime('%d de %B de %Y')
    elif fecha_inicio_evento.month == fecha_fin_evento.month:
        # Same month: "05 al 06 de agosto de 2025"
        fecha_inicio_formateada = fecha_inicio_evento.strftime('%d')
        fecha_fin_formateada = f"{fecha_inicio_formateada} al {fecha_fin_evento.strftime('%d')} de {fecha_fin_evento.strftime('%B de %Y')}"
    else:
        # Different months: "31 de agosto al 02 de septiembre de 2025"
        fecha_inicio_formateada = fecha_inicio_evento.strftime('%d de %B')
        fecha_fin_formateada = f"{fecha_inicio_formateada} al {fecha_fin_evento.strftime('%d de %B de %Y')}"

    # Día en que participó el expositor. `fecha_evento` es la fecha elegida al
    # añadir la participación, así que los eventos de varios días no deben
    # imprimir el rango ni la fecha de fin del evento.
    fecha_participacion = _fecha_participacion(participante)
    fecha_participacion_formateada = (
        fecha_participacion.strftime('%d de %B de %Y') if fecha_participacion else None
    )

    # Lógica especial para eventos padre
    if evento.get('evento_padre'):
        eventos_hijos = list(collection_eventos.find({
            "codigo": {"$in": evento.get('eventos_hijos', [])}
        }).sort("fecha_inicio", 1))

        if eventos_hijos:
            horas_totales = sum(int(h.get('carga_horaria', 0)) for h in eventos_hijos)
            horas_asistidas = 0
            for hijo in eventos_hijos:
                registro = collection_participantes.find_one({
                    "cedula": participante['cedula'],
                    "codigo_evento": hijo['codigo'],
                    "rol": "participante"
                })
                if registro:
                    horas_asistidas += int(hijo.get('carga_horaria', 0))

            fecha_inicio_real = eventos_hijos[0]['fecha_inicio']
            fecha_fin_real = eventos_hijos[-1]['fecha_fin']

            if isinstance(fecha_inicio_real, str):
                fecha_inicio_real = datetime.strptime(fecha_inicio_real, '%Y-%m-%d %H:%M:%S')
            if isinstance(fecha_fin_real, str):
                fecha_fin_real = datetime.strptime(fecha_fin_real, '%Y-%m-%d %H:%M:%S')

            if fecha_inicio_real.date() == fecha_fin_real.date():
                fecha_rango = fecha_fin_real.strftime('%d de %B de %Y')
            elif fecha_inicio_real.month == fecha_fin_real.month:
                fecha_rango = f"{fecha_inicio_real.strftime('%d')} al {fecha_fin_real.strftime('%d')} de {fecha_fin_real.strftime('%B de %Y')}"
            else:
                fecha_rango = f"{fecha_inicio_real.strftime('%d de %B')} al {fecha_fin_real.strftime('%d de %B de %Y')}"

            carga_horaria_evento = str(horas_totales) if es_evento_lms(evento) \
                else str(horas_asistidas or horas_totales)
            fecha_fin_formateada = fecha_rango
            fecha_inicio_evento = fecha_inicio_real
            fecha_fin_evento = fecha_fin_real

    # Definir la ruta donde se guardará el PDF
    pdf_directory = 'static/certificados/'

    if not os.path.exists(pdf_directory):
        os.makedirs(pdf_directory)

    # Nombre del archivo PDF temporal a crear
    temp_pdf_filename = f"temp_{participante['nanoid']}.pdf"
    temp_pdf_path = os.path.join(pdf_directory, temp_pdf_filename)

    c = canvas.Canvas(temp_pdf_path, pagesize=landscape(letter))

    c.setFont("Helvetica", 14)
    #c.setFillColor("black")
    c.setFillColor(HexColor('#002060'))

    page_width = landscape(letter)[0]

    # Escribir los datos del participante centrados en la página
    def draw_centered_text(y_position, text, font="Helvetica", size=12, max_width=None):
        c.setFont(font, size)  # Cambiar fuente y tamaño
        
        # Si no se especifica ancho máximo o el texto cabe en una línea
        if not max_width or c.stringWidth(text, font, size) <= max_width:
            text_width = c.stringWidth(text, font, size)
            x_position = (page_width - text_width) / 2  # Calcular posición X para centrar
            c.drawString(x_position, y_position, text)
            return y_position  # Retornar la posición Y final
        
        # Si el texto es muy largo, dividirlo en múltiples líneas
        words = text.split()
        lines = []
        current_line = ""
        
        for word in words:
            test_line = current_line + (" " if current_line else "") + word
            if c.stringWidth(test_line, font, size) <= max_width:
                current_line = test_line
            else:
                if current_line:
                    lines.append(current_line)
                current_line = word
        
        if current_line:
            lines.append(current_line)
        
        # Dibujar cada línea centrada
        line_height = size * 1.2  # Espaciado entre líneas
        current_y = y_position
        
        for line in lines:
            text_width = c.stringWidth(line, font, size)
            x_position = (page_width - text_width) / 2
            c.drawString(x_position, current_y, line)
            current_y -= line_height
        
        return current_y  # Retornar la posición Y final después de todas las líneas

    draw_centered_text(6 * inch, f"{unidad_evento}", font='Helvetica-Bold', size=15)
    draw_centered_text(5.7 * inch, f"confiere el presente certificado a:")
    draw_centered_text(5.2 * inch, f"{participante['nombres']} {participante['apellidos']}", font="Helvetica-Bold", size=18)
    etiqueta_documento = "Cédula" if detectar_tipo_documento(participante['cedula']) == 'cedula' else "Pasaporte"
    draw_centered_text(4.8 * inch, f"{etiqueta_documento}: {participante['cedula']}", font="Helvetica-Oblique", size=14)
    
    # Los roles internos del concurso se muestran con su etiqueta legible
    rol_mostrar = etiqueta_rol(participante['rol']).lower()

    if participante['rol'] == 'presentador_poster':
        if lugar == 1:
            texto_concurso = "Por obtener el primer lugar en el concurso de trabajos de investigación realizado en:"
        elif lugar == 2:
            texto_concurso = "Por obtener el segundo lugar en el concurso de trabajos de investigación realizado en:"
        elif lugar == 3:
            texto_concurso = "Por obtener el tercer lugar en el concurso de trabajos de investigación realizado en:"
        else:
            texto_concurso = "Por su participación en el concurso de trabajos de investigación realizado en:"
        draw_centered_text(4.4 * inch, texto_concurso)
    elif evento.get('registro_abierto') is True:
        draw_centered_text(4.4 * inch, f"Por aprobar la actividad académica titulada:")
    else:
        if participante['rol'] in ('tallerista', 'instructor'):
            draw_centered_text(4.4 * inch, f"Por su participación en calidad de {rol_mostrar} en:")
        else:
            draw_centered_text(4.4 * inch, f"Por su asistencia en calidad de {rol_mostrar} en:")
    
    # Usar ancho máximo de 7 pulgadas para el título del evento
    final_y_titulo = draw_centered_text(4 * inch, f"{titulo_evento}", font="Helvetica-Bold", size=14, max_width=9.5 * inch)

    # Ajustar la posición inicial basada en el título del evento con espaciado mínimo consistente
    min_base_y = 4 * inch - 0.5 * inch  # Espaciado mínimo para títulos cortos
    base_y = min(final_y_titulo - 0.2 * inch, min_base_y)
    
    if participante['rol'] == 'ponente':
        ponencia_y = draw_centered_text(base_y, f"Con la ponencia:")
        # Usar ancho máximo de 7 pulgadas para el título de la ponencia
        final_y = draw_centered_text(ponencia_y - 0.3 * inch, f"{participante.get('titulo_ponencia', 'N/A')}", 
                                   font="Helvetica-Bold", size=16, max_width=9.5 * inch)
        # Asegurar un espaciado mínimo consistente
        min_next_y = ponencia_y - 0.9 * inch  # Espaciado mínimo para títulos cortos
        next_y = min(final_y - 0.3 * inch, min_next_y)
    elif participante['rol'] == 'presentador_poster':
        # Buscar el título del póster en la colección de pósters
        poster_data = collection_posters.find_one({
            "codigo_evento": codigo_evento,
            "cedula": participante['cedula']
        })
        titulo_poster = poster_data.get('titulo_poster', 'N/A') if poster_data else 'N/A'
        
        poster_y = draw_centered_text(base_y, f"Con el trabajo de investigación:")
        # Usar ancho máximo de 9.5 pulgadas para el título del póster
        final_y = draw_centered_text(poster_y - 0.3 * inch, f"{titulo_poster}", 
                                   font="Helvetica-Bold", size=16, max_width=9.5 * inch)
        # Asegurar un espaciado mínimo consistente
        min_next_y = poster_y - 0.9 * inch  # Espaciado mínimo para títulos cortos
        next_y = min(final_y - 0.3 * inch, min_next_y)
    elif participante['rol'] == 'participante':
        # --- Cálculo de horas para participantes (total en eventos con LMS,
        #     prorrateo por días de asistencia en el resto) ---
        todos_registros = list(collection_participantes.find({
            "cedula": participante['cedula'],
            "codigo_evento": codigo_evento,
            "rol": "participante"
        }))

        registros_validos = []
        for registro in todos_registros:
            if registro.get('indice_registro'):
                try:
                    fecha_registro = datetime.strptime(registro['indice_registro'], '%Y%m%d').date()
                    if fecha_inicio_evento.date() <= fecha_registro <= fecha_fin_evento.date():
                        registros_validos.append(registro)
                except (ValueError, TypeError):
                    continue

        # Días de actividad programados del evento: el rango calendario
        # (con fines de semana o feriados sin actividad) no es el denominador.
        programados = obtener_dias_programados(evento, fecha_inicio_evento, fecha_fin_evento)
        fechas_asistidas = sorted({
            datetime.strptime(registro['indice_registro'], '%Y%m%d').date()
            for registro in registros_validos
        })
        # Efectivos: programados asistidos; si hay registros pero ninguno
        # programado, los días reales asistidos (nunca "sin registros").
        asistidos_programados = dias_efectivos_asistencia(fechas_asistidas, programados)
        duracion_programada = len(programados)
        rango_programado = formatear_rango_programado(programados)
        tipo_actividad = "Actividad académica virtual" if evento.get('registro_abierto') is True else "Actividad académica"

        # Horas del certificado: en eventos con LMS se refleja la carga horaria
        # total de la actividad; en el resto se prorratea por días de asistencia
        # sobre los días programados.
        horas_certificado, prorrateado = calcular_horas_certificado(
            evento, carga_horaria_evento, len(asistidos_programados), duracion_programada,
            dias_programados_asistidos=len(
                dias_asistidos_programados(fechas_asistidas, programados))
        )
        carga_horaria_impresa = str(horas_certificado)
        texto_horas = "hora" if horas_certificado == 1 else "horas"

        # En el catálogo abierto no hay asistencia que acreditar: el
        # certificado muestra una sola fecha (la aprobación del examen).
        mostrar_asistencia = evento.get('registro_abierto') is not True

        if not prorrateado:
            actividad_y = draw_centered_text(base_y, f"{tipo_actividad} con una duración de {carga_horaria_impresa} {texto_horas}")
            fecha_y = actividad_y
            if mostrar_asistencia:
                fecha_y = draw_centered_text(actividad_y - 0.3 * inch, f"Asistencia: {rango_programado or fecha_fin_formateada}")
            next_y = fecha_y - 0.3 * inch
        elif len(asistidos_programados) == 1:
            fecha_asistencia = datetime.combine(asistidos_programados[0], datetime.min.time())
            horas_asistencia = horas_certificado
            horas_texto = "hora" if horas_asistencia == 1 else "horas"

            fecha_asistencia_formateada = fecha_asistencia.strftime('%d de %B de %Y')
            actividad_y = draw_centered_text(base_y, f"{tipo_actividad} con una duración de {horas_asistencia} {horas_texto}")
            fecha_y = actividad_y
            if mostrar_asistencia:
                fecha_y = draw_centered_text(actividad_y - 0.3 * inch, f"Asistencia: {fecha_asistencia_formateada}")
            next_y = fecha_y - 0.3 * inch
        else:
            # Solo los días programados asistidos: un fin de semana sin
            # actividad ya no aparece como ausencia en la enumeración.
            fechas_asistencia = [
                datetime.combine(d, datetime.min.time()) for d in asistidos_programados
            ]

            horas_asistencia = horas_certificado
            horas_texto = "hora" if horas_asistencia == 1 else "horas"

            if asistencia_completa(programados, fechas_asistidas):
                actividad_y = draw_centered_text(base_y, f"{tipo_actividad} con una duración de {carga_horaria_impresa} {texto_horas}")
                fecha_y = actividad_y
                if mostrar_asistencia:
                    fecha_y = draw_centered_text(actividad_y - 0.3 * inch, f"Asistencia: {rango_programado or fecha_fin_formateada}")
            else:
                actividad_y = draw_centered_text(base_y, f"{tipo_actividad} con una duración de {horas_asistencia} {horas_texto}")

                fecha_y = actividad_y
                if mostrar_asistencia:
                    if fechas_asistencia:
                        primer_mes = fechas_asistencia[0].month
                        mismo_mes = all(f.month == primer_mes for f in fechas_asistencia)
                        if mismo_mes:
                            dias_str = ', '.join(f.strftime('%d') for f in fechas_asistencia[:-1])
                            fecha_texto = f"Asistencia: {dias_str} y {fechas_asistencia[-1].strftime('%d')} de {fechas_asistencia[0].strftime('%B de %Y')}"
                        else:
                            fechas_str = ', '.join(f.strftime('%d de %B') for f in fechas_asistencia[:-1])
                            fecha_texto = f"Asistencia: {fechas_str} y {fechas_asistencia[-1].strftime('%d de %B de %Y')}"
                    else:
                        fecha_texto = f"Asistencia: {fecha_fin_formateada}"

                    fecha_y = draw_centered_text(actividad_y - 0.3 * inch, fecha_texto, max_width=9.5 * inch)

            next_y = fecha_y - 0.3 * inch
    else:
        texto_horas = "hora" if str(carga_horaria_evento) == "1" else "horas"
        tipo_actividad = "Actividad académica virtual" if evento.get('registro_abierto') is True else "Actividad académica"
        actividad_y = draw_centered_text(base_y, f"{tipo_actividad} con una duración de {carga_horaria_evento} {texto_horas}")

        if evento.get('registro_abierto') is True:
            fecha_y = actividad_y
        else:
            fecha_mostrada = fecha_fin_formateada
            if (participante.get('rol') in ROLES_CON_FECHA_PARTICIPACION
                    and fecha_participacion_formateada):
                fecha_mostrada = fecha_participacion_formateada
            fecha_y = draw_centered_text(actividad_y - 0.3 * inch, fecha_mostrada)

        next_y = fecha_y - 0.3 * inch

    # Fecha de la línea 'Dado en...': si el participante aprobó todas las
    # evaluaciones se usa la fecha de aprobación; si no, la fecha_fin del evento.
    # Las evaluaciones cuelgan del evento propio del participante (no del padre).
    codigo_evento_evaluaciones = participante['codigo_evento']
    if evento.get('codigo') != codigo_evento_evaluaciones:
        evento_evaluaciones = collection_eventos.find_one(
            {"codigo": codigo_evento_evaluaciones}
        ) or evento
    else:
        evento_evaluaciones = evento
    fecha_aprobacion = obtener_fecha_aprobacion(
        evento_evaluaciones, participante['cedula'], codigo_evento_evaluaciones
    )
    # Los expositores se acreditan por su participación, no por evaluación: si
    # el registro guarda el día en que participaron, ese es el que se imprime.
    fecha_documento = fecha_aprobacion
    if not fecha_documento and participante.get('rol') in ROLES_CON_FECHA_PARTICIPACION:
        fecha_documento = fecha_participacion
    fecha_fin_simple = (fecha_documento or fecha_fin_evento).strftime('%d de %B de %Y')
    # Usar next_y si está definido (para ponentes) o la posición fija para participantes
    final_position = next_y if 'next_y' in locals() else 2.7 * inch
    # Determinar la provincia basada en la región
    region = evento.get('region', '')
    if region == 'bocasdeltoro':
        provincia = 'Provincia de Bocas del Toro'
    elif region == 'cocle':
        provincia = 'Provincia de Coclé'
    elif region == 'colon':
        provincia = 'Provincia de Colón'
    elif region == 'chiriqui':
        provincia = 'Provincia de Chiriquí'
    elif region == 'herrera':
        provincia = 'Provincia de Herrera'
    elif region == 'lossantos':
        provincia = 'Provincia de Los Santos'
    elif region == 'veraguas':
        provincia = 'Provincia de Veraguas'
    else:
        provincia = 'Provincia de Panamá'

    if evento.get('registro_abierto') is True:
        draw_centered_text(final_position, f"Dado en la República de Panamá, el {fecha_fin_simple}")
    else:
        draw_centered_text(final_position, f"Dado en la República de Panamá, {provincia}, el {fecha_fin_simple}")

    # Código de certificado en la esquina superior derecha
    c.setFillColor("white")
    c.setFont("Courier", 12)
    nanoid_text = f"ID validación: {participante['nanoid']}"
    text_width = c.stringWidth(nanoid_text, "Courier", 12)
    x_position = page_width - text_width - 0.3 * inch
    c.drawString(x_position, landscape(letter)[1] - 0.3 * inch, nanoid_text)

    # Generar el código QR
    qr_data = participante['nanoid']
    qr_img_path = "static/certificados/qrcode.png"  # Ruta donde se guardará el QR
    qr_img = qrcode.make(qr_data)
    qr_img.save(qr_img_path)

    # Insertar el código QR en el PDF justo debajo del nanoid
    c.drawImage(qr_img_path, x_position - -1.45 * inch, landscape(letter)[1] - 1.5 * inch, width=1 * inch, height=1 * inch)  # Ajusta tamaño y posición según sea necesario

    # Finalizar el nuevo PDF
    c.save()

    os.remove(qr_img_path)

    # Nombre del archivo PDF combinado a crear
    if lugar is not None:
        output_pdf_filename = f"{participante['nanoid']}_podio.pdf"
    else:
        output_pdf_filename = f"{participante['nanoid']}.pdf"
    output_pdf_path = os.path.join(pdf_directory, output_pdf_filename)

    # Leer el PDF de fondo
    background_pdf = PdfReader(afiche_path)
    new_pdf = PdfReader(temp_pdf_path)

    writer = PdfWriter()

    # Combinar las páginas
    for page in range(len(background_pdf.pages)):
        background_page = background_pdf.pages[page]
        new_page = new_pdf.pages[0] if page < len(new_pdf.pages) else None

        if new_page:
            # Combinar la página de fondo con la nueva página
            PageMerge(background_page).add(new_page).render()

        writer.addPage(background_page)

    # Guardar el PDF combinado en la ruta deseada
    writer.write(output_pdf_path)

    # Eliminar el archivo PDF temporal
    os.remove(temp_pdf_path)

    return output_pdf_path  # Retornar la ruta del archivo guardado


def _formatear_hora_constancia(fecha_hora):
    """Hora como '7:00am'/'3:00pm' para la constancia; None si no hay fecha."""
    fecha_hora_dt = _a_datetime(fecha_hora)
    if fecha_hora_dt is None:
        return None
    # Manual: %p puede salir vacío según el locale del servidor.
    hora12 = fecha_hora_dt.hour % 12 or 12
    sufijo = 'am' if fecha_hora_dt.hour < 12 else 'pm'
    return f"{hora12}:{fecha_hora_dt.minute:02d}{sufijo}"


def construir_parrafos_constancia_graduacion(participante, evento, fecha_texto):
    """Párrafos (texto, centrado) de la constancia de un evento Graduación.

    El código de verificación ({nanoid}) no va aquí: lo aporta el párrafo de
    validación digital que el generador agrega igual que en las demás
    constancias. El cargo no forma parte del texto; la cédula se incluye
    solo si el participante la trae; la sede es el campo `lugar` ya
    existente del evento.
    """
    # Un solo párrafo en prosa: el bloque centrado por líneas corría el
    # texto fuera del espacio de escritura de la plantilla base.
    nombre = escape(
        f"{participante.get('nombres', '')} {participante.get('apellidos', '')}".strip())
    cedula = (participante.get('cedula') or '').strip()
    cedula_texto = f", cédula <b>{escape(cedula)}</b>" if cedula else ''

    titulo = escape(evento.get('nombre', ''))
    lugar = (evento.get('lugar') or '').strip()
    lugar_texto = f" en {escape(lugar)}" if lugar else ''
    hora_inicio = _formatear_hora_constancia(evento.get('fecha_inicio'))
    hora_fin = _formatear_hora_constancia(evento.get('fecha_fin'))
    horario_texto = (f", en horario de {hora_inicio} a {hora_fin}"
                     if hora_inicio and hora_fin else '')
    # Fecha y horario en negrita, como nombre/apellidos y título.
    fecha_horario = f"{escape(fecha_texto)}{horario_texto}"
    # Sin el cierre académico ("Se expide la presente como constancia de su
    # participación en las actividades de formación..."): no aplica a graduaciones.
    texto = (
        f"Se otorga la presente a: <b>{nombre}</b>{cedula_texto} "
        f"por su asistencia a la actividad: <b>{titulo}</b>, "
        f"realizada{lugar_texto} el <b>{fecha_horario}</b>."
    )
    return [(texto, False)]
