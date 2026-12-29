"""Rutas de administración de convocatorias del sistema de publicación (S12).

Solo roles denadoi/administrador (decoradores.publicaciones_required).
Colección propia: fechas de apertura/cierre obligatorias (date), examen
opcional, documentos enlazados y estado derivado de las fechas. Las acciones
quedan registradas con log_event, como en admin.py y admin_posts.py.
"""

import re
from datetime import date, datetime

from bson import ObjectId
from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.publicaciones import publicaciones_bp
from app.publicaciones import services
from app.publicaciones.decoradores import publicaciones_required
from app.publicaciones.services import slugificar
from app.rich_text import sanitizar_html
from app.logs import log_event


ESTADOS_CONVOCATORIA = ('borrador', 'publicada')
_SLUG_RE = re.compile(r'^[a-z0-9]+(-[a-z0-9]+)*$')


def _obtener_convocatoria_o_404(id):
    try:
        oid = ObjectId(str(id))
    except Exception:
        abort(404)
    convocatoria = services.convocatorias.find_one({'_id': oid}) if services.convocatorias is not None else None
    if not convocatoria:
        abort(404)
    return convocatoria


def _normalizar_fecha(valor):
    """Normaliza date/datetime/str ISO a date (o None) reutilizando services."""
    normalizar = getattr(services, '_a_fecha', None)
    if normalizar is not None:
        return normalizar(valor)
    if isinstance(valor, datetime):
        return valor.date()
    if isinstance(valor, date):
        return valor
    if isinstance(valor, str) and valor.strip():
        try:
            return datetime.strptime(valor.strip()[:10], '%Y-%m-%d').date()
        except ValueError:
            return None
    return None


def _parsear_fecha(texto):
    """Parsea '%Y-%m-%d' a datetime a medianoche; None si no es válida.

    Debe ser datetime y no date: BSON/PyMongo no codifica `datetime.date`
    puro (InvalidDocument en producción); los consumidores lo normalizan
    a fecha con `_a_fecha` sin problema.
    """
    try:
        return datetime.strptime((texto or '').strip(), '%Y-%m-%d')
    except ValueError:
        return None


def _parsear_documentos(crudo):
    """Una línea por documento: URL [| Título [| Descripción breve]].

    Conserva http(s):// y rutas raíz (/... pero no //...). Sin título se
    usa la propia URL como nombre; la descripción es opcional. Cada
    documento se guarda como {'url', 'nombre', 'descripcion'} para
    mostrarlo como tarjeta en la vista pública.
    """
    documentos = []
    for linea in (crudo or '').splitlines():
        partes = [p.strip() for p in linea.split('|')]
        url = partes[0] if partes else ''
        if not url:
            continue
        if url.startswith(('http://', 'https://')) or (url.startswith('/') and not url.startswith('//')):
            titulo = partes[1] if len(partes) > 1 and partes[1] else url
            descripcion = partes[2] if len(partes) > 2 else ''
            documentos.append({'url': url, 'nombre': titulo, 'descripcion': descripcion})
    return documentos


def _render_formulario_convocatoria(editando, convocatoria):
    lineas = []
    for doc in (convocatoria or {}).get('documentos') or []:
        if isinstance(doc, dict):
            partes = [doc.get('url') or '']
            if doc.get('nombre') and doc.get('nombre') != doc.get('url'):
                partes.append(doc['nombre'])
            if doc.get('descripcion'):
                partes.append(doc['descripcion'])
            lineas.append(' | '.join(p for p in partes if p))
        else:
            lineas.append(str(doc))
    return render_template(
        'publicaciones_convocatoria_form.html',
        editando=editando,
        convocatoria=convocatoria,
        documentos_texto='\n'.join(lineas),
        active_section='publicaciones-convocatorias',
    )


def _procesar_guardado_convocatoria(convocatoria_existente):
    """Valida el formulario y crea/actualiza la convocatoria. Devuelve la respuesta."""
    editando = convocatoria_existente is not None
    titulo = (request.form.get('titulo') or '').strip()
    if not titulo:
        flash('El titulo es obligatorio.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)

    slug = slugificar((request.form.get('slug') or '').strip() or titulo)
    if not _SLUG_RE.match(slug):
        flash('El slug debe tener solo minúsculas, números y guiones simples (ej: mi-convocatoria).', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)

    propio_id = str(convocatoria_existente.get('_id')) if convocatoria_existente else ''
    existente = services.convocatorias.find_one({'slug': slug}) if services.convocatorias is not None else None
    if existente and str(existente.get('_id')) != propio_id:
        flash('Ya existe una convocatoria con ese slug.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)

    # Todas las fechas son opcionales: el comunicado no siempre las
    # incluye; se validan formato y orden solo cuando vienen llenas.
    apertura_cruda = (request.form.get('fecha_apertura') or '').strip()
    cierre_crudo = (request.form.get('fecha_cierre') or '').strip()
    examen_crudo = (request.form.get('fecha_examen') or '').strip()

    fecha_apertura = _parsear_fecha(apertura_cruda) if apertura_cruda else None
    if apertura_cruda and fecha_apertura is None:
        flash('La fecha de apertura no es válida; revisa el campo de fecha.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)
    fecha_cierre = _parsear_fecha(cierre_crudo) if cierre_crudo else None
    if cierre_crudo and fecha_cierre is None:
        flash('La fecha de cierre no es válida; revisa el campo de fecha.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)
    fecha_examen = _parsear_fecha(examen_crudo) if examen_crudo else None
    if examen_crudo and fecha_examen is None:
        flash('La fecha de examen no es válida; revisa el campo de fecha.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)

    # Todas las fechas son opcionales (el comunicado de la Comisión
    # Nacional de Docencia no siempre las incluye): se guardan las que
    # vengan y se muestran solo cuando tienen valor.
    if fecha_apertura and fecha_cierre and fecha_apertura > fecha_cierre:
        flash('La fecha de apertura debe ser anterior o igual a la fecha de cierre.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)

    estado = (request.form.get('estado') or 'borrador').strip()
    if estado not in ESTADOS_CONVOCATORIA:
        estado = 'borrador'

    resumen = (request.form.get('resumen') or '').strip()

    imagen_destacada = (request.form.get('imagen_destacada') or '').strip() or None
    if imagen_destacada and not services.es_imagen_destacada_valida(imagen_destacada):
        flash('La imagen destacada debe elegirse de la biblioteca o subirse con el botón del formulario.', 'danger')
        return _render_formulario_convocatoria(editando, convocatoria_existente)

    contenido_crudo = request.form.get('cuerpo_html') or request.form.get('cuerpo') or ''
    contenido = sanitizar_html(
        services.normalizar_parrafos(services.reparar_html_codificado(contenido_crudo)),
        nivel_minimo_encabezado=2, nivel_maximo_encabezado=3)

    documentos = _parsear_documentos(request.form.get('documentos') or '')

    ahora = datetime.utcnow()
    datos = {
        'titulo': titulo,
        'slug': slug,
        'resumen': resumen,
        'imagen_destacada': imagen_destacada,
        'contenido': contenido,
        'estado': estado,
        'fecha_apertura': fecha_apertura,
        'fecha_cierre': fecha_cierre,
        'fecha_examen': fecha_examen,
        'documentos': documentos,
        'actualizado_en': ahora,
    }

    if editando:
        slug_anterior = convocatoria_existente.get('slug')
        was_publicada = convocatoria_existente.get('estado') == 'publicada'
        services.convocatorias.update_one({'_id': convocatoria_existente.get('_id')}, {'$set': datos})
        if was_publicada and estado == 'publicada':
            services.registrar_redireccion(
                f'/docencia/convocatorias/{slug_anterior}',
                f'/docencia/convocatorias/{slug}')
        log_event(f'Convocatoria actualizada: {titulo} (/docencia/convocatorias/{slug}).')
        flash('Convocatoria actualizada correctamente.', 'success')
    else:
        datos['creado_en'] = ahora
        datos['autor_id'] = str(current_user.id) if getattr(current_user, 'id', None) is not None else ''
        services.convocatorias.insert_one(datos)
        log_event(f'Convocatoria creada: {titulo} (/docencia/convocatorias/{slug}).')
        flash('Convocatoria creada correctamente.', 'success')

    return redirect(url_for('publicaciones.listar_convocatorias'))


@publicaciones_bp.route('/tablero/publicaciones/convocatorias')
@publicaciones_required
def listar_convocatorias():
    todas = list(services.convocatorias.find({})) if services.convocatorias is not None else []

    for convocatoria in todas:
        convocatoria['estado_derivado'] = services.estado_convocatoria(convocatoria)

    def _clave_cierre(conv):
        cierre = (_normalizar_fecha(conv.get('fecha_cierre'))
                  or _normalizar_fecha(conv.get('fecha_examen')))
        return (cierre is None, cierre or date.max)

    todas.sort(key=_clave_cierre)

    pagina_items, total_entidades, total_paginas, pagina_actual = services.paginar_lista(
        todas, request.args.get('page', type=int) or 1)

    return render_template(
        'publicaciones_convocatorias.html',
        convocatorias=pagina_items,
        pagina=pagina_actual,
        total_paginas=total_paginas,
        total_entidades=total_entidades,
        active_section='publicaciones-convocatorias',
    )


@publicaciones_bp.route('/tablero/publicaciones/convocatorias/nueva', methods=['GET', 'POST'])
@publicaciones_required
def crear_convocatoria():
    if request.method == 'POST':
        return _procesar_guardado_convocatoria(None)
    return _render_formulario_convocatoria(False, None)


@publicaciones_bp.route('/tablero/publicaciones/convocatorias/<id>/editar', methods=['GET', 'POST'])
@publicaciones_required
def editar_convocatoria(id):
    convocatoria = _obtener_convocatoria_o_404(id)
    if request.method == 'POST':
        return _procesar_guardado_convocatoria(convocatoria)
    return _render_formulario_convocatoria(True, convocatoria)


@publicaciones_bp.route('/tablero/publicaciones/convocatorias/<id>/publicar', methods=['POST'])
@publicaciones_required
def publicar_convocatoria(id):
    convocatoria = _obtener_convocatoria_o_404(id)
    services.convocatorias.update_one(
        {'_id': convocatoria.get('_id')},
        {'$set': {'estado': 'publicada', 'actualizado_en': datetime.utcnow()}},
    )
    log_event(f'Convocatoria publicada: {convocatoria.get("titulo")} (/docencia/convocatorias/{convocatoria.get("slug")}).')
    flash('Convocatoria publicada correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_convocatorias'))


@publicaciones_bp.route('/tablero/publicaciones/convocatorias/<id>/despublicar', methods=['POST'])
@publicaciones_required
def despublicar_convocatoria(id):
    convocatoria = _obtener_convocatoria_o_404(id)
    services.convocatorias.update_one(
        {'_id': convocatoria.get('_id')},
        {'$set': {'estado': 'borrador', 'actualizado_en': datetime.utcnow()}},
    )
    log_event(f'Convocatoria despublicada (borrador): {convocatoria.get("titulo")} (/docencia/convocatorias/{convocatoria.get("slug")}).')
    flash('Convocatoria despublicada (quedó en borrador).', 'success')
    return redirect(url_for('publicaciones.listar_convocatorias'))


@publicaciones_bp.route('/tablero/publicaciones/convocatorias/<id>/eliminar', methods=['POST'])
@publicaciones_required
def eliminar_convocatoria(id):
    convocatoria = _obtener_convocatoria_o_404(id)
    services.convocatorias.delete_one({'_id': convocatoria.get('_id')})
    log_event(f'Convocatoria eliminada: {convocatoria.get("titulo")} (/docencia/convocatorias/{convocatoria.get("slug")}).')
    flash('Convocatoria eliminada correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_convocatorias'))
