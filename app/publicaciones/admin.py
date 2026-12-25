"""Rutas de administración de páginas del sistema de publicación (tablero).

Solo roles denadoi/administrador (decoradores.publicaciones_required).
Las acciones quedan registradas con log_event, como el resto del tablero.
"""

from datetime import datetime

from bson import ObjectId
from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.publicaciones import publicaciones_bp
from app.publicaciones import services
from app.publicaciones.decoradores import publicaciones_required
from app.publicaciones.services import (
    construir_url_pagina,
    padre_clave,
    slugificar,
    validar_slug_pagina,
)
from app.rich_text import sanitizar_html
from app.logs import log_event


def _obtener_pagina_o_404(id):
    try:
        oid = ObjectId(str(id))
    except Exception:
        abort(404)
    pagina = services.paginas.find_one({'_id': oid}) if services.paginas is not None else None
    if not pagina:
        abort(404)
    return pagina


def _etiqueta_padre(pagina):
    padre_tipo = pagina.get('padre_tipo') or ''
    if padre_tipo == 'seccion':
        seccion = pagina.get('padre_seccion') or ''
        return f'Sección {seccion.capitalize()}' if seccion else 'Sección virtual'
    if padre_tipo == 'pagina' and pagina.get('padre_id'):
        padre = None
        try:
            padre = services.paginas.find_one({'_id': ObjectId(str(pagina.get('padre_id')))})
        except Exception:
            padre = None
        titulo = (padre or {}).get('titulo') if padre else ''
        return f'Página: {titulo}' if titulo else 'Página padre'
    return 'Raíz'


def _paginas_padre(excluir_id=None):
    if services.paginas is None:
        return []
    todas = list(services.paginas.find({}))
    if excluir_id:
        todas = [p for p in todas if str(p.get('_id')) != str(excluir_id)]
    return todas


def _render_formulario(editando, pagina):
    return render_template(
        'publicaciones_pagina_form.html',
        editando=editando,
        pagina=pagina,
        paginas_padre=_paginas_padre(pagina.get('_id') if pagina else None),
        secciones_virtuales=services.SECCIONES_VIRTUALES,
        active_section='publicaciones-paginas',
    )


def _hay_ciclo(padre_id, propio_id):
    """True si caminando la cadena del padre elegido se alcanza la propia página."""
    if not propio_id or not padre_id:
        return False
    visitados = set()
    actual = str(padre_id)
    while actual:
        if actual == str(propio_id):
            return True
        if actual in visitados:
            return True
        visitados.add(actual)
        try:
            padre = services.paginas.find_one({'_id': ObjectId(actual)})
        except Exception:
            return False
        if not padre:
            return False
        if (padre.get('padre_tipo') or '') == 'pagina' and padre.get('padre_id'):
            actual = str(padre.get('padre_id'))
        else:
            actual = ''
    return False


def _procesar_guardado(pagina_existente):
    """Valida el formulario y crea/actualiza la página. Devuelve la respuesta."""
    editando = pagina_existente is not None
    titulo = (request.form.get('titulo') or '').strip()
    if not titulo:
        flash('El titulo es obligatorio.', 'danger')
        return _render_formulario(editando, pagina_existente)

    slug = slugificar((request.form.get('slug') or '').strip() or titulo)

    padre_tipo = (request.form.get('padre_tipo') or '').strip()
    padre_id = (request.form.get('padre_id') or '').strip()
    padre_seccion = (request.form.get('padre_seccion') or '').strip()
    if padre_tipo == 'pagina':
        padre_seccion = ''
        if not padre_id:
            flash('Debes elegir una página padre o quitar la selección de padre.', 'danger')
            return _render_formulario(editando, pagina_existente)
        try:
            ObjectId(padre_id)
        except Exception:
            flash('La página padre seleccionada no es válida.', 'danger')
            return _render_formulario(editando, pagina_existente)
        padre_existe = services.paginas.find_one({'_id': ObjectId(padre_id)}) if services.paginas else None
        if not padre_existe:
            flash('La página padre seleccionada no existe.', 'danger')
            return _render_formulario(editando, pagina_existente)
    elif padre_tipo == 'seccion':
        padre_id = ''
        if padre_seccion not in services.SECCIONES_VIRTUALES:
            flash('Debes elegir una sección virtual válida (docencia o investigación).', 'danger')
            return _render_formulario(editando, pagina_existente)
    else:
        padre_tipo = ''
        padre_id = ''
        padre_seccion = ''

    clave_padre = padre_clave(padre_tipo, padre_id, padre_seccion)
    try:
        validar_slug_pagina(slug, clave_padre)
    except ValueError as exc:
        flash(str(exc), 'danger')
        return _render_formulario(editando, pagina_existente)

    propio_id = str(pagina_existente.get('_id')) if pagina_existente else ''
    existente = services.paginas.find_one({'padre_clave': clave_padre, 'slug': slug})
    if existente and str(existente.get('_id')) != propio_id:
        flash('Ya existe una página con ese slug bajo el mismo padre.', 'danger')
        return _render_formulario(editando, pagina_existente)

    if padre_tipo == 'pagina' and _hay_ciclo(padre_id, propio_id):
        flash('Una página no puede ser su propio ancestro: revisa la página padre elegida.', 'danger')
        return _render_formulario(editando, pagina_existente)

    contenido_crudo = (
        request.form.get('cuerpo_html')
        or request.form.get('cuerpo')
        or request.form.get('contenido')
        or ''
    )
    contenido = sanitizar_html(
        services.normalizar_parrafos(services.reparar_html_codificado(contenido_crudo)),
        nivel_minimo_encabezado=2, nivel_maximo_encabezado=3)

    estado = (request.form.get('estado') or 'borrador').strip()
    if estado not in ('borrador', 'publicada'):
        estado = 'borrador'

    try:
        orden = int(request.form.get('orden') or 0)
    except (TypeError, ValueError):
        orden = 0

    mostrar_menu = bool(request.form.get('mostrar_menu'))
    mostrar_pie = bool(request.form.get('mostrar_pie'))

    ahora = datetime.utcnow()
    datos = {
        'titulo': titulo,
        'slug': slug,
        'contenido': contenido,
        'estado': estado,
        'padre_tipo': padre_tipo,
        'padre_id': padre_id,
        'padre_seccion': padre_seccion,
        'padre_clave': clave_padre,
        'orden': orden,
        'mostrar_menu': mostrar_menu,
        'mostrar_pie': mostrar_pie,
        'actualizado_en': ahora,
    }

    if editando:
        url_anterior = construir_url_pagina(pagina_existente)
        services.paginas.update_one({'_id': pagina_existente.get('_id')}, {'$set': datos})
        if pagina_existente.get('estado') == 'publicada' and estado == 'publicada':
            url_nueva = construir_url_pagina({**pagina_existente, **datos})
            services.registrar_redireccion(url_anterior, url_nueva)
        log_event(f'Página de publicación actualizada: {titulo} (/{slug}).')
        flash('Página actualizada correctamente.', 'success')
    else:
        datos['creado_en'] = ahora
        datos['autor_id'] = str(current_user.id) if getattr(current_user, 'id', None) is not None else ''
        services.paginas.insert_one(datos)
        log_event(f'Página de publicación creada: {titulo} (/{slug}).')
        flash('Página creada correctamente.', 'success')

    return redirect(url_for('publicaciones.listar_paginas'))


@publicaciones_bp.route('/tablero/publicaciones/paginas')
@publicaciones_required
def listar_paginas():
    todas = list(services.paginas.find({})) if services.paginas is not None else []

    def clave_orden(p):
        try:
            orden = int(p.get('orden') or 0)
        except (TypeError, ValueError):
            orden = 0
        return (p.get('padre_clave') or '', orden, (p.get('titulo') or '').lower())

    todas.sort(key=clave_orden)
    for pagina in todas:
        pagina['url_publica'] = construir_url_pagina(pagina)
        pagina['padre_etiqueta'] = _etiqueta_padre(pagina)
    pagina_items, total_entidades, total_paginas, pagina_actual = services.paginar_lista(
        todas, request.args.get('page', type=int) or 1)
    return render_template(
        'publicaciones_paginas.html',
        paginas=pagina_items,
        pagina=pagina_actual,
        total_paginas=total_paginas,
        total_entidades=total_entidades,
        active_section='publicaciones-paginas',
    )


@publicaciones_bp.route('/tablero/publicaciones/paginas/nueva', methods=['GET', 'POST'])
@publicaciones_required
def crear_pagina():
    if request.method == 'POST':
        return _procesar_guardado(None)
    return _render_formulario(False, None)


@publicaciones_bp.route('/tablero/publicaciones/paginas/<id>/editar', methods=['GET', 'POST'])
@publicaciones_required
def editar_pagina(id):
    pagina = _obtener_pagina_o_404(id)
    if request.method == 'POST':
        return _procesar_guardado(pagina)
    return _render_formulario(True, pagina)


@publicaciones_bp.route('/tablero/publicaciones/paginas/<id>/publicar', methods=['POST'])
@publicaciones_required
def publicar_pagina(id):
    pagina = _obtener_pagina_o_404(id)
    services.paginas.update_one(
        {'_id': pagina.get('_id')},
        {'$set': {'estado': 'publicada', 'actualizado_en': datetime.utcnow()}},
    )
    log_event(f'Página de publicación publicada: {pagina.get("titulo")} (/{pagina.get("slug")}).')
    flash('Página publicada correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_paginas'))


@publicaciones_bp.route('/tablero/publicaciones/paginas/<id>/despublicar', methods=['POST'])
@publicaciones_required
def despublicar_pagina(id):
    pagina = _obtener_pagina_o_404(id)
    services.paginas.update_one(
        {'_id': pagina.get('_id')},
        {'$set': {'estado': 'borrador', 'actualizado_en': datetime.utcnow()}},
    )
    log_event(f'Página de publicación despublicada (borrador): {pagina.get("titulo")} (/{pagina.get("slug")}).')
    flash('Página despublicada (quedó en borrador).', 'success')
    return redirect(url_for('publicaciones.listar_paginas'))


@publicaciones_bp.route('/tablero/publicaciones/paginas/<id>/eliminar', methods=['POST'])
@publicaciones_required
def eliminar_pagina(id):
    pagina = _obtener_pagina_o_404(id)
    tiene_hijas = services.paginas.find_one({'padre_id': str(pagina.get('_id'))}) is not None
    if tiene_hijas:
        flash('No se puede eliminar: esta página tiene páginas hijas. Elimina primero las hijas.', 'danger')
        return redirect(url_for('publicaciones.listar_paginas'))
    services.paginas.delete_one({'_id': pagina.get('_id')})
    log_event(f'Página de publicación eliminada: {pagina.get("titulo")} (/{pagina.get("slug")}).')
    flash('Página eliminada correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_paginas'))
