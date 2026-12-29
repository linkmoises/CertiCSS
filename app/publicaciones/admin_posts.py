"""Rutas de administración de posts y categorías del sistema de publicación.

Solo roles denadoi/administrador (decoradores.publicaciones_required).
Las categorías se gestionan desde el listado de Posts (S10), no desde el menú
del tablero. Las acciones quedan registradas con log_event, como en admin.py.
"""

import re
from datetime import datetime

from bson import ObjectId
from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from app.publicaciones import publicaciones_bp
from app.publicaciones import services
from app.publicaciones.decoradores import publicaciones_required
from app.publicaciones.services import slugificar
from app.rich_text import sanitizar_html
from app.logs import log_event


ESTADOS_POST = ('borrador', 'publicado', 'programado')
_SLUG_RE = re.compile(r'^[a-z0-9]+(-[a-z0-9]+)*$')


def _obtener_post_o_404(id):
    try:
        oid = ObjectId(str(id))
    except Exception:
        abort(404)
    post = services.posts.find_one({'_id': oid}) if services.posts is not None else None
    if not post:
        abort(404)
    return post


def _obtener_categoria_o_404(id):
    try:
        oid = ObjectId(str(id))
    except Exception:
        abort(404)
    categoria = services.categorias.find_one({'_id': oid}) if services.categorias is not None else None
    if not categoria:
        abort(404)
    return categoria


def _todas_categorias():
    if services.categorias is None:
        return []
    todas = list(services.categorias.find({}))
    todas.sort(key=lambda c: (c.get('nombre') or '').lower())
    return todas


def _ids_categorias_validos(ids_crudos):
    """Filtra ids de categoría a los que existen; devuelve strings sin duplicar."""
    validos = []
    for crudo in ids_crudos or []:
        texto = str(crudo or '').strip()
        if not texto:
            continue
        try:
            oid = ObjectId(texto)
        except Exception:
            continue
        existe = services.categorias.find_one({'_id': oid}) if services.categorias is not None else None
        if existe and str(oid) not in validos:
            validos.append(str(oid))
    return validos


def _render_formulario_post(editando, post):
    fecha_valor = ''
    if post:
        fecha = post.get('fecha_programada')
        if isinstance(fecha, datetime):
            fecha_valor = fecha.strftime('%Y-%m-%dT%H:%M')
        elif fecha:
            fecha_valor = str(fecha)
    return render_template(
        'publicaciones_post_form.html',
        editando=editando,
        post=post,
        categorias=_todas_categorias(),
        fecha_programada_valor=fecha_valor,
        active_section='publicaciones-posts',
    )


def _procesar_guardado_post(post_existente):
    """Valida el formulario y crea/actualiza el post. Devuelve la respuesta."""
    editando = post_existente is not None
    titulo = (request.form.get('titulo') or '').strip()
    if not titulo:
        flash('El titulo es obligatorio.', 'danger')
        return _render_formulario_post(editando, post_existente)

    slug = slugificar((request.form.get('slug') or '').strip() or titulo)
    if not _SLUG_RE.match(slug):
        flash('El slug debe tener solo minúsculas, números y guiones simples (ej: mi-post).', 'danger')
        return _render_formulario_post(editando, post_existente)
    if slug == 'categoria':
        flash('El slug «categoria» está reservado para no confundirlo con la vista pública por categoría (/prensa/<slug>).', 'danger')
        return _render_formulario_post(editando, post_existente)

    propio_id = str(post_existente.get('_id')) if post_existente else ''
    if services.slug_ocupado_en_prensa(
            slug, excluir_post_id=propio_id or None):
        flash('Ya existe un post o una categoría con ese slug; ambos '
              'comparten /prensa/<slug> y deben ser únicos.', 'danger')
        return _render_formulario_post(editando, post_existente)

    resumen = (request.form.get('resumen') or '').strip()

    imagen_destacada = (request.form.get('imagen_destacada') or '').strip() or None
    if imagen_destacada and not services.es_imagen_destacada_valida(imagen_destacada):
        flash('La imagen destacada debe elegirse de la biblioteca o subirse con el botón del formulario.', 'danger')
        return _render_formulario_post(editando, post_existente)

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
    if estado not in ESTADOS_POST:
        estado = 'borrador'

    fecha_programada = None
    cruda = (request.form.get('fecha_programada') or '').strip()
    if cruda:
        try:
            fecha_programada = datetime.strptime(cruda, '%Y-%m-%dT%H:%M')
        except ValueError:
            try:
                fecha_programada = datetime.strptime(cruda, '%Y-%m-%dT%H:%M:%S')
            except ValueError:
                flash('La fecha y hora indicada no es válida; revisa el campo de fecha y hora.', 'danger')
                return _render_formulario_post(editando, post_existente)
    else:
        # Sin fecha elegida se usa la fecha al guardar (hora de Panamá,
        # la misma referencia con la que se comparan los programados).
        fecha_programada = services.ahora_panama()

    categoria_ids = _ids_categorias_validos(request.form.getlist('categoria_ids'))

    ahora = datetime.utcnow()
    datos = {
        'titulo': titulo,
        'slug': slug,
        'resumen': resumen,
        'imagen_destacada': imagen_destacada,
        'contenido': contenido,
        'estado': estado,
        'fecha_programada': fecha_programada,
        'categoria_ids': categoria_ids,
        'actualizado_en': ahora,
    }

    if editando:
        estaba_publico = services.es_post_publico(post_existente)
        slug_anterior = post_existente.get('slug')
        services.posts.update_one({'_id': post_existente.get('_id')}, {'$set': datos})
        if estaba_publico and services.es_post_publico({**post_existente, **datos}):
            services.registrar_redireccion(
                f'/prensa/{slug_anterior}', f'/prensa/{slug}')
        log_event(f'Post de publicación actualizado: {titulo} (/prensa/{slug}).')
        flash('Post actualizado correctamente.', 'success')
    else:
        datos['creado_en'] = ahora
        datos['autor_id'] = str(current_user.id) if getattr(current_user, 'id', None) is not None else ''
        services.posts.insert_one(datos)
        log_event(f'Post de publicación creado: {titulo} (/prensa/{slug}).')
        flash('Post creado correctamente.', 'success')

    return redirect(url_for('publicaciones.listar_posts'))


@publicaciones_bp.route('/tablero/publicaciones/posts')
@publicaciones_required
def listar_posts():
    estado_filtro = (request.args.get('estado') or '').strip()
    categoria_filtro = (request.args.get('categoria') or '').strip()
    q = (request.args.get('q') or '').strip()

    filtro = {}
    if estado_filtro in ESTADOS_POST:
        filtro['estado'] = estado_filtro
    todas = list(services.posts.find(filtro)) if services.posts is not None else []

    if categoria_filtro:
        todas = [
            p for p in todas
            if categoria_filtro in [str(c) for c in (p.get('categoria_ids') or [])]
        ]
    if q:
        q_minuscula = q.lower()
        todas = [p for p in todas if q_minuscula in (p.get('titulo') or '').lower()]

    def _clave_fecha(post):
        fecha = services._a_datetime_naivo(post.get('fecha_programada'))
        # Más recientes primero; los posts sin fecha van al final.
        return (fecha is None, -fecha.timestamp() if fecha is not None else 0)

    todas.sort(key=_clave_fecha)

    categorias = _todas_categorias()
    nombres_por_id = {str(c.get('_id')): c.get('nombre') or '' for c in categorias}
    for post in todas:
        post['categoria_nombres'] = [
            nombres_por_id[str(cid)]
            for cid in (post.get('categoria_ids') or [])
            if str(cid) in nombres_por_id
        ]
        post['es_publico'] = services.es_post_publico(post)

    pagina_items, total_entidades, total_paginas, pagina_actual = services.paginar_lista(
        todas, request.args.get('page', type=int) or 1)

    return render_template(
        'publicaciones_posts.html',
        posts=pagina_items,
        pagina=pagina_actual,
        total_paginas=total_paginas,
        total_entidades=total_entidades,
        categorias=categorias,
        estado_filtro=estado_filtro if estado_filtro in ESTADOS_POST else '',
        categoria_filtro=categoria_filtro,
        q=q,
        active_section='publicaciones-posts',
    )


@publicaciones_bp.route('/tablero/publicaciones/posts/nuevo', methods=['GET', 'POST'])
@publicaciones_required
def crear_post():
    if request.method == 'POST':
        return _procesar_guardado_post(None)
    return _render_formulario_post(False, None)


@publicaciones_bp.route('/tablero/publicaciones/posts/<id>/editar', methods=['GET', 'POST'])
@publicaciones_required
def editar_post(id):
    post = _obtener_post_o_404(id)
    if request.method == 'POST':
        return _procesar_guardado_post(post)
    return _render_formulario_post(True, post)


@publicaciones_bp.route('/tablero/publicaciones/posts/<id>/publicar', methods=['POST'])
@publicaciones_required
def publicar_post(id):
    post = _obtener_post_o_404(id)
    cambios = {'estado': 'publicado', 'actualizado_en': datetime.utcnow()}
    if not post.get('fecha_programada'):
        cambios['fecha_programada'] = services.ahora_panama()
    services.posts.update_one({'_id': post.get('_id')}, {'$set': cambios})
    log_event(f'Post de publicación publicado: {post.get("titulo")} (/prensa/{post.get("slug")}).')
    flash('Post publicado correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_posts'))


@publicaciones_bp.route('/tablero/publicaciones/posts/<id>/despublicar', methods=['POST'])
@publicaciones_required
def despublicar_post(id):
    post = _obtener_post_o_404(id)
    cambios = {'estado': 'borrador', 'actualizado_en': datetime.utcnow()}
    if not post.get('fecha_programada'):
        cambios['fecha_programada'] = services.ahora_panama()
    services.posts.update_one({'_id': post.get('_id')}, {'$set': cambios})
    log_event(f'Post de publicación despublicado (borrador): {post.get("titulo")} (/prensa/{post.get("slug")}).')
    flash('Post despublicado (quedó en borrador).', 'success')
    return redirect(url_for('publicaciones.listar_posts'))


@publicaciones_bp.route('/tablero/publicaciones/posts/<id>/eliminar', methods=['POST'])
@publicaciones_required
def eliminar_post(id):
    post = _obtener_post_o_404(id)
    services.posts.delete_one({'_id': post.get('_id')})
    log_event(f'Post de publicación eliminado: {post.get("titulo")} (/prensa/{post.get("slug")}).')
    flash('Post eliminado correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_posts'))


# --- Categorías (gestionadas desde el listado de Posts, S10) ---

def _render_formulario_categoria(editando, categoria):
    return render_template(
        'publicaciones_categoria_form.html',
        editando=editando,
        categoria=categoria,
        active_section='publicaciones-posts',
    )


def _procesar_guardado_categoria(categoria_existente):
    """Valida el formulario y crea/actualiza la categoría. Devuelve la respuesta."""
    editando = categoria_existente is not None
    nombre = (request.form.get('nombre') or '').strip()
    if not nombre:
        flash('El nombre de la categoría es obligatorio.', 'danger')
        return _render_formulario_categoria(editando, categoria_existente)

    slug = slugificar((request.form.get('slug') or '').strip() or nombre)
    if not _SLUG_RE.match(slug):
        flash('El slug debe tener solo minúsculas, números y guiones simples (ej: mi-categoria).', 'danger')
        return _render_formulario_categoria(editando, categoria_existente)

    propio_id = str(categoria_existente.get('_id')) if categoria_existente else ''
    if services.slug_ocupado_en_prensa(
            slug, excluir_categoria_id=propio_id or None):
        flash('Ya existe un post o una categoría con ese slug; ambos '
              'comparten /prensa/<slug> y deben ser únicos.', 'danger')
        return _render_formulario_categoria(editando, categoria_existente)

    ahora = datetime.utcnow()
    datos = {
        'nombre': nombre,
        'slug': slug,
        'actualizado_en': ahora,
    }

    if editando:
        services.categorias.update_one({'_id': categoria_existente.get('_id')}, {'$set': datos})
        log_event(f'Categoría de posts actualizada: {nombre} ({slug}).')
        flash('Categoría actualizada correctamente.', 'success')
    else:
        datos['creado_en'] = ahora
        services.categorias.insert_one(datos)
        log_event(f'Categoría de posts creada: {nombre} ({slug}).')
        flash('Categoría creada correctamente.', 'success')

    return redirect(url_for('publicaciones.listar_categorias'))


@publicaciones_bp.route('/tablero/publicaciones/categorias')
@publicaciones_required
def listar_categorias():
    return render_template(
        'publicaciones_categorias.html',
        categorias=_todas_categorias(),
        active_section='publicaciones-posts',
    )


@publicaciones_bp.route('/tablero/publicaciones/categorias/nueva', methods=['GET', 'POST'])
@publicaciones_required
def crear_categoria():
    if request.method == 'POST':
        return _procesar_guardado_categoria(None)
    return _render_formulario_categoria(False, None)


@publicaciones_bp.route('/tablero/publicaciones/categorias/<id>/editar', methods=['GET', 'POST'])
@publicaciones_required
def editar_categoria(id):
    categoria = _obtener_categoria_o_404(id)
    if request.method == 'POST':
        return _procesar_guardado_categoria(categoria)
    return _render_formulario_categoria(True, categoria)


@publicaciones_bp.route('/tablero/publicaciones/categorias/<id>/eliminar', methods=['POST'])
@publicaciones_required
def eliminar_categoria(id):
    categoria = _obtener_categoria_o_404(id)
    categoria_id = str(categoria.get('_id'))
    en_uso = False
    if services.posts is not None:
        for post in services.posts.find({}):
            if categoria_id in [str(c) for c in (post.get('categoria_ids') or [])]:
                en_uso = True
                break
    if en_uso:
        flash('No se puede eliminar: esta categoría está asignada a uno o más posts.', 'danger')
        return redirect(url_for('publicaciones.listar_categorias'))
    services.categorias.delete_one({'_id': categoria.get('_id')})
    log_event(f'Categoría de posts eliminada: {categoria.get("nombre")} ({categoria.get("slug")}).')
    flash('Categoría eliminada correctamente.', 'success')
    return redirect(url_for('publicaciones.listar_categorias'))
