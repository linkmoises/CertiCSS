"""Subida de imágenes y documentos para el sistema de publicación (S6).

Reutiliza la validación de app.helpers (extensión + MIME real) y el patrón
de mensajería/nube: nombre único con secrets.token_hex y guardado bajo
static/uploads/. Solo roles denadoi/administrador (publicaciones_required).
"""

import os
import secrets
from datetime import datetime
from urllib.parse import urlsplit

from flask import current_app, jsonify, request
from flask_login import current_user
from werkzeug.utils import secure_filename

from app.helpers import (
    ALLOWED_DOCUMENT_MIMETYPES,
    ALLOWED_IMAGE_MIMETYPES,
    allowed_file_documents,
    allowed_file_images,
    validate_file_content,
)
from app.logs import log_event
import app.rich_text as _rich_text
from app.publicaciones import publicaciones_bp
from app.publicaciones import services
from app.publicaciones.decoradores import publicaciones_required
from app.publicaciones.variantes_imagen import generar_variante, ruta_variante

# Las tarjetas de documento ya insertadas se refrescan al mostrarse con
# el título/descripción actuales del archivo en la biblioteca.
_rich_text.establecer_proveedor_metadatos(services.procesar_metadatos_tarjetas)


MAX_IMAGEN_BYTES = 10 * 1024 * 1024
MAX_DOCUMENTO_BYTES = 25 * 1024 * 1024


def _tamano_archivo(archivo):
    try:
        archivo.seek(0, os.SEEK_END)
        tamano = archivo.tell()
        archivo.seek(0)
        return tamano
    except (OSError, ValueError):
        datos = archivo.read()
        archivo.seek(0)
        return len(datos)


def _carpeta_imagenes():
    return os.path.join(current_app.static_folder, 'uploads', 'imagenes')


def _nombre_archivo_valido(nombre):
    return bool(nombre) and nombre not in ('.', '..') and os.path.basename(nombre) == nombre


def url_variante_para_nombre(nombre_archivo):
    return f'/static/uploads/imagenes/variantes/{nombre_archivo}.webp'


def resolver_imagen_contenido(src):
    """Devuelve (url_original, url_vista) para una imagen local.

    Si la imagen pertenece a la biblioteca de publicaciones y existe su
    variante optimizada, la vista usa la variante y el original se conserva
    para el enlace de tamaño completo. Cualquier otra URL se devuelve tal cual.
    """
    try:
        partes = urlsplit(src or '')
    except (TypeError, ValueError):
        return src, src
    if not src or partes.scheme or partes.netloc:
        return src, src
    segmentos = [p for p in partes.path.split('/') if p]
    if len(segmentos) == 4 and segmentos[:3] == ['static', 'uploads', 'imagenes']:
        nombre = segmentos[3]
        if not _nombre_archivo_valido(nombre):
            return src, src
        original = f'/static/uploads/imagenes/{nombre}'
        variante = ruta_variante(os.path.join(_carpeta_imagenes(), nombre))
        if os.path.isfile(variante):
            return original, url_variante_para_nombre(nombre)
        return original, original
    if (len(segmentos) == 5
            and segmentos[:4] == ['static', 'uploads', 'imagenes', 'variantes']
            and segmentos[4].endswith('.webp')):
        nombre = segmentos[4][:-len('.webp')]
        if not _nombre_archivo_valido(nombre):
            return src, src
        carpeta = _carpeta_imagenes()
        if (os.path.isfile(os.path.join(carpeta, nombre))
                and os.path.isfile(os.path.join(carpeta, 'variantes', segmentos[4]))):
            return (f'/static/uploads/imagenes/{nombre}',
                    f'/static/uploads/imagenes/variantes/{segmentos[4]}')
    return src, src


_rich_text.establecer_proveedor_imagen(resolver_imagen_contenido)


def _subir_multimedia(tipo, validador_extension, mimetypes, tamano_maximo, etiqueta):
    archivo = request.files.get('archivo')
    if archivo is None or not archivo.filename:
        return jsonify({'error': 'No se seleccionó ningún archivo.'}), 400

    nombre_original = archivo.filename
    if not validador_extension(nombre_original):
        return jsonify({'error': f'Tipo de archivo no permitido para {etiqueta}.'}), 400

    es_valido, mensaje = validate_file_content(archivo, mimetypes)
    if not es_valido:
        return jsonify({'error': mensaje or f'El contenido del archivo no es un {etiqueta} válido.'}), 400

    if _tamano_archivo(archivo) > tamano_maximo:
        return jsonify({'error': 'El archivo supera el tamaño máximo permitido.'}), 400

    carpeta = os.path.join(current_app.static_folder, 'uploads', tipo)
    os.makedirs(carpeta, exist_ok=True)
    nombre_seguro = secure_filename(nombre_original) or 'archivo'
    nombre_unico = f'{secrets.token_hex(8)}_{nombre_seguro}'
    ruta_guardada = os.path.join(carpeta, nombre_unico)
    archivo.save(ruta_guardada)
    url = f'/static/uploads/{tipo}/{nombre_unico}'
    url_vista = url
    if tipo == 'imagenes':
        try:
            generar_variante(ruta_guardada)
            url_vista = url_variante_para_nombre(nombre_unico)
        except Exception as error:
            current_app.logger.warning(
                'No se pudo generar la variante de %s: %s', nombre_unico, error)

    correo = getattr(current_user, 'email', '') or getattr(current_user, 'id', '')
    log_event(f'Usuario [{correo}] subió {"una imagen" if tipo == "imagenes" else "un documento"} '
              f'de publicaciones: {nombre_original}.')
    return jsonify({'url': url, 'url_vista': url_vista,
                    'nombre': nombre_original})


@publicaciones_bp.route('/tablero/publicaciones/subir-imagen', methods=['POST'])
@publicaciones_required
def subir_imagen():
    return _subir_multimedia('imagenes', allowed_file_images, ALLOWED_IMAGE_MIMETYPES,
                             MAX_IMAGEN_BYTES, 'imagen')


@publicaciones_bp.route('/tablero/publicaciones/subir-documento', methods=['POST'])
@publicaciones_required
def subir_documento():
    return _subir_multimedia('documentos', allowed_file_documents, ALLOWED_DOCUMENT_MIMETYPES,
                             MAX_DOCUMENTO_BYTES, 'documento')


@publicaciones_bp.route('/tablero/publicaciones/biblioteca', methods=['GET'])
@publicaciones_required
def listar_biblioteca():
    """Biblioteca de medios ya subidos (imágenes y documentos), recientes
    primero, para reutilizarlos desde el editor sin volver a subirlos."""
    archivos = []
    for tipo, subcarpeta in (('imagen', 'imagenes'), ('documento', 'documentos')):
        carpeta = os.path.join(current_app.static_folder, 'uploads', subcarpeta)
        if not os.path.isdir(carpeta):
            continue
        for nombre_archivo in os.listdir(carpeta):
            ruta = os.path.join(carpeta, nombre_archivo)
            if not os.path.isfile(ruta):
                continue
            mtime = os.path.getmtime(ruta)
            # El nombre guardado es <token>_<original>; se muestra el original.
            original = nombre_archivo.split('_', 1)[1] if '_' in nombre_archivo else nombre_archivo
            url_archivo = f'/static/uploads/{subcarpeta}/{nombre_archivo}'
            url_vista = url_archivo
            if tipo == 'imagen' and os.path.isfile(ruta_variante(ruta)):
                url_vista = url_variante_para_nombre(nombre_archivo)
            archivos.append({
                'tipo': tipo,
                'url': url_archivo,
                'url_vista': url_vista,
                'nombre': original,
                'fecha': datetime.fromtimestamp(mtime).isoformat(timespec='seconds'),
                '_mtime': mtime,
            })
    metas = {}
    if services.multimedia is not None:
        for doc in services.multimedia.find({}):
            if doc.get('url'):
                metas[doc['url']] = doc
    for archivo in archivos:
        meta = metas.get(archivo['url']) or {}
        archivo['titulo'] = meta.get('nombre') or archivo['nombre']
        archivo['descripcion'] = meta.get('descripcion') or ''
        if archivo['tipo'] == 'documento' and meta.get('nombre'):
            archivo['nombre'] = meta['nombre']
    archivos.sort(key=lambda a: a.pop('_mtime'), reverse=True)
    return jsonify({'archivos': archivos})


def _ruta_biblioteca(url):
    """Ruta en disco de un archivo de la biblioteca, o None si la URL no
    es una ruta propia válida (/static/uploads/<tipo>/<archivo>)."""
    partes = [p for p in urlsplit(url or '').path.split('/') if p]
    if (len(partes) != 4 or partes[0] != 'static' or partes[1] != 'uploads'
            or partes[2] not in ('imagenes', 'documentos')):
        return None
    carpeta = os.path.realpath(os.path.join(current_app.static_folder, 'uploads', partes[2]))
    ruta = os.path.realpath(os.path.join(carpeta, os.path.basename(partes[3])))
    if not ruta.startswith(carpeta + os.sep):
        return None
    return ruta


@publicaciones_bp.route('/tablero/publicaciones/biblioteca/eliminar', methods=['POST'])
@publicaciones_required
def eliminar_biblioteca():
    """Elimina un archivo de la biblioteca. Solo rutas propias
    /static/uploads/(imagenes|documentos)/<archivo>; cualquier otra
    cosa (travesías, rutas ajenas, inexistentes) responde 404."""
    datos = request.get_json(silent=True) or {}
    url = (datos.get('url') or request.form.get('url') or '').strip()
    ruta = _ruta_biblioteca(url)
    if ruta is None:
        return jsonify({'error': 'Ruta no válida.'}), 404
    if not os.path.isfile(ruta):
        return jsonify({'error': 'El archivo no existe.'}), 404
    os.remove(ruta)
    segmentos = [p for p in urlsplit(url).path.split('/') if p]
    if len(segmentos) == 4 and segmentos[2] == 'imagenes':
        variante = ruta_variante(ruta)
        if os.path.isfile(variante):
            os.remove(variante)
    correo = getattr(current_user, 'email', '') or getattr(current_user, 'id', '')
    log_event(f'Usuario [{correo}] eliminó de la biblioteca: {os.path.basename(ruta)}.')
    return jsonify({'ok': True})


@publicaciones_bp.route('/tablero/publicaciones/biblioteca/metadatos', methods=['POST'])
@publicaciones_required
def guardar_metadatos_biblioteca():
    """Guarda título/descripción de un archivo de la biblioteca. Las
    tarjetas ya insertadas con ese archivo los reflejan al mostrarse
    (referencia viva por URL), sin tocar el contenido guardado."""
    if services.multimedia is None:
        return jsonify({'error': 'La biblioteca no está disponible.'}), 503
    datos = request.get_json(silent=True) or {}
    url = (datos.get('url') or '').strip()
    if _ruta_biblioteca(url) is None:
        return jsonify({'error': 'Ruta no válida.'}), 404
    titulo = (datos.get('titulo') or '').strip()
    if not titulo:
        return jsonify({'error': 'El título es obligatorio.'}), 400
    descripcion = (datos.get('descripcion') or '').strip()
    ahora = datetime.utcnow()
    existente = services.multimedia.find_one({'url': url})
    if existente:
        services.multimedia.update_one(
            {'url': url},
            {'$set': {'nombre': titulo, 'descripcion': descripcion, 'actualizado_en': ahora}})
    else:
        services.multimedia.insert_one({
            'url': url, 'nombre': titulo, 'descripcion': descripcion,
            'creado_en': ahora, 'actualizado_en': ahora})
    correo = getattr(current_user, 'email', '') or getattr(current_user, 'id', '')
    log_event(f'Usuario [{correo}] actualizó los datos de la biblioteca: {os.path.basename(url)}.')
    return jsonify({'ok': True})
