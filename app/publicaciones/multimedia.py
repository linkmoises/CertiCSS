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
from app.publicaciones import publicaciones_bp
from app.publicaciones.decoradores import publicaciones_required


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
    archivo.save(os.path.join(carpeta, nombre_unico))

    correo = getattr(current_user, 'email', '') or getattr(current_user, 'id', '')
    log_event(f'Usuario [{correo}] subió {"una imagen" if tipo == "imagenes" else "un documento"} '
              f'de publicaciones: {nombre_original}.')
    return jsonify({'url': f'/static/uploads/{tipo}/{nombre_unico}',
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
            archivos.append({
                'tipo': tipo,
                'url': f'/static/uploads/{subcarpeta}/{nombre_archivo}',
                'nombre': original,
                'fecha': datetime.fromtimestamp(mtime).isoformat(timespec='seconds'),
                '_mtime': mtime,
            })
    archivos.sort(key=lambda a: a.pop('_mtime'), reverse=True)
    return jsonify({'archivos': archivos})


@publicaciones_bp.route('/tablero/publicaciones/biblioteca/eliminar', methods=['POST'])
@publicaciones_required
def eliminar_biblioteca():
    """Elimina un archivo de la biblioteca. Solo rutas propias
    /static/uploads/(imagenes|documentos)/<archivo>; cualquier otra
    cosa (travesías, rutas ajenas, inexistentes) responde 404."""
    datos = request.get_json(silent=True) or {}
    url = (datos.get('url') or request.form.get('url') or '').strip()
    partes = [p for p in urlsplit(url).path.split('/') if p]
    if (len(partes) != 4 or partes[0] != 'static' or partes[1] != 'uploads'
            or partes[2] not in ('imagenes', 'documentos')):
        return jsonify({'error': 'Ruta no válida.'}), 404
    carpeta = os.path.realpath(os.path.join(current_app.static_folder, 'uploads', partes[2]))
    ruta = os.path.realpath(os.path.join(carpeta, os.path.basename(partes[3])))
    if not ruta.startswith(carpeta + os.sep) or not os.path.isfile(ruta):
        return jsonify({'error': 'El archivo no existe.'}), 404
    os.remove(ruta)
    correo = getattr(current_user, 'email', '') or getattr(current_user, 'id', '')
    log_event(f'Usuario [{correo}] eliminó de la biblioteca: {os.path.basename(ruta)}.')
    return jsonify({'ok': True})
