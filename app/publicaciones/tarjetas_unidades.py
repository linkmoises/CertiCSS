"""Listado JSON de unidades ejecutoras para insertar tarjetas en el editor.

Solo roles denadoi/administrador (publicaciones_required). Devuelve
unidades físicas y administrativas activas con su foto (o fallback) y la
URL de su catálogo docente, para el selector del editor rico.
"""

from flask import jsonify

from app.publicaciones import publicaciones_bp
from app.publicaciones import services
from app.publicaciones.decoradores import publicaciones_required


def _unidades_para_editor():
    if services.unidades is None:
        return []
    resultado = []
    for doc in services.unidades.find({}):
        if doc.get('activo') is not True:
            continue
        slug = (doc.get('slug') or '').strip()
        nombre = (doc.get('nombre') or '').strip()
        if not slug or not nombre:
            continue
        categoria = ('administrativa'
                     if doc.get('categoria') == 'administrativa' else 'fisica')
        resultado.append({
            'slug': slug,
            'nombre': nombre,
            'tipo': (doc.get('tipo') or '').strip(),
            'categoria': categoria,
            'foto_url': services.foto_url_unidad(doc),
            'url': services.url_catalogo_unidad(doc),
        })
    resultado.sort(key=lambda u: (
        0 if u['categoria'] == 'fisica' else 1, u['nombre'].lower()))
    return resultado


@publicaciones_bp.route('/tablero/publicaciones/unidades', methods=['GET'])
@publicaciones_required
def listar_unidades_editor():
    """Unidades disponibles para las tarjetas del editor rico."""
    return jsonify({'unidades': _unidades_para_editor()})
