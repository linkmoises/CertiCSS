"""Tests de los filtros de bandeja y del archivado de mensajes internos.

Un mensaje recibido puede archivarse para sacarlo de la vista sin borrarlo.
El archivado es por usuario, igual que el borrado suave existente.
"""

import sys
import os

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.mensajeria import (
    _filtro_recibidos,
    _filtro_enviados,
    _cuerpo_desde_form,
)


def test_recibidos_excluye_archivados_y_eliminados():
    filtro = _filtro_recibidos('u1')
    assert filtro['archivado_para'] == {'$ne': 'u1'}
    assert filtro['eliminado_para'] == {'$ne': 'u1'}
    assert filtro['remitente_id'] == {'$ne': 'u1'}
    assert filtro['$or'] == [{'destinatarios': 'u1'}, {'es_global': True}]


def test_archivados_solo_incluye_archivados_del_usuario():
    filtro = _filtro_recibidos('u1', archivados=True)
    assert filtro['archivado_para'] == 'u1'
    assert filtro['$or'] == [{'destinatarios': 'u1'}, {'es_global': True}]


def test_enviados_solo_del_remitente():
    filtro = _filtro_enviados('u1')
    assert filtro == {'remitente_id': 'u1', 'eliminado_para': {'$ne': 'u1'}}


def test_cuerpo_enriquecido_se_sanitiza_y_se_deriva_el_texto():
    cuerpo, cuerpo_html = _cuerpo_desde_form({
        'cuerpo_html': '<p>Hola <strong>equipo</strong></p><script>x</script>',
    })
    assert cuerpo == 'Hola equipo'
    assert cuerpo_html == '<p>Hola <strong>equipo</strong></p>'


def test_cuerpo_plano_sigue_funcionando():
    cuerpo, cuerpo_html = _cuerpo_desde_form({'cuerpo': '  Texto plano  '})
    assert cuerpo == 'Texto plano'
    assert cuerpo_html == ''


def test_cuerpo_enriquecido_vacio_no_cuenta_como_contenido():
    cuerpo, cuerpo_html = _cuerpo_desde_form({'cuerpo_html': '<p><br></p>'})
    assert cuerpo == ''
    assert cuerpo_html == '<p><br></p>'
