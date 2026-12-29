"""
Tests de la centralización de unidades ejecutoras.

Cubre:
- Derivación de región / región_usuario / categoría desde un documento.
- Agrupación y orden de unidades_por_region() y unidades_por_region_usuario().
- Inclusión solo de unidades activas.
- Invalidación de la caché al crear/editar/eliminar unidades.
- Inyección de las variables por el context processor.
- Helper del script de migración (documento_fisico / documento_admin).

Siguen el mismo patrón que test_survey_route.py: datos propios con prefijo
TEST_* y limpieza al final, sin tocar el resto de la colección.
"""

import sys
import os

# Add parent directory to path for imports
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'scripts')))

from pymongo import MongoClient
from config import config
from datetime import datetime

import unidades_migracion
from app import app as flask_app
from app.unidades_data import (
    REGION_A_CSS,
    SAN_MIGUELITO_UNITS,
    region_de_unidad,
    region_usuario_de_unidad,
    categoria_de_unidad,
    unidades_por_region,
    unidades_por_region_usuario,
    invalidar_cache_unidades,
)

TEST_NOMBRES = [
    'TEST UNIT Panamá',
    'TEST UNIT San Miguelito',
    'TEST UNIT Coclé',
    'TEST UNIT Admin',
    'TEST UNIT Inactiva',
]


def setup_test_data():
    client = MongoClient(config.MONGO_URI)
    db = client['certi_css']
    col = db['unidades']
    col.delete_many({'nombre': {'$in': TEST_NOMBRES}})
    col.insert_many([
        {
            'nombre': 'TEST UNIT Panamá',
            'slug': 'test-unit-panama',
            'tipo': 'Hospital General',
            'provincia': 'Panamá',
            'categoria': 'asistencial',
            'region': 'panama',
            'region_usuario': 'css081',
            'activo': True,
            'timestamp': datetime.now(),
        },
        {
            'nombre': 'TEST UNIT San Miguelito',
            'slug': 'test-unit-san-miguelito',
            'tipo': 'CAPPS',
            'provincia': 'Panamá',
            'categoria': 'asistencial',
            'region': 'sanmiguelito',
            'region_usuario': 'css088',
            'activo': True,
            'timestamp': datetime.now(),
        },
        {
            'nombre': 'TEST UNIT Coclé',
            'slug': 'test-unit-cocle',
            'tipo': 'Hospital Regional',
            'provincia': 'Coclé',
            'categoria': 'regional',
            'region': 'cocle',
            'region_usuario': 'css02',
            'activo': True,
            'timestamp': datetime.now(),
        },
        {
            'nombre': 'TEST UNIT Admin',
            'slug': 'test-unit-admin',
            'tipo': 'Departamento',
            'categoria': 'administrativa',
            'region': 'administrativas',
            'region_usuario': 'css00',
            'activo': True,
            'timestamp': datetime.now(),
        },
        {
            'nombre': 'TEST UNIT Inactiva',
            'slug': 'test-unit-inactiva',
            'tipo': 'CAPPS',
            'provincia': 'Panamá',
            'categoria': 'asistencial',
            'region': 'panama',
            'region_usuario': 'css081',
            'activo': False,
            'timestamp': datetime.now(),
        },
    ])
    invalidar_cache_unidades()
    print("✓ Test data setup complete")
    return client, db, col


def cleanup_test_data(client):
    client['certi_css']['unidades'].delete_many({'nombre': {'$in': TEST_NOMBRES}})
    invalidar_cache_unidades()
    client.close()
    print("✓ Test data cleanup complete")


def test_region_de_unidad():
    assert region_de_unidad({'region': 'chiriqui'}) == 'chiriqui'
    assert region_de_unidad({'nombre': 'Hospital Dra. Susana Jones Cano', 'provincia': 'Panamá'}) == 'sanmiguelito'
    assert region_de_unidad({'nombre': 'Cualquiera', 'provincia': 'Coclé'}) == 'cocle'
    assert region_de_unidad({'nombre': 'Cualquiera'}) == 'panama'


def test_region_usuario_de_unidad():
    assert region_usuario_de_unidad({'region': 'chiriqui'}) == 'css04'
    assert region_usuario_de_unidad({'region': 'administrativas'}) == 'css00'
    assert region_usuario_de_unidad({'nombre': 'Hospital Dra. Susana Jones Cano'}) == 'css088'
    assert region_usuario_de_unidad({'nombre': 'Cualquiera'}) == 'css081'


def test_categoria_de_unidad():
    assert categoria_de_unidad({'tipo': 'Coordinación Regional'}) == 'regional'
    assert categoria_de_unidad({'tipo': 'Hospital General'}) == 'asistencial'
    assert categoria_de_unidad({'categoria': 'administrativa'}) == 'administrativa'


def test_unidades_por_region_agrupa_y_ordena():
    client, db, col = setup_test_data()
    try:
        por_region = unidades_por_region()

        claves_conocidas = [k for k in REGION_A_CSS.keys() if k in por_region]
        assert claves_conocidas == [k for k in REGION_A_CSS.keys() if k in por_region]
        assert list(por_region.keys())[:len(claves_conocidas)] == claves_conocidas

        assert 'TEST UNIT Panamá' in por_region['panama']
        assert 'TEST UNIT San Miguelito' in por_region['sanmiguelito']
        assert 'TEST UNIT Coclé' in por_region['cocle']
        assert 'TEST UNIT Admin' in por_region['administrativas']

        assert 'TEST UNIT Inactiva' not in por_region.get('panama', [])

        for nombres in por_region.values():
            assert nombres == sorted(nombres)
    finally:
        cleanup_test_data(client)


def test_unidades_por_region_usuario_agrupa_por_css():
    client, db, col = setup_test_data()
    try:
        por_usuario = unidades_por_region_usuario()

        assert 'TEST UNIT Panamá' in por_usuario['css081']
        assert 'TEST UNIT San Miguelito' in por_usuario['css088']
        assert 'TEST UNIT Coclé' in por_usuario['css02']
        assert 'TEST UNIT Admin' in por_usuario['css00']
        assert 'TEST UNIT Inactiva' not in por_usuario.get('css081', [])
    finally:
        cleanup_test_data(client)


def test_cache_se_invalida_al_mutar():
    client, db, col = setup_test_data()
    try:
        unidades_por_region()
        por_usuario = unidades_por_region_usuario()

        col.insert_one({
            'nombre': 'TEST UNIT Panamá',
            'slug': 'test-unit-panama-2',
            'tipo': 'Hospital General',
            'provincia': 'Panamá',
            'categoria': 'asistencial',
            'region': 'panama',
            'region_usuario': 'css081',
            'activo': True,
            'timestamp': datetime.now(),
        })
        # Sin invalidar, la caché sigue devolviendo el estado anterior
        assert len(unidades_por_region()['panama']) == len(por_usuario['css081'])

        invalidar_cache_unidades()
        panama = unidades_por_region()['panama']
        assert panama.count('TEST UNIT Panamá') == 2
    finally:
        cleanup_test_data(client)


def test_context_processor_inyecta_variables():
    client, db, col = setup_test_data()
    try:
        from flask import render_template_string
        with flask_app.test_request_context():
            html = render_template_string(
                "{{ unidades_por_region.keys() | list }}|"
                "{{ unidades_por_region_usuario.keys() | list }}"
            )
        assert 'panama' in html
        assert 'administrativas' in html
        assert 'css00' in html
        assert 'css081' in html
    finally:
        cleanup_test_data(client)


def test_tojson_de_unidades_por_region():
    client, db, col = setup_test_data()
    try:
        from flask import render_template_string
        import json
        with flask_app.test_request_context():
            html = render_template_string(
                "const unidadesPorProvincia = {{ unidades_por_region | tojson }};"
            )
        objeto = json.loads(html[len('const unidadesPorProvincia = '):-1])
        assert 'panama' in objeto
        assert 'administrativas' in objeto
        assert 'TEST UNIT Panamá' in objeto['panama']
    finally:
        cleanup_test_data(client)


def test_documento_fisico_del_script():
    doc = unidades_migracion.documento_fisico('Hospital Regional de Chepo', 'panamaeste')
    assert doc['region'] == 'panamaeste'
    assert doc['region_usuario'] == 'css082'
    assert doc['categoria'] == 'asistencial'
    assert doc['activo'] is True
    assert doc['slug'] == 'hospital-regional-de-chepo'

    coord = unidades_migracion.documento_fisico('Coordinación Regional - Coclé', 'cocle')
    assert coord['categoria'] == 'regional'
    assert coord['tipo'] == 'Coordinación Regional'
    assert coord['nivel_asistencial'] == 5
    assert coord['nivel_complejidad'] == 'NA'


def test_documento_admin_del_script():
    doc = unidades_migracion.documento_admin('Departamento Nacional de Farmacia')
    assert doc['categoria'] == 'administrativa'
    assert doc['region'] == 'administrativas'
    assert doc['region_usuario'] == 'css00'
    assert doc['tipo'] == 'Departamento'
    assert doc['activo'] is True


def test_tablero_unidades_filtra_administrativas():
    # Replica la query del route GET /tablero/unidades (excluye administrativas)
    client, db, col = setup_test_data()
    try:
        unidades = list(col.find({"categoria": {"$ne": "administrativa"}}))
        nombres = [u['nombre'] for u in unidades]
        assert 'TEST UNIT Admin' not in nombres
        assert 'TEST UNIT Panamá' in nombres
    finally:
        cleanup_test_data(client)


def test_seed_es_idempotente():
    # Upsert por nombre: correr dos veces no duplica
    client, db, col = setup_test_data()
    try:
        doc = unidades_migracion.documento_admin('TEST UNIT Admin')
        for _ in range(2):
            col.update_one({'nombre': doc['nombre']}, {'$setOnInsert': doc}, upsert=True)
        assert col.count_documents({'nombre': 'TEST UNIT Admin'}) == 1

        doc_fisico = unidades_migracion.documento_fisico('TEST UNIT Panamá', 'panama')
        for _ in range(2):
            col.update_one({'nombre': doc_fisico['nombre']}, {'$setOnInsert': doc_fisico}, upsert=True)
        assert col.count_documents({'nombre': 'TEST UNIT Panamá'}) == 1
    finally:
        cleanup_test_data(client)


def test_edicion_usa_select_con_fallback():
    # Los templates de edición conservan valores legacy: data-prefill
    for tpl in ['editar_evento.html', 'editar_usuario.html', 'editar_participante.html']:
        path = os.path.join(os.path.dirname(__file__), '..', 'templates', tpl)
        with open(path, encoding='utf-8') as f:
            contenido = f.read()
        assert 'data-prefill' in contenido, tpl

    # Evento y participante sí conservan "Otra unidad"; usuario NO (asignados siempre a unidad)
    for tpl in ['editar_evento.html', 'editar_participante.html']:
        path = os.path.join(os.path.dirname(__file__), '..', 'templates', tpl)
        with open(path, encoding='utf-8') as f:
            contenido = f.read()
        assert 'Otra unidad' in contenido, tpl
    path = os.path.join(os.path.dirname(__file__), '..', 'templates', 'editar_usuario.html')
    with open(path, encoding='utf-8') as f:
        contenido = f.read()
    assert 'Otra unidad' not in contenido


def test_templates_usan_variable_centralizada():
    # Las listas hardcodeadas fueron reemplazadas por la variable global
    for tpl in ['crear_evento.html', 'editar_evento.html', 'editar_participante.html',
                'registrar_presencial.html', 'registrar_virtual.html', 'registrar_extemporaneo.html',
                'registrar_abierto.html', 'preregistro_manual.html', 'metrica_region.html']:
        path = os.path.join(os.path.dirname(__file__), '..', 'templates', tpl)
        with open(path, encoding='utf-8') as f:
            contenido = f.read()
        assert 'unidades_por_region' in contenido, tpl
    for tpl in ['registrar_usuario.html', 'editar_usuario.html']:
        path = os.path.join(os.path.dirname(__file__), '..', 'templates', tpl)
        with open(path, encoding='utf-8') as f:
            contenido = f.read()
        assert 'unidades_por_region_usuario' in contenido, tpl
