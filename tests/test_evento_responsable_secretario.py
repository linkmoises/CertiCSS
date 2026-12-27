"""
Eventos creados por `secretario-docencia`: el responsable (autor) se elige
del equipo docente de la unidad y queda separado de la cuenta creadora
(`creado_por`).

Cubre:
- Equipo docente por unidad (roles de coordinación activos, excluye secretaría).
- Validación del responsable elegido en el servidor.
- Resolución del autor al crear (secretaría vs resto de roles).
- Permisos de edición/gestión para la cuenta creadora.
- Selector visible solo para secretaría en crear_evento.html con estilo de campo.
"""

import os
import sys
import unittest
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from app.events.services import (
    obtener_equipo_docente_por_unidad,
    buscar_responsable_evento,
    resolver_autor_creacion_evento,
    check_user_can_edit_event,
)

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


class FakeCollection:
    def __init__(self, docs):
        self.docs = list(docs)
        self.inserted = []

    def insert_one(self, doc):
        self.inserted.append(dict(doc))
        return SimpleNamespace(inserted_id='nuevo')

    def _match(self, doc, filtro):
        for campo, valor in (filtro or {}).items():
            if campo == '$or':
                if not any(self._match(doc, sub) for sub in valor):
                    return False
                continue
            actual = doc.get(campo)
            if isinstance(valor, dict) and '$in' in valor:
                if isinstance(actual, list):
                    if not any(a in valor['$in'] for a in actual):
                        return False
                elif actual not in valor['$in']:
                    return False
            elif isinstance(valor, dict) and '$ne' in valor:
                if actual == valor['$ne']:
                    return False
            elif actual != valor:
                return False
        return True

    def find(self, filtro=None, *args, **kwargs):
        return [d for d in self.docs if self._match(d, filtro)]

    def find_one(self, filtro=None, *args, **kwargs):
        for d in self.docs:
            if self._match(d, filtro):
                return d
        return None


def _unidad(**datos):
    base = {
        'activo': True,
        'categoria': 'asistencial',
        'region': 'chiriqui',
        'nombre': 'Hospital A',
    }
    base.update(datos)
    return base


def _usuario(**datos):
    base = {
        'activo': True,
        'rol': 'coordinador-local',
        'unidad_ejecutora': 'Hospital A',
        'region': 'css04',
        'nombres': 'Nombre',
        'apellidos': 'Apellido',
        'departamento': '',
    }
    base.update(datos)
    return base


def _colecciones(usuarios, unidades):
    return FakeCollection(usuarios), FakeCollection(unidades)


class TestEquipoDocenteUnidad(unittest.TestCase):

    def _equipo(self, usuarios=None, unidades=None):
        usuarios = usuarios if usuarios is not None else [
            _usuario(_id='s1', nombres='Sara', apellidos='Bravo',
                     rol='subdirector-docencia'),
            _usuario(_id='l1', nombres='Ana', apellidos='Zapata',
                     rol='coordinador-local'),
            _usuario(_id='d2', nombres='Carla', apellidos='Pérez',
                     rol='coordinador-departamental', departamento='Pediatría'),
            _usuario(_id='d1', nombres='Diego', apellidos='Gómez',
                     rol='coordinador-departamental', departamento='Cirugía'),
            _usuario(_id='sec1', nombres='Secre', apellidos='Docencia',
                     rol='secretario-docencia'),
            _usuario(_id='inactivo', rol='coordinador-local', activo=False),
            _usuario(_id='otro', unidad_ejecutora='Hospital B'),
        ]
        unidades = unidades if unidades is not None else [_unidad()]
        return _colecciones(usuarios, unidades)

    def test_equipo_por_unidad_y_orden(self):
        usuarios, unidades = self._equipo()
        mapa = obtener_equipo_docente_por_unidad(usuarios, unidades)
        equipo = mapa['chiriqui|Hospital A']

        self.assertEqual([c['id'] for c in equipo], ['s1', 'l1', 'd1', 'd2'])
        self.assertEqual(equipo[0]['rol_legible'],
                         'Subdirector de Docencia e Investigación')
        self.assertIn('Cirugía', equipo[2]['etiqueta'])
        # Secretaría e inactivos no entran en el equipo docente.
        self.assertNotIn('sec1', [c['id'] for c in equipo])
        self.assertNotIn('inactivo', [c['id'] for c in equipo])
        self.assertNotIn('otro', [c['id'] for c in equipo])

    def test_homonimos_filtran_por_region(self):
        unidades_docs = [
            _unidad(_id='u1', nombre='Policlínica X', region='cocle'),
            _unidad(_id='u2', nombre='Policlínica X', region='lossantos'),
        ]
        usuarios_docs = [
            _usuario(_id='c1', nombres='Cocle', apellidos='Uno',
                     unidad_ejecutora='Policlínica X', region='css02'),
            _usuario(_id='l1', nombres='Santos', apellidos='Dos',
                     unidad_ejecutora='Policlínica X', region='css07'),
        ]
        usuarios, unidades = _colecciones(usuarios_docs, unidades_docs)
        mapa = obtener_equipo_docente_por_unidad(usuarios, unidades)
        self.assertEqual([c['id'] for c in mapa['cocle|Policlínica X']], ['c1'])
        self.assertEqual([c['id'] for c in mapa['lossantos|Policlínica X']], ['l1'])

    def test_buscar_responsable_solo_del_equipo_de_la_unidad(self):
        usuarios, unidades = self._equipo()
        self.assertIsNotNone(buscar_responsable_evento(
            'l1', 'Hospital A', 'chiriqui', usuarios, unidades))
        self.assertIsNone(buscar_responsable_evento(
            'otro', 'Hospital A', 'chiriqui', usuarios, unidades))
        self.assertIsNone(buscar_responsable_evento(
            'sec1', 'Hospital A', 'chiriqui', usuarios, unidades))
        self.assertIsNone(buscar_responsable_evento(
            '', 'Hospital A', 'chiriqui', usuarios, unidades))

    def test_resolver_autor_secretaria_y_otros_roles(self):
        usuarios, unidades = self._equipo()
        secre = SimpleNamespace(rol='secretario-docencia', id='sec1')
        coordinador = SimpleNamespace(rol='coordinador-local', id='l1')

        autor, error = resolver_autor_creacion_evento(
            'l1', 'Hospital A', 'chiriqui', secre, usuarios, unidades)
        self.assertEqual(autor, 'l1')
        self.assertIsNone(error)

        autor, error = resolver_autor_creacion_evento(
            '', 'Hospital A', 'chiriqui', secre, usuarios, unidades)
        self.assertIsNone(autor)
        self.assertIn('coordinador responsable', error)

        # El resto de roles conserva el comportamiento previo.
        autor, error = resolver_autor_creacion_evento(
            's1', 'Hospital A', 'chiriqui', coordinador, usuarios, unidades)
        self.assertEqual(autor, 'l1')
        self.assertIsNone(error)


class TestPermisosYCreador(unittest.TestCase):

    def test_creador_puede_editar_aunque_autor_sea_otro(self):
        evento = {
            'codigo': 'EV1',
            'autor': 'coordinador-1',
            'creado_por': 'secretaria-1',
            'estado_evento': 'publicado',
        }
        usuario = SimpleNamespace(
            rol='secretario-docencia', id='secretaria-1', cedula='8-1-1')
        self.assertTrue(check_user_can_edit_event(
            evento, usuario, FakeCollection([])))

    def test_crear_evento_guarda_autor_responsable_y_creado_por(self):
        with open(os.path.join(ROOT, 'app', 'events', 'routes.py'), encoding='utf-8') as f:
            src = f.read()
        self.assertIn("'autor': autor_evento_id,", src)
        self.assertIn("'creado_por': current_user.id,", src)
        self.assertIn('resolver_autor_creacion_evento(', src)

    def test_selector_visible_solo_para_secretaria_con_estilo_de_campo(self):
        with open(os.path.join(ROOT, 'templates', 'crear_evento.html'), encoding='utf-8') as f:
            html = f.read()
        self.assertIn("{% if current_user.rol == 'secretario-docencia' %}", html)
        self.assertIn('name="responsable_evento"', html)
        self.assertIn('id="responsable_evento"', html)
        self.assertIn('Seleccione el coordinador responsable', html)
        # Mismo patrón visual que los demás campos (label 3 / control 9).
        bloque = html[html.index("{% if current_user.rol == 'secretario-docencia' %}"):]
        bloque = bloque[:bloque.index('{% endif %}')]
        self.assertIn('sm:col-span-3', bloque)
        self.assertIn('sm:col-span-9', bloque)
        self.assertIn('inline-block text-sm text-gray-800 mt-2.5 dark:text-neutral-200', bloque)
        self.assertIn('py-2 px-3 pe-9 block w-full sm:w-auto border-gray-200 shadow-sm', bloque)
        self.assertIn('responsablesPorUnidad', html)
        self.assertIn('actualizarResponsables', html)

    def test_crear_evento_como_secretaria_asigna_responsable_y_creado_por(self):
        from unittest.mock import patch
        from app import app as flask_app
        import app.events.routes as events_routes
        import app.events.services as services

        usuarios, unidades = _colecciones(
            [
                _usuario(_id='l1', nombres='Ana', apellidos='Zapata',
                         rol='coordinador-local'),
            ],
            [_unidad()],
        )
        eventos = FakeCollection([])
        secretaria = SimpleNamespace(
            rol='secretario-docencia', id='sec1', email='sec@x', cedula='8-1-1')
        originales = (
            services._collection_eventos,
            services._collection_usuarios,
            services._collection_unidades,
            getattr(services, 'obtener_codigo_unico', None),
        )
        services._collection_eventos = eventos
        services._collection_usuarios = usuarios
        services._collection_unidades = unidades
        services.obtener_codigo_unico = lambda _col: 'EVTEST'
        try:
            with flask_app.test_request_context('/tablero/eventos/nuevo', method='POST', data={
                'nombre': 'Curso de prueba',
                'region': 'chiriqui',
                'unidad_ejecutora': 'Hospital A',
                'lugar': 'Aula',
                'tipo': 'Curso',
                'cupos': '20',
                'carga_horaria': '2',
                'modalidad': 'Presencial',
                'descripcion': 'Descripción',
                'fecha_inicio': '2027-01-10T09:00',
                'fecha_fin': '2027-01-10T11:00',
                'estado_evento': 'publicado',
                'timestamp': '2027-01-01 10:00:00',
                'responsable_evento': 'l1',
            }):
                with patch.object(events_routes, 'current_user', secretaria), \
                        patch.object(events_routes, 'url_for', lambda endpoint, **kw: '/ok'), \
                        patch.object(events_routes, 'redirect', lambda url: url), \
                        patch.object(events_routes, 'log_event', lambda msg: None):
                    respuesta = events_routes.crear_evento.__wrapped__()

            self.assertEqual(respuesta, '/ok')
            self.assertEqual(len(eventos.inserted), 1)
            insertado = eventos.inserted[0]
            self.assertEqual(insertado['autor'], 'l1')
            self.assertEqual(insertado['creado_por'], 'sec1')
        finally:
            (services._collection_eventos,
             services._collection_usuarios,
             services._collection_unidades,
             obtener_codigo) = originales
            if obtener_codigo is None:
                del services.obtener_codigo_unico
            else:
                services.obtener_codigo_unico = obtener_codigo


if __name__ == '__main__':
    unittest.main()
