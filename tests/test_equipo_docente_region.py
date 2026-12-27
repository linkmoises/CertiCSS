"""
Equipo docente en el catálogo regional (/catalogo/<region>).

Cubre:
- Coordinación principal: `coordinador-regional` activo de la región (1,
  o 2 en transiciones por vacaciones), sin incluir el rol administrativo.
- Equipo: `subdirector-docencia` y `coordinador-local` de las unidades
  físicas de la región, con nombre y enlace al catálogo de su unidad.
- Resolución de alias históricos (`nombres_anteriores`) y de códigos CSS
  (`css02`) además de claves de región (`cocle`).
- Plantilla: misma banda y jerarquía visual que el equipo de las unidades
  físicas, con principal 1/3 y equipo 2/3 en desktop y apilado en móvil.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from jinja2 import Environment, FileSystemLoader

import app.unidades as unidades
import app.catalogo as catalogo

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
TEMPLATES = os.path.join(ROOT, 'templates')


class FakeCursor(list):
    def sort(self, *args, **kwargs):
        return self

    def skip(self, n):
        return FakeCursor(self[n:])

    def limit(self, n):
        return FakeCursor(self[:n])


class FakeCollection:
    def __init__(self, docs):
        self.docs = list(docs)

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
        return FakeCursor(d for d in self.docs if self._match(d, filtro))

    def find_one(self, filtro=None, *args, **kwargs):
        for d in self.docs:
            if self._match(d, filtro):
                return d
        return None


_SIN_SLUG = object()


def _unidad(nombre, region='cocle', slug=_SIN_SLUG, **datos):
    base = {
        'nombre': nombre,
        'slug': nombre.lower().replace(' ', '-') if slug is _SIN_SLUG else slug,
        'region': region,
        'categoria': 'asistencial',
        'activo': True,
        'nombres_anteriores': [],
    }
    base.update(datos)
    return base


def _usuario(nombres, apellidos, rol, unidad_ejecutora, region='css02', **datos):
    base = {
        'nombres': nombres,
        'apellidos': apellidos,
        'rol': rol,
        'region': region,
        'unidad_ejecutora': unidad_ejecutora,
        'activo': True,
    }
    base.update(datos)
    return base


UNIDADES_COCLE = [
    _unidad('Coordinación Regional - Coclé', slug='coordinacion-regional-cocle',
            categoria='regional', tipo='Coordinación Regional'),
    _unidad('Hospital Regional de Coclé', slug='hospital-regional-de-cocle'),
    _unidad('Centro de Salud de Penonomé', slug='centro-de-salud-de-penonome',
            nombres_anteriores=['Centro de Salud Penonomé (antiguo)']),
    _unidad('Hospital de Chiriquí', region='chiriqui', slug='hospital-de-chiriqui'),
]


class TestEquipoDocenteRegion(unittest.TestCase):

    def setUp(self):
        self._originales = (unidades.collection_usuarios, unidades.collection_unidades)

    def tearDown(self):
        unidades.collection_usuarios, unidades.collection_unidades = self._originales

    def _con_datos(self, usuarios):
        unidades.collection_usuarios = FakeCollection(usuarios)
        unidades.collection_unidades = FakeCollection(UNIDADES_COCLE)

    def test_principal_y_equipo_de_unidades_de_la_region(self):
        self._con_datos([
            _usuario('Rosa', 'Méndez', 'coordinador-regional',
                     'Coordinación Regional - Coclé', foto='rosa.jpg'),
            _usuario('Ana', 'Zapata', 'coordinador-local',
                     'Hospital Regional de Coclé', foto='ana.jpg'),
            _usuario('Luis', 'Bravo', 'subdirector-docencia',
                     'Centro de Salud de Penonomé'),
            _usuario('Carla', 'Pérez', 'coordinador-departamental',
                     'Hospital Regional de Coclé'),
            _usuario('Eva', 'Admin', 'coordinador-regional-administrativo',
                     'Coordinación Regional - Coclé'),
            _usuario('Otro', 'Regional', 'coordinador-regional',
                     'Coordinación Regional - Chiriquí', region='css04'),
            _usuario('Otro', 'Local', 'coordinador-local',
                     'Hospital de Chiriquí', region='css04'),
            _usuario('Inactivo', 'Local', 'coordinador-local',
                     'Hospital Regional de Coclé', activo=False),
        ])

        resultado = unidades.equipo_docente_region('cocle')

        self.assertEqual([c['nombre_completo'] for c in resultado['regionales']],
                         ['Rosa Méndez'])
        self.assertEqual(resultado['regionales'][0]['rol_legible'],
                         'Coordinador Regional de Docencia')
        self.assertEqual(resultado['regionales'][0]['foto_url'],
                         '/static/usuarios/rosa.jpg')
        self.assertEqual(resultado['regionales'][0]['unidad_nombre'],
                         'Coordinación Regional - Coclé')
        self.assertEqual(resultado['regionales'][0]['unidad_slug'],
                         'coordinacion-regional-cocle')

        self.assertEqual([c['nombre_completo'] for c in resultado['equipo']],
                         ['Luis Bravo', 'Ana Zapata'])
        self.assertEqual(resultado['equipo'][0]['rol_legible'],
                         'Subdirector de Docencia e Investigación')
        self.assertEqual(resultado['equipo'][1]['rol_legible'],
                         'Coordinador Local de Docencia e Investigación')
        self.assertEqual(resultado['equipo'][0]['unidad_nombre'],
                         'Centro de Salud de Penonomé')
        self.assertEqual(resultado['equipo'][0]['unidad_slug'],
                         'centro-de-salud-de-penonome')
        self.assertEqual(resultado['equipo'][1]['unidad_nombre'],
                         'Hospital Regional de Coclé')
        self.assertEqual(resultado['equipo'][1]['unidad_slug'],
                         'hospital-regional-de-cocle')
        self.assertEqual(resultado['equipo'][1]['foto_url'],
                         '/static/usuarios/ana.jpg')

    def test_dos_regionales_transitorios(self):
        self._con_datos([
            _usuario('Rosa', 'Méndez', 'coordinador-regional',
                     'Coordinación Regional - Coclé'),
            _usuario('Jorge', 'Vega', 'coordinador-regional',
                     'Coordinación Regional - Coclé'),
        ])
        resultado = unidades.equipo_docente_region('css02')
        self.assertEqual([c['nombre_completo'] for c in resultado['regionales']],
                         ['Rosa Méndez', 'Jorge Vega'])
        self.assertEqual(resultado['equipo'], [])

    def test_alias_historico_resuelve_unidad_y_slug(self):
        self._con_datos([
            _usuario('Ana', 'Zapata', 'coordinador-local',
                     'Centro de Salud Penonomé (antiguo)'),
        ])
        resultado = unidades.equipo_docente_region('cocle')
        self.assertEqual(len(resultado['equipo']), 1)
        self.assertEqual(resultado['equipo'][0]['unidad_nombre'],
                         'Centro de Salud de Penonomé')
        self.assertEqual(resultado['equipo'][0]['unidad_slug'],
                         'centro-de-salud-de-penonome')

    def test_sin_unidad_slug_no_genera_enlace(self):
        unidades.collection_unidades = FakeCollection([
            _unidad('Hospital Sin Slug', slug=None),
        ])
        unidades.collection_usuarios = FakeCollection([
            _usuario('Ana', 'Zapata', 'coordinador-local', 'Hospital Sin Slug'),
        ])
        resultado = unidades.equipo_docente_region('cocle')
        self.assertEqual(resultado['equipo'][0]['unidad_nombre'],
                         'Hospital Sin Slug')
        self.assertIsNone(resultado['equipo'][0]['unidad_slug'])


def _render_equipo(regionales, equipo):
    env = Environment(loader=FileSystemLoader(TEMPLATES))
    return env.get_template('_equipo_docente_region.html').render(
        regionales=regionales, equipo=equipo)


class TestPlantillaEquipoRegion(unittest.TestCase):

    def _persona(self, nombre, rol='Coordinador Regional de Docencia',
                 unidad_nombre='Coordinación Regional - Coclé',
                 unidad_slug='coordinacion-regional-cocle'):
        return {
            'nombre_completo': nombre,
            'rol_legible': rol,
            'foto_url': '/static/assets/user-avatar.png',
            'unidad_nombre': unidad_nombre,
            'unidad_slug': unidad_slug,
        }

    def test_misma_banda_y_jerarquia_que_unidades_fisicas(self):
        html = _render_equipo(
            [self._persona('Rosa Méndez')],
            [self._persona('Ana Zapata', 'Coordinador Local de Docencia e Investigación',
                           'Hospital Regional de Coclé', 'hospital-regional-de-cocle')],
        )
        self.assertIn('bg-gray-50 border-y border-gray-200', html)
        self.assertIn('uppercase tracking-wide eyebrow-institucional">Equipo docente</p>', html)
        self.assertIn('<span class="rayita-institucional"', html)
        self.assertIn('<h2 id="equipo-docente-region-titulo"', html)
        self.assertIn('Equipo docente de la región</h2>', html)
        self.assertIn('Coordinación principal</h3>', html)
        self.assertIn('Subdirectores y coordinadores locales</h3>', html)
        self.assertLess(html.index('<h2'), html.index('<h3'))
        # Mismo reparto 1/3 + 2/3 y mismos tamaños de avatar.
        self.assertIn('lg:grid-cols-3', html)
        self.assertIn('lg:col-span-1', html)
        self.assertIn('lg:col-span-2', html)
        self.assertIn('size-32', html)
        self.assertIn('size-12', html)
        self.assertIn('Rosa Méndez', html)
        self.assertIn('Coordinador Regional de Docencia', html)
        self.assertIn('href="/catalogo/unidades/coordinacion-regional-cocle"', html)
        self.assertIn('>Coordinación Regional - Coclé</a>', html)
        self.assertLess(html.index('Coordinador Regional de Docencia'),
                        html.index('Coordinación Regional - Coclé'))
        self.assertIn('Ana Zapata', html)
        self.assertIn('alt="Ana Zapata"', html)
        self.assertIn('loading="lazy"', html)
        # Unidad debajo del nombre, enlazada al catálogo de la unidad.
        self.assertIn('href="/catalogo/unidades/hospital-regional-de-cocle"', html)
        self.assertIn('>Hospital Regional de Coclé</a>', html)
        self.assertLess(html.index('Ana Zapata'), html.index('Hospital Regional de Coclé'))

    def test_dos_regionales_usan_avatar_chico(self):
        html = _render_equipo(
            [self._persona('Rosa Méndez'), self._persona('Jorge Vega')],
            [self._persona('Ana Zapata')],
        )
        self.assertIn('Rosa Méndez', html)
        self.assertIn('Jorge Vega', html)
        self.assertIn('size-16', html)
        self.assertNotIn('size-32', html)

    def test_sin_datos_no_renderiza_la_seccion(self):
        self.assertEqual(_render_equipo([], []).strip(), '')

    def test_catalogo_region_incluye_el_partial(self):
        html = open(os.path.join(TEMPLATES, 'catalogo_region.html'), encoding='utf-8').read()
        self.assertIn("_equipo_docente_region.html", html)

    def test_catalogo_region_muestra_encabezado_de_actividades_antes_de_eventos(self):
        html = open(os.path.join(TEMPLATES, 'catalogo_region.html'), encoding='utf-8').read()
        self.assertIn('eyebrow-institucional">Actividades</p>', html)
        self.assertIn('>Eventos de la región</h2>', html)
        self.assertIn('{{ total_eventos }} evento', html)
        self.assertLess(html.index("_equipo_docente_region.html"),
                        html.index('Actividades</p>'))
        self.assertLess(html.index('Eventos de la región</h2>'),
                        html.index('<!-- Tarjetas de evento -->'))


class TestRutasCatalogoRegion(unittest.TestCase):

    def setUp(self):
        self._originales = (catalogo.request, catalogo.render_template,
                            unidades.collection_usuarios, unidades.collection_unidades)
        unidades.collection_unidades = FakeCollection(UNIDADES_COCLE)
        unidades.collection_usuarios = FakeCollection([
            _usuario('Rosa', 'Méndez', 'coordinador-regional',
                     'Coordinación Regional - Coclé'),
            _usuario('Ana', 'Zapata', 'coordinador-local',
                     'Hospital Regional de Coclé'),
        ])

    def tearDown(self):
        (catalogo.request, catalogo.render_template,
         unidades.collection_usuarios, unidades.collection_unidades) = self._originales

    def test_todas_las_rutas_regionales_estan_mapeadas(self):
        self.assertEqual(set(catalogo._REGION_POR_ENDPOINT.values()), {
            'bocasdeltoro', 'cocle', 'colon', 'chiriqui', 'herrera',
            'lossantos', 'veraguas', 'panama', 'panamaoeste',
        })

    def test_render_inyecta_el_equipo_de_la_region_del_endpoint(self):
        captura = {}

        class RequestFalsa:
            endpoint = 'catalogo.catalogo_region_cocle'

        def render_falso(plantilla, **contexto):
            captura['plantilla'] = plantilla
            captura.update(contexto)
            return 'ok'

        catalogo.request = RequestFalsa()
        catalogo.render_template = render_falso

        resultado = catalogo._render_catalogo_region([], 1, 'Coclé', 1, 0)

        self.assertEqual(resultado, 'ok')
        self.assertEqual(captura['plantilla'], 'catalogo_region.html')
        self.assertEqual([c['nombre_completo'] for c in captura['regionales']],
                         ['Rosa Méndez'])
        self.assertEqual([c['nombre_completo'] for c in captura['equipo']],
                         ['Ana Zapata'])


if __name__ == '__main__':
    unittest.main()
