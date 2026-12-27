"""
Rol `secretario-docencia`: cuenta operativa adscrita a una unidad ejecutora
para apoyo de secretaría (crear/gestionar eventos), sin figurar como
coordinador en el directorio ni en el equipo docente público.

Verifica:
- Rol existente, asignable y creable por los perfiles de docencia.
- Acceso al tablero, mensajería y eventos en vivo.
- Exclusión del directorio y del bloque público de coordinadores.
- Etiquetas visibles en formularios, listados y perfil.
- Orden en la gestión de usuarios y jerarquía de roles/permisos.
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ROL = 'secretario-docencia'
ETIQUETA = 'Secretario(a) de Docencia'


def read(path):
    with open(os.path.join(ROOT, path), encoding='utf-8') as f:
        return f.read()


class TestRolSecretarioDocencia(unittest.TestCase):

    def test_rol_existe_y_es_asignable(self):
        from app.auth.services import ALLOWED_USER_ROLES, ROLES_CREABLES, UserRole
        self.assertEqual(UserRole.SECRETARIO_DOCENCIA.value, ROL)
        self.assertIn(ROL, ALLOWED_USER_ROLES)
        for creador in ('coordinador-local', 'subdirector-docencia',
                        'coordinador-regional', 'coordinador-nacional',
                        'denadoi'):
            with self.subTest(creador=creador):
                self.assertIn(ROL, ROLES_CREABLES[creador])
        self.assertIn(ROL, ROLES_CREABLES['administrador'])
        # El secretario no crea usuarios.
        self.assertNotIn(ROL, ROLES_CREABLES)

    def test_acceso_tablero_mensajeria_y_eventos_live(self):
        app_src = read('app.py')
        i_tablero = app_src.index('def tablero_coordinadores')
        self.assertIn('UserRole.SECRETARIO_DOCENCIA',
                      app_src[max(0, i_tablero - 1200):i_tablero])
        mensajeria = read(os.path.join('app', 'mensajeria.py'))
        i_lista = mensajeria.index('ROLES_TABLERO = [')
        self.assertIn('UserRole.SECRETARIO_DOCENCIA.value',
                      mensajeria[i_lista:mensajeria.index(']', i_lista)])
        eventos = read(os.path.join('app', 'events', 'routes.py'))
        i_live = eventos.index('def eventos_live')
        self.assertIn('UserRole.SECRETARIO_DOCENCIA',
                      eventos[max(0, i_live - 800):i_live])

    def test_no_aparece_en_directorio_ni_equipo_docente_publico(self):
        app_src = read('app.py')
        consulta = app_src.split('coordinadores_roles = [', 1)[1].split(']', 1)[0]
        self.assertNotIn(ROL, consulta)
        self.assertNotIn(ROL, read(os.path.join('app', 'unidades.py')))

    def test_etiquetas_en_formularios_y_listados(self):
        for plantilla in ('registrar_usuario.html', 'editar_usuario.html',
                          'usuarios.html', 'usuarios_region.html',
                          'perfil_usuario.html'):
            with self.subTest(plantilla=plantilla):
                html = read(os.path.join('templates', plantilla))
                self.assertIn(ROL, html)
                self.assertIn(ETIQUETA, html)

    def test_orden_en_gestion_usuarios(self):
        import app.usuarios as usuarios_mod
        old = usuarios_mod.collection_unidades
        usuarios_mod.collection_unidades = None
        try:
            usuarios = [
                {'rol': ROL, 'region': 'css01',
                 'apellidos': 'Zapata', 'nombres': 'Sofía'},
                {'rol': 'coordinador-departamental', 'region': 'css01',
                 'apellidos': 'Bravo', 'nombres': 'Diego'},
                {'rol': 'coordinador-local', 'region': 'css01',
                 'apellidos': 'Ávila', 'nombres': 'Ana'},
            ]
            roles = [u['rol'] for u in usuarios_mod._ordenar_usuarios(usuarios)]
            self.assertEqual(roles, [
                'coordinador-local',
                'coordinador-departamental',
                ROL,
            ])
        finally:
            usuarios_mod.collection_unidades = old

    def test_jerarquia_de_roles_permisos(self):
        self.assertIn(f"'{ROL}':", read(os.path.join('app', 'opciones.py')))


if __name__ == '__main__':
    unittest.main()
