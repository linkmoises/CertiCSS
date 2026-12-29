"""
Test del rol `coordinador-regional-administrativo` (S5: rol separado, sin
permisos de docencia).

Fija dos cosas:
- El comportamiento nuevo: existe el rol, solo nacional/denadoi/admin lo
  crean, él no crea a nadie, entra al tablero/mensajería/eventos en vivo,
  queda excluido del directorio público (S6) y en su región se ordena
  después del titular regional.
- El comportamiento previo intacto: `coordinador-regional` sigue mandando en
  su región, sigue creando locales/departamentales, y los chequeos de
  docencia (mi-región, activación, métricas) no incluyen el rol nuevo.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))
ROL_NUEVO = 'coordinador-regional-administrativo'


def read(path):
    with open(os.path.join(ROOT, path), encoding='utf-8') as f:
        return f.read()


class TestRolRegionalAdministrativo(unittest.TestCase):

    def test_el_rol_existe_y_es_asignable(self):
        from app.auth.services import ALLOWED_USER_ROLES, UserRole
        self.assertEqual(UserRole(ROL_NUEVO).value, ROL_NUEVO)
        self.assertIn(ROL_NUEVO, ALLOWED_USER_ROLES)

    def test_solo_nacional_denadoi_y_admin_lo_crean(self):
        from app.auth.services import ROLES_CREABLES, UserRole
        for creador in ('coordinador-nacional', 'denadoi', 'administrador'):
            with self.subTest(creador=creador):
                self.assertIn(ROL_NUEVO, ROLES_CREABLES[creador])
        # Los perfiles de docencia territorial NO lo crean.
        for creador in ('coordinador-local', 'subdirector-docencia',
                        'coordinador-regional'):
            with self.subTest(creador=creador):
                self.assertNotIn(ROL_NUEVO, ROLES_CREABLES.get(creador, set()))
        # Y el rol nuevo no crea a nadie.
        self.assertNotIn(ROL_NUEVO, ROLES_CREABLES)
        # Comportamiento previo: el regional titular sigue creando locales
        # y departamentales.
        self.assertEqual(
            ROLES_CREABLES[UserRole.COORDINADOR_REGIONAL.value],
            {UserRole.COORDINADOR_DEPARTAMENTAL.value,
             UserRole.COORDINADOR_LOCAL.value,
             UserRole.SECRETARIO_DOCENCIA.value},
        )

    def test_entra_al_tablero_mensajeria_y_eventos_en_vivo(self):
        self.assertIn('UserRole.COORDINADOR_REGIONAL_ADMINISTRATIVO',
                      read('app.py'))
        self.assertIn('UserRole.COORDINADOR_REGIONAL_ADMINISTRATIVO',
                      read(os.path.join('app', 'mensajeria.py')))
        self.assertIn('UserRole.COORDINADOR_REGIONAL_ADMINISTRATIVO',
                      read(os.path.join('app', 'events', 'routes.py')))

    def test_etiqueta_sin_docencia_y_en_los_formularios(self):
        registrar = read(os.path.join('templates', 'registrar_usuario.html'))
        self.assertIn('value="' + ROL_NUEVO + '"', registrar)
        self.assertIn('Coordinador Regional Administrativo', registrar)
        editar = read(os.path.join('templates', 'editar_usuario.html'))
        self.assertIn(ROL_NUEVO, editar)
        self.assertIn("'coordinador-regional-administrativo': "
                      "'Coordinador Regional Administrativo'", editar)
        self.assertIn("'Coordinador Regional Administrativo -'",
                      read(os.path.join('templates', 'perfil_usuario.html')))

    def test_chequeos_de_docencia_no_incluyen_el_rol_nuevo(self):
        usuarios = read(os.path.join('app', 'usuarios.py'))
        self.assertIn("if current_user.rol != 'coordinador-regional':", usuarios)
        self.assertIn("elif current_user.rol == 'coordinador-regional':", usuarios)
        self.assertIn("if current_user.rol != 'coordinador-regional':",
                      read('app.py'))

    def test_edicion_de_otros_bloqueada_en_servidor(self):
        usuarios = read(os.path.join('app', 'usuarios.py'))
        guard = ("if current_user.rol != 'administrador' and "
                 "str(current_user.id) != str(user_id):\n        abort(403)")
        # editar_usuario y eliminar_foto: solo propio usuario o admin
        self.assertEqual(usuarios.count(guard), 2)


class TestDirectorio(unittest.TestCase):

    def test_el_directorio_excluye_al_rol_administrativo(self):
        src = read('app.py')
        # S6: solo los de docencia van al directorio; el rol administrativo
        # no entra en la consulta pública ni en la plantilla.
        consulta = src.split("coordinadores_roles = [", 1)[1].split(']', 1)[0]
        self.assertNotIn(ROL_NUEVO, consulta)
        html = read(os.path.join('templates', 'coordinadores.html'))
        self.assertNotIn('coordinadores-regionales-administrativos', html)
        self.assertNotIn('Coordinadores Regionales Administrativos', html)


class TestOrdenGestionUsuarios(unittest.TestCase):

    def test_regional_admin_va_en_su_region_tras_el_titular(self):
        from app.usuarios import _ordenar_usuarios
        usuarios = [
            {'rol': 'coordinador-local', 'region': 'css01',
             'apellidos': 'Mora', 'nombres': 'Luis'},
            {'rol': ROL_NUEVO, 'region': 'css01',
             'apellidos': 'Vargas', 'nombres': 'Ana'},
            {'rol': 'subdirector-docencia', 'region': 'css01',
             'apellidos': 'Abad', 'nombres': 'Sara'},
            {'rol': 'coordinador-regional', 'region': 'css01',
             'apellidos': 'Zúñiga', 'nombres': 'Julio'},
            {'rol': 'coordinador-administrativo',
             'apellidos': 'Bravo', 'nombres': 'Cora'},
        ]
        roles = [u['rol'] for u in _ordenar_usuarios(usuarios)]
        # Titular primero (comportamiento previo), administrativo regional
        # enseguida dentro de su región, y el administrativo central al final.
        self.assertEqual(roles[:2], ['coordinador-regional', ROL_NUEVO])
        self.assertEqual(roles[-1], 'coordinador-administrativo')

    def test_regional_admin_con_region_css00_no_desaparece(self):
        from app.usuarios import _ordenar_usuarios
        usuarios = [
            {'rol': 'coordinador-regional', 'region': 'css01',
             'apellidos': 'Zúñiga', 'nombres': 'Julio'},
            {'rol': ROL_NUEVO, 'region': 'css00',
             'apellidos': 'Espinal', 'nombres': 'Adriana'},
        ]
        roles = [u['rol'] for u in _ordenar_usuarios(usuarios)]
        self.assertEqual(len(roles), 2)
        self.assertIn(ROL_NUEVO, roles)


class TestFormularioUnidadAdministrativa(unittest.TestCase):

    def test_registrar_permite_unidad_administrativa_en_region(self):
        html = read(os.path.join('templates', 'registrar_usuario.html'))
        self.assertIn("rolSelect.value === 'coordinador-regional-administrativo'",
                      html)
        self.assertIn("(unidadesJerarquizadas || {})['css00']", html)
        self.assertIn("id=\"rol\" name=\"rol\" onchange=\"mostrarOcultarDepartamento(); actualizarUnidadesUsuario()\"",
                      html)

    def test_editar_permite_unidad_administrativa_en_region(self):
        html = read(os.path.join('templates', 'editar_usuario.html'))
        self.assertIn("rolSelect.value === 'coordinador-regional-administrativo'",
                      html)
        self.assertIn("(unidadesJerarquizadas || {})['css00']", html)
        self.assertIn('onchange="actualizarUnidadesUsuario()"', html)


class TestMigracionClasificacion(unittest.TestCase):

    def test_clasifica_por_tipo_de_unidad(self):
        import importlib.util
        ruta = os.path.join(ROOT, 'scripts',
                            'migracion_coordinadores_regionales.py')
        spec = importlib.util.spec_from_file_location('migracion_cr', ruta)
        modulo = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(modulo)
        self.assertEqual(modulo.clasificar('Coordinación Regional'), 'titular')
        self.assertEqual(modulo.clasificar('Hospital de Alta Complejidad'),
                         'candidato-administrativo')
        self.assertEqual(modulo.clasificar(None), 'revisar')


if __name__ == '__main__':
    unittest.main()
